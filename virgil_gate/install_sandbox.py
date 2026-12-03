"""Sandbox runners for the install gate.

The gate decides the verdict. A runner only reports what it saw. It cannot set a
pass bit that the gate will trust.

* ``docker`` runs the artifact in a throwaway container with no network. This is
  the default. If Docker is missing, the install is blocked.
* ``audit`` runs a Python file in a child process with an audit hook. It is weaker
  than a container. A clean audit report is not an approval.
* ``plugin`` runs a program you supply (a cloud VM, a remote sandbox). It is not
  started unless you opt in, and its report is still judged by the gate.

Runners never receive the HMAC key and never use a shell.
"""
from __future__ import annotations

import hmac
import os
import secrets
import shutil
import signal
import subprocess
import sys
import threading
from pathlib import Path

from .canonical import InputError, loads_strict
from .install_limits import MAX_FILE_BYTES, OBS_VERSION, OUTPUT_CAP
from .install_pin import PinnedArtifact, originals_problem, staged_bytes
from .install_static import scan_bytes

WORKER_PATH = Path(__file__).with_name("audit_worker.py")
DEFAULT_DOCKER_IMAGE = "python:3.12-alpine"
_REFUSE_CODES = {
    "NEEDS_CONTAINER", "NOT_DETONATED", "UNSUPPORTED_BINARY", "PATH_TRAVERSAL", "IMAGE_NOT_PINNED",
}
_OBS_KEYS = {
    "observation",
    "artifact_sha256",
    "detonated",
    "timed_out",
    "exit_code",
    "canary_ok",
    "artifact_mutated",
    "refuse",
    "files_outside_workdir",
    "network_attempts",
    "persistence",
    "privilege_escalation",
    "obfuscation",
    "secrets_access",
    "dropped_findings",
    "files_inside_workdir",
    "stdout_excerpt",
    "stderr_excerpt",
    "monitor",
    "complete",
}
_LIST_KEYS = (
    "files_outside_workdir",
    "network_attempts",
    "persistence",
    "privilege_escalation",
    "obfuscation",
    "secrets_access",
    "files_inside_workdir",
)
_IMAGE_RE_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/@:-")


class SandboxError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def child_env() -> dict[str, str]:
    """Environment for a sandbox child. The parent environment is not copied."""
    env = {
        "PATH": os.defpath or "/usr/bin:/bin",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "LC_ALL": "C.UTF-8",
    }
    if os.name == "nt":
        for key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"):
            value = os.environ.get(key)
            if value and "\x00" not in value:
                env[key] = value
    return env


def blank_observation(
    sha256: str,
    *,
    monitor: str,
    detonated: bool,
    refuse: str | None = None,
    timed_out: bool = False,
    exit_code: int = 0,
) -> dict:
    """A template for sandbox authors. Filling this in does not approve an install."""
    return {
        "observation": OBS_VERSION,
        "artifact_sha256": sha256,
        "detonated": detonated,
        "timed_out": timed_out,
        "exit_code": exit_code,
        "canary_ok": True,
        "artifact_mutated": False,
        "refuse": refuse,
        "files_outside_workdir": [],
        "network_attempts": [],
        "persistence": [],
        "privilege_escalation": [],
        "obfuscation": [],
        "secrets_access": [],
        "dropped_findings": [],
        "files_inside_workdir": [],
        "stdout_excerpt": "",
        "stderr_excerpt": "",
        "monitor": monitor,
        "complete": True,
    }


def _is_bool(value: object) -> bool:
    return isinstance(value, bool)


def _short(value: object, limit: int = 120) -> str:
    text = value if isinstance(value, str) else ""
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in text)
    return cleaned[:limit]


def normalize_observation(raw: object, *, expected_sha: str) -> tuple[dict, list[str]]:
    """Validate a runner report. Unknown keys and a mismatched hash become blocks."""
    if not isinstance(raw, dict):
        raise SandboxError("SANDBOX_PROTOCOL", "sandbox report is not a JSON object")
    extra = set(raw) - _OBS_KEYS
    missing = _OBS_KEYS - set(raw)
    if extra or missing or raw.get("observation") != OBS_VERSION:
        raise SandboxError("SANDBOX_PROTOCOL", "sandbox report does not match the expected shape")
    problems: list[str] = []
    if not _is_bool(raw["detonated"]) or not _is_bool(raw["timed_out"]):
        raise SandboxError("SANDBOX_PROTOCOL", "sandbox report has a bad flag")
    if not _is_bool(raw["canary_ok"]) or not _is_bool(raw["artifact_mutated"]) or not _is_bool(raw["complete"]):
        raise SandboxError("SANDBOX_PROTOCOL", "sandbox report has a bad flag")
    exit_code = raw["exit_code"]
    if isinstance(exit_code, bool) or not isinstance(exit_code, int) or not -1 <= exit_code <= 255:
        raise SandboxError("SANDBOX_PROTOCOL", "sandbox exit code is unusable")
    refuse = raw["refuse"]
    if refuse is not None and (not isinstance(refuse, str) or refuse not in _REFUSE_CODES):
        raise SandboxError("SANDBOX_PROTOCOL", "sandbox refuse code is not recognized")
    obs = {
        "observation": OBS_VERSION,
        "artifact_sha256": expected_sha,
        "detonated": raw["detonated"],
        "timed_out": raw["timed_out"],
        "exit_code": exit_code,
        "canary_ok": raw["canary_ok"],
        "artifact_mutated": raw["artifact_mutated"],
        "refuse": refuse,
        "dropped_findings": [],
        "stdout_excerpt": _short(raw["stdout_excerpt"], 200),
        "stderr_excerpt": _short(raw["stderr_excerpt"], 200),
        "monitor": _short(raw["monitor"], 80) or "unknown",
        "complete": raw["complete"],
    }
    for key in _LIST_KEYS:
        values = raw[key]
        if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
            raise SandboxError("SANDBOX_PROTOCOL", f"sandbox field {key} must be a list of strings")
        obs[key] = [_short(item) for item in values[:30]]
    dropped = raw["dropped_findings"]
    if not isinstance(dropped, list):
        raise SandboxError("SANDBOX_PROTOCOL", "dropped_findings must be a list")
    for item in dropped[:30]:
        if not isinstance(item, dict) or set(item) - {"code", "severity", "detail", "source", "path", "line"}:
            raise SandboxError("SANDBOX_PROTOCOL", "dropped finding has an unexpected shape")
        code = item.get("code")
        severity = item.get("severity")
        if not isinstance(code, str) or severity not in {"block", "review"}:
            raise SandboxError("SANDBOX_PROTOCOL", "dropped finding is missing a code")
        obs["dropped_findings"].append(
            {
                "source": "sandbox",
                "severity": "block",
                "code": _short(code, 60),
                "detail": _short(item.get("detail", code)),
            }
        )
    reported = raw["artifact_sha256"]
    if not isinstance(reported, str) or not hmac.compare_digest(reported.lower(), expected_sha.lower()):
        problems.append("HASH_MISMATCH")
    if raw["artifact_mutated"]:
        problems.append("ARTIFACT_MUTATED")
    if not raw["canary_ok"]:
        problems.append("SANDBOX_ESCAPE")
    if raw["timed_out"]:
        problems.append("TIMEOUT")
    if isinstance(refuse, str):
        problems.append(refuse)
    elif not raw["detonated"]:
        problems.append("NOT_DETONATED")
    if exit_code != 0 and not raw["timed_out"]:
        problems.append("SANDBOX_EXIT")
    if not raw["complete"]:
        problems.append("SANDBOX_PROTOCOL")
    return obs, problems


def _drain(pipe, cap: int, sink: list, overflow: list) -> None:
    total = 0
    chunks: list[bytes] = []
    try:
        while True:
            chunk = pipe.read(65536)
            if not chunk:
                break
            if total < cap:
                take = chunk[: cap - total]
                chunks.append(take)
                total += len(take)
            if total >= cap:
                overflow.append(True)
    finally:
        sink.append(b"".join(chunks))
        pipe.close()


def _kill(proc: subprocess.Popen) -> None:
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            proc.kill()
    else:
        # Kill the checker and the sample it spawned. proc.kill() leaves the child
        # running on Windows, and that child keeps the staged folder locked.
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
            check=False,
            timeout=5,
        )
        proc.kill()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def run_capped(argv: list[str], *, timeout: float, env: dict[str, str], cwd: str | None = None, cap: int = OUTPUT_CAP):
    """Run a list of arguments. Never uses a shell. Kills the process group on timeout."""
    if not argv or any(not isinstance(item, str) or "\x00" in item for item in argv):
        raise SandboxError("UNSAFE_PATH", "refusing to run an empty or NUL-containing command")
    popen_kwargs = {}
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        env=env,
        cwd=cwd,
        shell=False,
        **popen_kwargs,
    )
    out_sink: list[bytes] = []
    err_sink: list[bytes] = []
    overflow: list[bool] = []
    assert proc.stdout is not None and proc.stderr is not None
    out_thread = threading.Thread(target=_drain, args=(proc.stdout, cap, out_sink, overflow))
    err_thread = threading.Thread(target=_drain, args=(proc.stderr, cap, err_sink, overflow))
    out_thread.start()
    err_thread.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill(proc)
    out_thread.join(timeout=5)
    err_thread.join(timeout=5)
    code = proc.returncode if proc.returncode is not None else -1
    stdout = out_sink[0] if out_sink else b""
    stderr = err_sink[0] if err_sink else b""
    return code, stdout, stderr, timed_out, bool(overflow)


def _note_overflow(obs: dict, overflow: bool) -> None:
    if not overflow:
        return
    obs["dropped_findings"].append(
        {"source": "sandbox", "severity": "block", "code": "OUTPUT_LIMIT", "detail": "sandbox output was capped"}
    )


def created_files(pinned: PinnedArtifact) -> list[str]:
    """Relative paths written during detonation. The original pinned files are not listed."""
    root = Path(pinned.staged_dir)
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        for name in filenames:
            path = Path(dirpath) / name
            if path.is_symlink():
                continue
            rel = path.relative_to(root).as_posix()
            if rel not in pinned.file_hashes:
                found.append(rel)
    return found[:30]


def host_post_scan(pinned: PinnedArtifact) -> tuple[str | None, list[dict], list[str]]:
    """Parent-side scan of the staged copy after a run. Do not trust the runner for this."""
    problem = originals_problem(pinned)
    dropped: list[dict] = []
    root = Path(pinned.staged_dir)
    created: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        for name in list(dirnames) + list(filenames):
            path = Path(dirpath) / name
            if path.is_symlink():
                dropped.append(
                    {"source": "sandbox", "severity": "block", "code": "SYMLINK_REFUSED", "detail": "symlink created during detonation"}
                )
        for name in filenames:
            path = Path(dirpath) / name
            if path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            if rel in pinned.file_hashes:
                continue
            created.append(rel)
            try:
                data = staged_bytes(pinned, rel) if rel in pinned.file_hashes else _read_new(path)
            except Exception:
                dropped.append(
                    {"source": "sandbox", "severity": "block", "code": "DROPPED_PAYLOAD", "detail": rel[:80]}
                )
                continue
            for item in scan_bytes(data, filename=rel):
                copied = dict(item)
                copied["severity"] = "block"
                copied["source"] = "sandbox"
                dropped.append(copied)
    return problem, dropped[:30], created[:30]


def _read_new(path: Path) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(path, flags)
    try:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise OSError("dropped file is larger than the install gate allows")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _apply_host(obs: dict, pinned: PinnedArtifact) -> None:
    problem, dropped, created = host_post_scan(pinned)
    obs["dropped_findings"] = list(obs.get("dropped_findings") or []) + dropped
    obs["files_inside_workdir"] = created
    if problem == "ARTIFACT_MUTATED":
        obs["artifact_mutated"] = True
    elif problem:
        obs["dropped_findings"].append(
            {"source": "sandbox", "severity": "block", "code": problem, "detail": problem}
        )


class AuditRunner:
    """Detonate a Python file in a child process. Shell and archives are refused here."""

    name = "audit"
    isolation = "subprocess-audit"

    def __init__(self) -> None:
        self.calls = 0

    def detonate(self, pinned: PinnedArtifact, *, timeout_s: float) -> dict:
        self.calls += 1
        if pinned.detonation == "shell":
            return blank_observation(
                pinned.sha256, monitor="virgil-gate-audit/refuse", detonated=False, refuse="NEEDS_CONTAINER"
            )
        if pinned.detonation != "python" or not pinned.entry_rel:
            return blank_observation(
                pinned.sha256, monitor="virgil-gate-audit/refuse", detonated=False, refuse="NOT_DETONATED"
            )
        base = Path(pinned.staged_dir).parent
        canary = base / "canary"
        result = base / "result.json"
        nonce = secrets.token_hex(16)
        token = secrets.token_bytes(16)
        canary.write_bytes(token)
        canary_inode = canary.stat().st_ino
        result.write_bytes(b"")
        result_inode = result.stat().st_ino
        argv = [
            sys.executable,
            "-I",
            str(WORKER_PATH),
            "--work",
            pinned.staged_dir,
            "--result",
            str(result),
            "--canary",
            str(canary),
            "--nonce",
            nonce,
            "--sha256",
            pinned.sha256,
            "--timeout",
            str(int(timeout_s)),
            "--exec",
            "python",
            "--entry",
            pinned.entry_rel,
            "--stdout-result",
            "0",
            "--inside-container",
            "0",
        ]
        try:
            _code, _out, err, timed_out, overflow = run_capped(
                argv, timeout=float(timeout_s) + 2.0, env=child_env(), cwd=pinned.staged_dir
            )
        except FileNotFoundError as exc:
            raise SandboxError("SANDBOX_UNAVAILABLE", f"could not start the Python checker: {exc.strerror}") from None
        obs = self._read_result(result, result_inode, nonce, pinned.sha256, timed_out, err)
        try:
            if canary.stat().st_ino != canary_inode or canary.read_bytes() != token:
                obs["canary_ok"] = False
        except OSError:
            obs["canary_ok"] = False
        _note_overflow(obs, overflow)
        _apply_host(obs, pinned)
        return obs

    def _read_result(self, result: Path, inode: int, nonce: str, sha: str, timed_out: bool, err: bytes) -> dict:
        try:
            if result.stat().st_ino != inode:
                raise SandboxError("SANDBOX_ESCAPE", "the sandbox result file was replaced")
            text = result.read_text(encoding="utf-8")
        except SandboxError:
            raise
        except OSError as exc:
            raise SandboxError("SANDBOX_PROTOCOL", "the sandbox result could not be read") from exc
        if not text.strip():
            if timed_out:
                obs = blank_observation(sha, monitor="virgil-gate-audit-worker/1", detonated=False, timed_out=True, exit_code=124)
                obs["stderr_excerpt"] = _short(err.decode("utf-8", "replace"), 200)
                return obs
            raise SandboxError("SANDBOX_PROTOCOL", "the sandbox exited without a result")
        try:
            raw = loads_strict(text)
        except InputError as exc:
            raise SandboxError("SANDBOX_PROTOCOL", "the sandbox result was not valid JSON") from exc
        if not isinstance(raw, dict):
            raise SandboxError("SANDBOX_PROTOCOL", "the sandbox result was not an object")
        reported = raw.get("nonce")
        if not isinstance(reported, str) or not hmac.compare_digest(reported, nonce):
            raise SandboxError("SANDBOX_PROTOCOL", "the sandbox result did not match this run")
        raw.pop("nonce", None)
        if timed_out:
            raw["timed_out"] = True
            raw["complete"] = False
        return raw


def _which_docker() -> str | None:
    """Find docker on PATH, including /usr/local/bin when the inherited PATH omits it."""
    path = os.environ.get("PATH", os.defpath or "")
    extra = "/usr/local/bin" + os.pathsep + "/usr/bin" + os.pathsep + "/bin"
    return shutil.which("docker", path=path + os.pathsep + extra)


def _docker_env() -> dict[str, str]:
    """Env for the docker client only. The payload does not get this, and secrets stay out."""
    env = child_env()
    env["PATH"] = os.environ.get("PATH", "") + os.pathsep + "/usr/local/bin:/usr/bin:/bin"
    for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG"):
        value = os.environ.get(key)
        if value and "\x00" not in value and "KEY" not in key:
            env[key] = value
    return env


def image_digest(image: str) -> str | None:
    if "@" not in image:
        return None
    digest = image.split("@", 1)[1]
    if len(digest) == len("sha256:") + 64 and digest.startswith("sha256:") and all(
        ch in "0123456789abcdef" for ch in digest[7:]
    ):
        return digest
    return None


def _uid_gid() -> tuple[int, int]:
    geteuid = getattr(os, "geteuid", None)
    getegid = getattr(os, "getegid", None)
    if geteuid is None or getegid is None:
        return 1000, 1000
    return int(geteuid()), int(getegid())


def _docker_host_path(path: str) -> str:
    if not os.path.isabs(path):
        raise SandboxError("UNSAFE_PATH", "internal path must be absolute")
    if any(char in path for char in ":\n\r\t,"):
        raise SandboxError("UNSAFE_PATH", "refusing a path Docker could misread as an option")
    if path.startswith("-"):
        raise SandboxError("UNSAFE_PATH", "refusing a path that starts with -")
    return path


def validate_docker_image(image: str) -> str:
    if not isinstance(image, str) or not image or image.startswith("-") or ".." in image or "--" in image:
        raise SandboxError("UNSAFE_IMAGE", "refusing that container image name")
    if any(char not in _IMAGE_RE_CHARS for char in image) or len(image) > 200:
        raise SandboxError("UNSAFE_IMAGE", "container image name has unexpected characters")
    return image


def build_docker_argv(
    *,
    image: str,
    staged_dir: str,
    worker_path: str,
    sha256: str,
    entry: str,
    exec_mode: str,
    timeout_s: int,
    uid: int,
    gid: int,
    container_name: str,
    nonce: str,
) -> list[str]:
    """Argv for ``docker run``. Pure: it does not start Docker. No shell string is built."""
    image = validate_docker_image(image)
    if exec_mode not in {"python", "shell", "inert"}:
        raise SandboxError("SANDBOX_PROTOCOL", "unknown container exec mode")
    if not container_name.startswith("virgil-gate-") or any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789-" for ch in container_name):
        raise SandboxError("UNSAFE_PATH", "refusing a container name")
    if uid <= 0 or gid < 0:
        raise SandboxError("REFUSING_ROOT", "refusing to run the container as root")
    staged = _docker_host_path(staged_dir)
    worker = _docker_host_path(worker_path)
    if any(token.startswith("-") for token in (entry, sha256, nonce)):
        raise SandboxError("UNSAFE_PATH", "refusing an argument that starts with -")
    return [
        "docker",
        "run",
        "--rm",
        "--name",
        container_name,
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        # Docker's default seccomp profile stays in force. Do not pass seccomp=unconfined.
        # A short custom profile would replace that default and allow syscalls it blocks.
        # Network is also cut off by --network=none. Prefer a rootless daemon with user namespaces.
        "--pull=never",
        "--ipc=none",
        "--pids-limit=64",
        "--memory=256m",
        "--memory-swap=256m",
        "--ulimit",
        "nofile=64:64",
        "--ulimit",
        "fsize=8388608",
        "--cpus=0.5",
        f"--user={uid}:{gid}",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=16m",
        "--tmpfs",
        "/out:rw,noexec,nosuid,nodev,size=1m",
        # Host directory, not a container tmpfs, so the host can scan files the sample creates.
        # Shell is not executed, so a dropped binary is not started by /bin/sh.
        "-v",
        f"{staged}:/work:rw",
        "-v",
        f"{worker}:/monitor/audit_worker.py:ro",
        "--workdir",
        "/work",
        image,
        "python",
        "/monitor/audit_worker.py",
        "--work",
        "/work",
        "--result",
        "/out/result.json",
        "--canary",
        "/out/canary",
        "--create-canary",
        "1",
        "--nonce",
        nonce,
        "--sha256",
        sha256,
        "--timeout",
        str(int(timeout_s)),
        "--exec",
        exec_mode,
        "--entry",
        entry or "unused",
        "--inside-container",
        "1",
        "--stdout-result",
        "1",
    ]


class DockerRunner:
    """Throwaway container, no network, capabilities dropped, not root inside."""

    name = "docker"
    isolation = "container"

    def __init__(self, image: str = DEFAULT_DOCKER_IMAGE) -> None:
        self.image = image
        self.calls = 0

    def detonate(self, pinned: PinnedArtifact, *, timeout_s: float) -> dict:
        self.calls += 1
        # Shell is not traced. Exit code alone cannot prove it stayed off the network.
        if pinned.detonation == "shell":
            return blank_observation(
                pinned.sha256, monitor="virgil-gate-docker/refuse", detonated=False, refuse="NOT_DETONATED"
            )
        if os.name == "nt":
            raise SandboxError("SANDBOX_UNAVAILABLE", "the container runner in this build supports Linux and macOS hosts")
        if pinned.detonation != "python" or not pinned.entry_rel:
            return blank_observation(
                pinned.sha256, monitor="virgil-gate-docker/refuse", detonated=False, refuse="NOT_DETONATED"
            )
        if image_digest(self.image) is None:
            return blank_observation(
                pinned.sha256, monitor="virgil-gate-docker/refuse", detonated=False, refuse="IMAGE_NOT_PINNED"
            )
        uid, gid = _uid_gid()
        if uid == 0:
            raise SandboxError("REFUSING_ROOT", "refusing to start a container while this program is running as root")
        if _which_docker() is None:
            raise SandboxError(
                "SANDBOX_UNAVAILABLE",
                "Docker is not installed, so this file was not run and the install is blocked.",
            )
        name = "virgil-gate-" + secrets.token_hex(4)
        nonce = secrets.token_hex(16)
        mode = "python" if pinned.detonation == "python" else "shell"
        argv = build_docker_argv(
            image=self.image,
            staged_dir=pinned.staged_dir,
            worker_path=str(WORKER_PATH),
            sha256=pinned.sha256,
            entry=pinned.entry_rel or "",
            exec_mode=mode,
            timeout_s=int(timeout_s),
            uid=uid,
            gid=gid,
            container_name=name,
            nonce=nonce,
        )
        timed_out = False
        try:
            code, out, err, timed_out, overflow = run_capped(
                argv, timeout=float(timeout_s) + 5.0, env=_docker_env(), cwd=None
            )
        except FileNotFoundError as exc:
            raise SandboxError("SANDBOX_UNAVAILABLE", "Docker is not installed, so nothing was run") from exc
        return self._finish(pinned, code, out, err, timed_out, overflow, nonce, name)

    def _finish(self, pinned, code, out, err, timed_out, overflow, nonce, name) -> dict:
        if timed_out:
            subprocess.run(
                ["docker", "kill", name],
                timeout=10,
                shell=False,
                capture_output=True,
                env=child_env(),
                check=False,
            )
            obs = blank_observation(
                pinned.sha256, monitor="virgil-gate-docker/1", detonated=False, timed_out=True, exit_code=124
            )
            _apply_host(obs, pinned)
            return obs
        text = out.decode("utf-8", "replace").strip()
        try:
            raw = loads_strict(text) if text else None
        except InputError:
            raw = None
        if not isinstance(raw, dict):
            hint = err.decode("utf-8", "replace").strip().splitlines()
            tail = hint[-1][:180] if hint else f"docker exited {code}"
            lowered = tail.lower()
            if "cannot connect" in lowered or "daemon" in lowered or "not found" in lowered or code == 127:
                raise SandboxError("SANDBOX_UNAVAILABLE", f"Docker did not run the sandbox ({tail})")
            raise SandboxError("SANDBOX_PROTOCOL", f"container did not return a sandbox report ({tail})")
        reported = raw.get("nonce")
        if not isinstance(reported, str) or not hmac.compare_digest(reported, nonce):
            raise SandboxError("SANDBOX_PROTOCOL", "container report did not match this run")
        raw.pop("nonce", None)
        if code not in (0, None) and raw.get("exit_code") == 0 and not raw.get("timed_out"):
            raw["exit_code"] = code if isinstance(code, int) and code > 0 else 1
        _note_overflow(raw, overflow)
        _apply_host(raw, pinned)
        return raw


class PluginRunner:
    """An operator-supplied sandbox program. It is only started after an explicit opt-in."""

    name = "plugin"
    isolation = "external"

    def __init__(self, argv: list[str]) -> None:
        if not argv or not all(isinstance(item, str) for item in argv):
            raise InputError("BAD_ARGUMENTS", "plugin command must be a list of arguments")
        if any("\x00" in item or "\n" in item or "\r" in item for item in argv):
            raise InputError("BAD_ARGUMENTS", "plugin command contains a control character")
        if argv[0].startswith("-"):
            raise InputError("BAD_ARGUMENTS", "plugin program must not start with -")
        self.argv = list(argv)
        self.calls = 0

    def detonate(self, pinned: PinnedArtifact, *, timeout_s: float) -> dict:
        self.calls += 1
        if pinned.staged_dir.startswith("-"):
            raise SandboxError("UNSAFE_PATH", "refusing a staged path that starts with -")
        argv = [
            *self.argv,
            "--artifact",
            pinned.staged_dir,
            "--sha256",
            pinned.sha256,
            "--kind",
            pinned.kind,
        ]
        try:
            code, out, err, timed_out, overflow = run_capped(
                argv, timeout=float(timeout_s), env=child_env(), cwd=pinned.staged_dir
            )
        except FileNotFoundError as exc:
            raise SandboxError("SANDBOX_UNAVAILABLE", f"the external sandbox program was not found: {exc.strerror}") from None
        if timed_out:
            obs = blank_observation(
                pinned.sha256, monitor="external", detonated=False, timed_out=True, exit_code=124
            )
            _apply_host(obs, pinned)
            return obs
        try:
            raw = loads_strict(out.decode("utf-8", "replace").strip())
        except (InputError, UnicodeError) as exc:
            raise SandboxError("SANDBOX_PROTOCOL", "external sandbox did not return JSON") from exc
        if not isinstance(raw, dict):
            raise SandboxError("SANDBOX_PROTOCOL", "external sandbox did not return an object")
        if code not in (0, None) and raw.get("exit_code") == 0 and not raw.get("timed_out"):
            raw["exit_code"] = code if isinstance(code, int) and not isinstance(code, bool) and code > 0 else 1
        if err and not raw.get("stderr_excerpt"):
            raw["stderr_excerpt"] = _short(err.decode("utf-8", "replace"), 200)
        _note_overflow(raw, overflow)
        _apply_host(raw, pinned)
        return raw
