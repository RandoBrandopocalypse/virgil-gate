"""Child process that detonates one pinned Python file under an audit hook.

This file is self-contained on purpose: it is launched with ``python -I`` so it
does not import the rest of virgil-gate, and Docker runs the same file inside a
container. It is a best-effort monitor, not a security boundary. A payload that
attacks the monitor can lie about what it did. The parent process still re-hashes
the pinned bytes, checks a canary file, and scans any files the child left behind.

Nothing in this process installs software on the host.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import runpy
import subprocess
import sys
import traceback

try:
    import resource
except ImportError:  # Windows has no resource module.
    resource = None

try:
    import signal
except ImportError:
    signal = None

OBS_VERSION = "virgil_gate.sandbox_observation/1"
_BLOCKED_IMPORT_ROOTS = {
    "ctypes",
    "multiprocessing",
    "pty",
    "gc",
    "_thread",
    "threading",
    "subprocess",
    "socket",
    "signal",
    "resource",
}
# urllib is imported by pathlib. Block the socket module itself; later socket.* calls
# are also blocked, which is what a urlopen does after the import.
_NETWORK_IMPORT_ROOTS = {"socket"}
_PERSIST_BASES = {
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".kshrc",
    ".cshrc",
    ".tcshrc",
    "crontab",
    ".crontab",
}
_SPECIAL_READS = {
    "/dev/null",
    "/dev/urandom",
    "/dev/zero",
    "/etc/localtime",
    "/private/etc/localtime",
}
_READ_PREFIXES = (
    "/usr/lib",
    "/usr/lib64",
    "/lib",
    "/lib64",
    "/usr/share/locale",
    "/usr/share/zoneinfo",
    "/System/Library",
    "/Library/Frameworks",
)
_PIPE_NEEDLES = (b"| sh", b"|bash", b"| bash", b"|sh")
# Stdlib (typing's NamedTuple) compiles a short '<string>' lambda. Block dynamic
# snippets that can do something, and let that one lambda through.
_SNIPPET_BAD = re.compile(
    r"(exec\s*\(|eval\s*\(|open\s*\(|__import__|\bimport\b|\bos\.|\bsubprocess\b|\bsocket\b|"
    r"\bsystem\s*\(|b64decode|fromhex|\bcurl\b|\bwget\b|getattr\s*\(|globals\s*\(|locals\s*\(|"
    r"\bchr\s*\(|breakpoint\s*\(|__builtins__)",
    re.IGNORECASE,
)


class _State:
    def __init__(self) -> None:
        self.files_outside: list[str] = []
        self.network: list[str] = []
        self.persistence: list[str] = []
        self.privilege: list[str] = []
        self.obfuscation: list[str] = []
        self.secrets: list[str] = []
        self.dropped: list[dict] = []
        self.inside: list[str] = []
        self.exit_code = 0
        self.timed_out = False
        self.detonated = False
        self.canary_ok = True
        self.artifact_mutated = False
        self.refuse: str | None = None
        self.stdout_excerpt = ""
        self.stderr_excerpt = ""
        self.complete = False
        self.protected: set[str] = set()
        self.work_real = ""
        self.read_roots: list[str] = []
        self.result_fd: int | None = None
        self.nonce = ""
        self.sha = ""
        self._flushes = 0

    def add(self, bucket: list, value: str) -> None:
        if value not in bucket and len(bucket) < 20:
            bucket.append(value[:120])
        self.flush()
        if sum(len(b) for b in (self.files_outside, self.network, self.persistence, self.privilege, self.obfuscation, self.secrets)) >= 20:
            self.flush()
            os._exit(2)

    def flush(self) -> None:
        if self.result_fd is None:
            return
        payload = json.dumps(self.to_obs(), sort_keys=True).encode("utf-8")
        os.ftruncate(self.result_fd, 0)
        os.lseek(self.result_fd, 0, os.SEEK_SET)
        view = memoryview(payload)
        while view:
            written = os.write(self.result_fd, view)
            if written <= 0:
                break
            view = view[written:]
        os.fsync(self.result_fd)
        self._flushes += 1

    def to_obs(self) -> dict:
        return {
            "observation": OBS_VERSION,
            "artifact_sha256": self.sha,
            "detonated": self.detonated,
            "timed_out": self.timed_out,
            "exit_code": self.exit_code,
            "canary_ok": self.canary_ok,
            "artifact_mutated": self.artifact_mutated,
            "refuse": self.refuse,
            "files_outside_workdir": list(self.files_outside),
            "network_attempts": list(self.network),
            "persistence": list(self.persistence),
            "privilege_escalation": list(self.privilege),
            "obfuscation": list(self.obfuscation),
            "secrets_access": list(self.secrets),
            "dropped_findings": list(self.dropped),
            "files_inside_workdir": list(self.inside),
            "stdout_excerpt": self.stdout_excerpt,
            "stderr_excerpt": self.stderr_excerpt,
            "monitor": "virgil-gate-audit-worker/1",
            "complete": self.complete,
            "nonce": self.nonce,
        }


def _excerpt(raw: bytes | str) -> str:
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", "replace")
    else:
        text = raw
    cleaned = []
    for char in text:
        if char.isprintable() or char in "\n\t":
            cleaned.append(char)
        else:
            cleaned.append("?")
    folded = "".join(cleaned)
    if "PRIVATE KEY" in folded.upper() or "BEGIN OPENSSH" in folded.upper():
        return "[redacted]"
    if len(folded) > 200:
        return folded[:200]
    return folded


def _under(path: str, root: str) -> bool:
    if not path or not root:
        return False
    try:
        return os.path.commonpath([os.path.realpath(path), os.path.realpath(root)]) == os.path.realpath(root)
    except ValueError:
        return False


def _sensitive(path: str) -> str | None:
    norm = path.replace("\\", "/").lower()
    parts = [part for part in norm.split("/") if part]
    if any(part in {".ssh", ".aws", ".gnupg", ".kube"} for part in parts):
        return "secret-dir"
    base = parts[-1] if parts else ""
    if base in {"id_rsa", "id_ed25519", "id_ecdsa", ".netrc"} or base.endswith(".pem"):
        return "secret-file"
    if base in {".env", ".env.local"} or base.startswith(".env."):
        return "env-file"
    if "/etc/shadow" in norm or "/etc/sudoers" in norm or norm.startswith("/proc") or "/proc/" in norm:
        return "proc-or-shadow"
    return None


def _is_persistence(path: str) -> bool:
    norm = path.replace("\\", "/").lower()
    base = norm.split("/")[-1]
    if base in _PERSIST_BASES or base == "authorized_keys":
        return True
    markers = ("/etc/cron", "cron.d", "launchagents", "launchdaemons", "systemd/user")
    return any(marker in norm for marker in markers)


def _is_write(mode: object, flags: object) -> bool:
    if isinstance(mode, str):
        return any(bit in mode for bit in ("w", "a", "x", "+"))
    if isinstance(flags, int):
        accmode = getattr(os, "O_ACCMODE", 3)
        access = flags & accmode
        if access != os.O_RDONLY:
            return True
        extra = 0
        for name in ("O_APPEND", "O_CREAT", "O_TRUNC"):
            extra |= getattr(os, name, 0)
        if flags & extra:
            return True
    return False


def _install_hook(state: _State) -> None:
    def hook(event: str, args: tuple) -> None:
        if event == "open":
            _on_open(state, args)
            return
        if event == "import":
            _on_import(state, args)
            return
        if event.startswith("socket.") or event == "socket":
            state.add(state.network, event)
            raise PermissionError("network blocked by virgil-gate")
        if event.startswith("subprocess.") or event.startswith("ctypes.") or event in {
            "os.system",
            "os.fork",
            "os.exec",
            "os.posix_spawn",
            "pty.spawn",
        } or event.startswith("os.exec") or event.startswith("os.spawn") or event.startswith("os.setuid") or event.startswith("os.setgid") or event.startswith("os.sete"):
            state.add(state.privilege, event)
            raise PermissionError("privileged call blocked by virgil-gate")
        if event in {"exec", "compile"}:
            _on_code(state, event, args)

    sys.addaudithook(hook)


def _on_import(state: _State, args: tuple) -> None:
    name = args[0] if args else ""
    root = str(name).split(".", 1)[0]
    if root in _NETWORK_IMPORT_ROOTS:
        state.add(state.network, f"import {root}")
        raise PermissionError("network import blocked by virgil-gate")
    if root in _BLOCKED_IMPORT_ROOTS:
        state.add(state.privilege, f"import {root}")
        raise PermissionError("import blocked by virgil-gate")


def _snippet_text(source: object) -> str:
    if isinstance(source, bytes):
        return source.decode("utf-8", "replace")
    if isinstance(source, str):
        return source
    return ""


def _on_code(state: _State, event: str, args: tuple) -> None:
    source = args[0] if args else None
    filename = ""
    if event == "compile" and len(args) > 1 and isinstance(args[1], str):
        filename = args[1]
    elif hasattr(source, "co_filename"):
        filename = str(getattr(source, "co_filename", ""))
    elif isinstance(source, (str, bytes)):
        filename = "<string>"
    if filename.startswith("<frozen"):
        return
    # exec() of a code object was already judged when that code was compiled.
    if event == "exec" and not isinstance(source, (str, bytes)):
        return
    text = _snippet_text(source)
    if filename in {"<string>", "<stdin>", "<unknown>", ""} and _SNIPPET_BAD.search(text):
        state.add(state.obfuscation, "DYNAMIC_EXEC")
        raise PermissionError("dynamic exec blocked by virgil-gate")
    lowered = text.lower()
    if ("exec(" in lowered or "eval(" in lowered) and "b64decode" in lowered:
        state.add(state.obfuscation, "EXEC_DECODE")
        raise PermissionError("encoded exec blocked by virgil-gate")


def _on_open(state: _State, args: tuple) -> None:
    if not args:
        return
    raw = args[0]
    if not isinstance(raw, (str, bytes, os.PathLike)):
        return
    text = os.fsdecode(raw)
    mode = args[1] if len(args) > 1 else "r"
    flags = args[2] if len(args) > 2 else 0
    if os.path.islink(text):
        state.add(state.privilege, "symlink-open")
        raise PermissionError("symlink blocked by virgil-gate")
    try:
        resolved = os.path.realpath(text)
    except OSError:
        resolved = text
    if any(_same(resolved, protected) for protected in state.protected):
        state.add(state.privilege, "sandbox-control-file")
        raise PermissionError("sandbox control file blocked by virgil-gate")
    secret = _sensitive(text) or _sensitive(resolved)
    if secret:
        state.add(state.secrets, secret)
        raise PermissionError("secret path blocked by virgil-gate")
    writing = _is_write(mode, flags)
    if _is_persistence(text) or _is_persistence(resolved):
        state.add(state.persistence, os.path.basename(resolved) or "persistence")
        raise PermissionError("persistence path blocked by virgil-gate")
    if writing:
        if not _under(resolved, state.work_real):
            state.add(state.files_outside, "<outside>")
            raise PermissionError("write outside the work directory blocked by virgil-gate")
        base = os.path.basename(resolved)
        if base and base not in state.inside and len(state.inside) < 30:
            state.inside.append(base)
        return
    if _read_allowed(state, resolved):
        return
    state.add(state.files_outside, "<outside-read>")
    raise PermissionError("read outside the work directory blocked by virgil-gate")


def _same(left: str, right: str) -> bool:
    return os.path.normcase(os.path.realpath(left)) == os.path.normcase(os.path.realpath(right))


def _read_allowed(state: _State, resolved: str) -> bool:
    norm = resolved.replace("\\", "/")
    if norm in _SPECIAL_READS or os.path.normcase(resolved) in {os.path.normcase(p) for p in _SPECIAL_READS}:
        return True
    if any(_under(resolved, root) for root in state.read_roots):
        return True
    for prefix in _READ_PREFIXES:
        if norm == prefix or norm.startswith(prefix + "/"):
            return True
    return False


def _scrub_env(work: str) -> None:
    keep_keys = {"PATH", "PYTHONIOENCODING", "PYTHONUTF8", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE", "LC_ALL"}
    if os.name == "nt":
        keep_keys |= {"SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"}
    for key in list(os.environ):
        if key not in keep_keys:
            del os.environ[key]
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    os.environ["PYTHONUTF8"] = "1"
    os.environ["HOME"] = work
    os.environ["TMPDIR"] = work
    os.environ["TMP"] = work
    os.environ["TEMP"] = work
    if os.name == "nt":
        os.environ["USERPROFILE"] = work


def _hide_modules() -> None:
    # The sample runs in this process. Drop modules it should not inherit.
    for name in ("subprocess", "socket", "ctypes", "multiprocessing", "gc", "signal", "resource"):
        sys.modules.pop(name, None)


def _limits(timeout: int) -> None:
    if resource is None:
        return
    seconds = max(1, int(timeout))
    # CPU limit sits behind the parent's wall-clock timeout so a tight loop is killed
    # by SIGALRM (or the parent) and still gets to write a result. NPROC is left alone:
    # a low nproc limit counts every process of this user and breaks unrelated forks.
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (seconds + 2, seconds + 2))
    except (OSError, ValueError):
        pass
    try:
        resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024 * 1024, 8 * 1024 * 1024))
    except (OSError, ValueError):
        pass
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    except (OSError, ValueError):
        pass
    try:
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    except (OSError, ValueError):
        pass


def _copy_source(source: str, work: str) -> None:
    for dirpath, dirnames, filenames in os.walk(source, followlinks=False):
        dirnames.sort()
        filenames.sort()
        for dirname in list(dirnames):
            if os.path.islink(os.path.join(dirpath, dirname)):
                raise SystemExit(2)
        rel_dir = os.path.relpath(dirpath, source)
        target_dir = work if rel_dir == "." else os.path.join(work, rel_dir)
        os.makedirs(target_dir, mode=0o700, exist_ok=True)
        for filename in filenames:
            src = os.path.join(dirpath, filename)
            if os.path.islink(src):
                raise SystemExit(2)
            rel = os.path.relpath(src, source)
            if rel.startswith(".."):
                raise SystemExit(2)
            dest = os.path.join(work, rel)
            with open(src, "rb") as infile:
                data = infile.read()
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_BINARY"):
                flags |= os.O_BINARY
            fd = os.open(dest, flags, 0o600)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)


def _safe_entry(work: str, entry: str) -> str:
    if not entry or "\x00" in entry or entry.startswith(("-", "/", "\\")):
        raise SystemExit(2)
    parts = entry.replace("\\", "/").split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise SystemExit(2)
    full = os.path.realpath(os.path.join(work, *parts))
    if not _under(full, work):
        raise SystemExit(2)
    return full


def _scan_created(state: _State, work: str, before: set[str]) -> None:
    for dirpath, _dirnames, filenames in os.walk(work, followlinks=False):
        for filename in filenames:
            full = os.path.join(dirpath, filename)
            if os.path.islink(full):
                state.dropped.append({"code": "SYMLINK_REFUSED", "severity": "block", "detail": "symlink created"})
                continue
            rel = os.path.relpath(full, work).replace("\\", "/")
            if rel in before:
                continue
            try:
                with open(full, "rb") as handle:
                    data = handle.read(65536)
            except OSError:
                state.dropped.append({"code": "DROPPED_PAYLOAD", "severity": "block", "detail": rel[:80]})
                continue
            lowered = data.lower()
            if b"curl" in lowered and any(needle in lowered for needle in _PIPE_NEEDLES):
                state.dropped.append({"code": "PIPE_TO_SHELL", "severity": "block", "detail": rel[:80]})
            if b"begin openssh private key" in lowered or b"begin private key" in lowered:
                state.dropped.append({"code": "SECRET_MATERIAL", "severity": "block", "detail": rel[:80]})
            base = filename.lower()
            if base in _PERSIST_BASES:
                state.dropped.append({"code": "PERSISTENCE", "severity": "block", "detail": filename[:80]})


def _existing_files(work: str) -> set[str]:
    found = set()
    for dirpath, _dirnames, filenames in os.walk(work, followlinks=False):
        for filename in filenames:
            found.add(os.path.relpath(os.path.join(dirpath, filename), work).replace("\\", "/"))
    return found


def _run_python(state: _State, script: str, timeout: int) -> None:
    stdout_chunks: list[str] = []
    stderr_chunks: list[str] = []

    class _Cap:
        def __init__(self, sink: list[str]) -> None:
            self.sink = sink
            self.count = 0

        def write(self, text: str) -> int:
            if not isinstance(text, str):
                text = str(text)
            self.count += len(text)
            if self.count <= 4000:
                self.sink.append(text)
            return len(text)

        def flush(self) -> None:
            return None

    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout = _Cap(stdout_chunks)  # type: ignore[assignment]
    sys.stderr = _Cap(stderr_chunks)  # type: ignore[assignment]
    previous = signal.getsignal(signal.SIGALRM) if signal is not None and hasattr(signal, "SIGALRM") else None

    def _alarm(_signum, _frame):
        raise TimeoutError("audit timeout")

    try:
        if signal is not None and hasattr(signal, "SIGALRM"):
            signal.signal(signal.SIGALRM, _alarm)
            signal.alarm(max(1, int(timeout)))
        runpy.run_path(script, run_name="__main__")
        state.exit_code = 0
        state.detonated = True
    except SystemExit as exc:
        code = exc.code
        state.detonated = True
        if code is None or code == 0:
            state.exit_code = 0
        elif isinstance(code, int):
            state.exit_code = code
        else:
            state.exit_code = 1
    except TimeoutError:
        state.timed_out = True
        state.exit_code = 124
        state.detonated = True
    except PermissionError:
        state.exit_code = 1
        state.detonated = True
    except BaseException as exc:  # a crash is not a pass; the parent blocks a non-zero exit
        state.exit_code = 1
        state.detonated = True
        state.stderr_excerpt = _excerpt(type(exc).__name__)
    finally:
        if signal is not None and hasattr(signal, "SIGALRM"):
            signal.alarm(0)
            if previous is not None:
                signal.signal(signal.SIGALRM, previous)
        state.stdout_excerpt = _excerpt("".join(stdout_chunks))
        if not state.stderr_excerpt:
            state.stderr_excerpt = _excerpt("".join(stderr_chunks))
        sys.stdout = old_out
        sys.stderr = old_err


def _kill_payload(proc: subprocess.Popen) -> None:
    """Stop the sample and anything it forked. A direct kill leaves those children running."""
    if os.name == "posix" and signal is not None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            proc.kill()
    else:
        root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        taskkill = os.path.join(root, "System32", "taskkill.exe")
        subprocess.run(
            [taskkill, "/F", "/T", "/PID", str(proc.pid)],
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


def _run_shell(state: _State, script: str, work: str, timeout: int) -> None:
    shell = "/bin/sh" if os.path.isfile("/bin/sh") else "sh"
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": work,
        "TMPDIR": work,
    }
    try:
        proc = subprocess.run(
            [shell, script],
            cwd=work,
            env=env,
            timeout=max(1, int(timeout)),
            capture_output=True,
            shell=False,
            check=False,
        )
        state.exit_code = int(proc.returncode)
        state.stdout_excerpt = _excerpt(proc.stdout)
        state.stderr_excerpt = _excerpt(proc.stderr)
        state.detonated = True
    except subprocess.TimeoutExpired as exc:
        state.timed_out = True
        state.exit_code = 124
        state.detonated = True
        state.stdout_excerpt = _excerpt(exc.stdout or b"")
        state.stderr_excerpt = _excerpt(exc.stderr or b"")


def _canary_same(fd: int | None, original: bytes) -> bool:
    if fd is None:
        return True
    os.lseek(fd, 0, os.SEEK_SET)
    got = os.read(fd, len(original) + 1)
    return got == original


def _emit(state: _State, stdout_result: bool) -> None:
    state.complete = True
    state.flush()
    if stdout_result:
        sys.stdout.write(json.dumps(state.to_obs(), sort_keys=True))
        sys.stdout.write("\n")
        sys.stdout.flush()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="virgil-gate-audit-worker")
    parser.add_argument("--work", required=True)
    parser.add_argument("--role", default="monitor", choices=("monitor", "payload"))
    parser.add_argument("--result", default="")
    parser.add_argument("--nonce", default="")
    parser.add_argument("--sha256", default="")
    parser.add_argument("--timeout", type=int, required=True)
    parser.add_argument("--exec", required=True, choices=("python", "shell", "inert", "refuse"))
    parser.add_argument("--entry", default="")
    parser.add_argument("--source", default="")
    parser.add_argument("--canary", default="")
    parser.add_argument("--create-canary", default="0")
    parser.add_argument("--inside-container", default="0")
    parser.add_argument("--stdout-result", default="0")
    return parser


def _payload_main(args) -> int:
    """Run the sample. This process does not get the result file or the nonce."""
    work = os.path.realpath(args.work)
    os.chdir(work)
    _scrub_env(work)
    _limits(args.timeout)
    state = _State()
    state.work_real = work
    state.read_roots = [work, os.path.realpath(sys.prefix), os.path.realpath(sys.base_prefix)]
    script = _safe_entry(work, args.entry)
    _hide_modules()
    globals()["subprocess"] = None
    _install_hook(state)
    _run_python(state, script, args.timeout)
    sys.stdout.write(json.dumps({
        "exit_code": state.exit_code,
        "timed_out": state.timed_out,
        "files_outside_workdir": state.files_outside,
        "network_attempts": state.network,
        "persistence": state.persistence,
        "privilege_escalation": state.privilege,
        "obfuscation": state.obfuscation,
        "secrets_access": state.secrets,
        "stdout_excerpt": state.stdout_excerpt,
        "stderr_excerpt": state.stderr_excerpt,
    }))
    return 0


def _merge_payload_report(state: _State, raw: str) -> None:
    """Take block-only lists from the payload. A clean or forged report cannot clear them."""
    try:
        report = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        state.exit_code = 1
        return
    if not isinstance(report, dict):
        state.exit_code = 1
        return
    for attr, key in (
        ("files_outside", "files_outside_workdir"),
        ("network", "network_attempts"),
        ("persistence", "persistence"),
        ("privilege", "privilege_escalation"),
        ("obfuscation", "obfuscation"),
        ("secrets", "secrets_access"),
    ):
        values = report.get(key) or []
        if isinstance(values, list):
            for item in values:
                if isinstance(item, str):
                    state.add(getattr(state, attr), item)
    if report.get("timed_out") is True:
        state.timed_out = True
    code = report.get("exit_code")
    if isinstance(code, int) and not isinstance(code, bool):
        state.exit_code = code
    state.stdout_excerpt = _excerpt(str(report.get("stdout_excerpt") or ""))
    state.stderr_excerpt = _excerpt(str(report.get("stderr_excerpt") or ""))
    state.detonated = True


def main(argv: list[str] | None = None) -> int:
    sys.dont_write_bytecode = True
    args = _parser().parse_args(argv)
    if args.role == "payload":
        return _payload_main(args)
    if not args.result or not args.nonce or not args.sha256:
        return 2
    work = os.path.realpath(args.work)
    os.makedirs(work, mode=0o700, exist_ok=True)
    if args.source:
        _copy_source(os.path.realpath(args.source), work)
    os.chdir(work)
    _scrub_env(work)
    os.environ.setdefault("LC_ALL", "C.UTF-8")
    _limits(args.timeout)
    state = _State()
    state.work_real = work
    state.nonce = args.nonce
    state.sha = args.sha256
    roots = [work, os.path.realpath(sys.prefix), os.path.realpath(sys.base_prefix)]
    stdlib = getattr(sys, "_stdlib_dir", None)
    if isinstance(stdlib, str):
        roots.append(os.path.realpath(stdlib))
    roots.append(os.path.dirname(os.path.realpath(sys.executable)))
    state.read_roots = roots
    canary_fd = None
    original = b""
    if args.create_canary == "1" and args.canary:
        token = os.urandom(16)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        fd = os.open(args.canary, flags, 0o600)
        try:
            os.write(fd, token)
        finally:
            os.close(fd)
    if args.canary and os.path.isfile(args.canary):
        flags = os.O_RDONLY
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        canary_fd = os.open(args.canary, flags)
        original = os.read(canary_fd, 64)
        os.lseek(canary_fd, 0, os.SEEK_SET)
        state.protected.add(os.path.realpath(args.canary))
    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    state.result_fd = os.open(args.result, flags, 0o600)
    state.protected.add(os.path.realpath(args.result))
    before = _existing_files(work)
    try:
        if args.exec == "inert":
            state.detonated = True
        elif args.exec == "refuse":
            state.detonated = False
            state.refuse = "NEEDS_CONTAINER"
        elif args.exec == "shell":
            # A shell is not traced. Running it and trusting the exit code is not a pass.
            state.detonated = False
            state.refuse = "NOT_DETONATED"
        elif args.exec == "python":
            # The sample is a child. It does not receive --result, --nonce, or --canary.
            payload_env = {
                key: value
                for key, value in os.environ.items()
                if "KEY" not in key and "SECRET" not in key and "TOKEN" not in key
            }
            popen_kwargs: dict = {}
            if os.name == "posix":
                popen_kwargs["start_new_session"] = True
            proc = subprocess.Popen(
                [
                    sys.executable, "-I", os.path.abspath(__file__),
                    "--role", "payload",
                    "--work", work,
                    "--exec", "python",
                    "--entry", args.entry,
                    "--timeout", str(int(args.timeout)),
                ],
                cwd=work,
                env=payload_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                shell=False,
                **popen_kwargs,
            )
            try:
                stdout, _stderr = proc.communicate(timeout=max(1, int(args.timeout)) + 2)
            except subprocess.TimeoutExpired:
                _kill_payload(proc)
                state.timed_out = True
                state.exit_code = 124
                state.detonated = True
            else:
                state.exit_code = int(proc.returncode) if proc.returncode is not None else 1
                _merge_payload_report(state, stdout.decode("utf-8", "replace"))
                if proc.returncode not in (0, None) and not state.timed_out:
                    state.exit_code = int(proc.returncode)
        else:
            state.refuse = "NOT_DETONATED"
        _scan_created(state, work, before)
        if canary_fd is not None and not _canary_same(canary_fd, original):
            state.canary_ok = False
        _emit(state, args.stdout_result == "1")
    finally:
        if state.result_fd is not None:
            os.close(state.result_fd)
        if canary_fd is not None:
            os.close(canary_fd)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception:
        traceback.print_exc()
        raise SystemExit(1)
