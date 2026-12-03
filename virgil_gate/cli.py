"""Command line.

    python -m virgil_gate stage --contract C.json --request R.json [--as-of ISO]
    python -m virgil_gate install check --artifact FILE
    python -m virgil_gate install verify --artifact FILE --receipt receipt.json

Exit codes:
  0  STAGED        a plan or an install approval is waiting for a person (nothing installed)
  2  GAP_REQUIRED  stage only: something required is null or unverified
  3  REFUSED       stage refusal, or install BLOCKED (the safe default)
  4  INPUT_ERROR   bad arguments, unreadable file, invalid JSON, naive --as-of

Output is JSON on stdout. Input errors are one line of JSON.
The install commands never install and never run a shell command you pass in.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .canonical import InputError, load_json_file, parse_aware_utc
from .gate import GAP_REQUIRED, REFUSED, STAGED, stage
from .install_gate import check_install, verify_install
from .install_limits import DEFAULT_TIMEOUT_S, DEFAULT_TTL_S
from .install_sandbox import DEFAULT_DOCKER_IMAGE, DEFAULT_SINKHOLE_IMAGE

EXIT = {STAGED: 0, GAP_REQUIRED: 2, REFUSED: 3, "BLOCKED": 3}
EXIT_INPUT_ERROR = 4
DEFAULT_KEY_ENV = "VIRGIL_GATE_HMAC_KEY"
_KEY_FD_ENV = "VIRGIL_GATE_KEY_FD"
_KEY_ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_SECRET_ENV = re.compile(r"(KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL)", re.IGNORECASE)
_KEY_ENV_DENY = {"PATH", "HOME", "LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "DOCKER_HOST", "DOCKER_CONTEXT"}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _input_error(code: str, message: str) -> int:
    print(json.dumps({"status": "INPUT_ERROR", "code": code, "reason": message,
                      "staged_actions": [], "executed": False, "installed": False}, separators=(",", ":")))
    return EXIT_INPUT_ERROR


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # one-line JSON instead of argparse's exit 2 (2 means GAP here)
        raise InputError("BAD_ARGUMENTS", message)


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog="virgil_gate", description="Stage-only safety gate. It never installs.")
    sub = p.add_subparsers(dest="command", required=True, parser_class=_Parser)
    s = sub.add_parser("stage", help="check a contract + request and stage a plan (never executes)")
    s.add_argument("--contract", required=True, help="path to signed source-check.handoff/1 contract JSON")
    s.add_argument("--request", required=True, help="path to virgil_gate.request/1 JSON")
    s.add_argument("--as-of", default=None,
                   help="ISO-8601 time WITH timezone (e.g. 2026-11-29T03:00:00Z). Default: current UTC time.")
    s.add_argument("--key-env", default=DEFAULT_KEY_ENV,
                   help=f"name of the env var holding the HMAC key (default {DEFAULT_KEY_ENV})")
    s.add_argument("--compact", action="store_true", help="print one-line JSON")

    inst = sub.add_parser("install", help="check a download or folder before anyone installs it")
    isub = inst.add_subparsers(dest="install_command", required=True, parser_class=_Parser)
    check = isub.add_parser("check", help="fingerprint a file, sandbox it, and stage a yes/no for a person")
    verify = isub.add_parser("verify", help="confirm a saved approval still matches the file (does not install)")
    for cmd in (check, verify):
        cmd.add_argument("--as-of", default=None, help="ISO-8601 time WITH timezone. Default: current UTC time.")
        cmd.add_argument("--key-env", default=DEFAULT_KEY_ENV,
                         help=f"name of the env var holding the HMAC key (default {DEFAULT_KEY_ENV})")
        cmd.add_argument("--key-file", default=None,
                         help="read the HMAC key from this file instead of the environment")
        cmd.add_argument("--key-fd", type=int, default=None,
                         help="read the HMAC key from this inherited file descriptor (3 or higher), then close it")
        cmd.add_argument("--compact", action="store_true", help="print one-line JSON")
        cmd.add_argument("--artifact", default=None, help="file or folder to check (a skill folder is a folder)")
    # dest must not be "command": that name belongs to the subparser.
    check.add_argument("--command", dest="install_text", default=None,
                       help="install command text to reject or record. It is never run.")
    check.add_argument("--kind", default=None, help="optional: file, skill-folder, archive, wheel, or zip")
    check.add_argument("--sha256", default=None, help="expected sha256 of the file or folder fingerprint")
    check.add_argument("--runner", default="docker", choices=("docker", "plugin"),
                       help="docker (default) or plugin")
    check.add_argument("--plugin-cmd", default=None, help="program that is the external sandbox (only with --trust-external-sandbox)")
    check.add_argument("--trust-external-sandbox", action="store_true",
                       help="run --plugin-cmd. You are trusting that program to report what it saw.")
    check.add_argument("--image", default=DEFAULT_DOCKER_IMAGE, help="digest-pinned container image for --runner docker")
    check.add_argument("--sinkhole-image", default=DEFAULT_SINKHOLE_IMAGE,
                       help="digest-pinned image that logs network attempts for --runner docker")
    check.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_S, help="seconds before the sandbox is a block")
    check.add_argument("--ttl", type=int, default=DEFAULT_TTL_S, help="seconds the approval stays valid (default 24 hours)")
    check.add_argument("--out", default=None, help="write the signed receipt JSON to this path")
    verify.add_argument("--receipt", required=True, help="signed receipt JSON from install check")
    verify.add_argument("--ack", default=None, help="the receipt_sha256 a person copied, to record their yes")
    verify.add_argument("--ack-file", default=None, help="file containing the receipt_sha256")
    verify.add_argument("--require-ack", action=argparse.BooleanOptionalAction, default=True,
                        help="a yes is required (default). Pass --no-require-ack to check the receipt only.")
    verify.add_argument("--require-container", action=argparse.BooleanOptionalAction, default=True,
                        help="only a container approval verifies (default). Pass --no-require-container to allow another.")
    verify.add_argument("--emit", default=None, help="copy the exact approved bytes into this empty folder. This does not install them.")
    return p


def _atomic_write(path: str, text: str) -> None:
    """Write the receipt without following a symlink, including a dangling one or a planted ``*.tmp``."""
    target = Path(path)
    if os.path.islink(target):
        raise InputError("SYMLINK_REFUSED", "refusing to write a receipt through a symlink")
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".virgil-receipt-", dir=parent)
    try:
        data = text.encode("utf-8")
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise InputError("FILE_UNREADABLE", "could not finish writing the receipt")
            view = view[written:]
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        else:
            os.chmod(tmp_name, 0o600)
    finally:
        os.close(fd)
    try:
        if os.path.islink(target):
            raise InputError("SYMLINK_REFUSED", "refusing to write a receipt through a symlink")
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _cmd_stage(args) -> int:
    as_of = _utcnow() if args.as_of is None else parse_aware_utc(args.as_of, "--as-of")
    contract = load_json_file(args.contract)
    request = load_json_file(args.request)
    hmac_key = _read_key(args.key_env)
    result = stage(contract, request, as_of=as_of, hmac_key=hmac_key)
    print(json.dumps(result, indent=None if args.compact else 2, ensure_ascii=False))
    return EXIT[result["status"]]


def _ack(args) -> str | None:
    if args.ack and args.ack_file:
        raise InputError("BAD_ARGUMENTS", "pass --ack or --ack-file, not both")
    if args.ack_file:
        try:
            return Path(args.ack_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise InputError("FILE_UNREADABLE", f"cannot read {args.ack_file}: {exc.strerror}") from None
    if args.ack:
        return args.ack.strip()
    return None


def _read_key(name: str) -> bytes | None:
    if not _KEY_ENV_NAME.match(name) or name in _KEY_ENV_DENY:
        raise InputError("BAD_ARGUMENTS", "that --key-env name is not allowed")
    # os.environ.pop does not change /proc/<pid>/environ. The entry point re-execs
    # without the key and leaves the bytes in a pipe that is read only after children exit.
    if _SIGNER is not None:
        return _take_from_signer()
    if os.environ.get(_KEY_FD_ENV):
        return _take_key_fd()
    key_text = os.environ.pop(name, None)
    if name != DEFAULT_KEY_ENV:
        os.environ.pop(DEFAULT_KEY_ENV, None)
    return key_text.encode("utf-8") if key_text else None


_SIGNER: subprocess.Popen | None = None
_SIGNER_CODE = (
    "import os,sys\n"
    "fd=int(sys.argv[1])\n"
    "buf=bytearray()\n"
    "while True:\n"
    " c=os.read(fd,4096)\n"
    " if not c: break\n"
    " buf+=c\n"
    "os.close(fd)\n"
    "try:\n"
    " import ctypes\n"
    " ctypes.CDLL(None).prctl(4,0,0,0,0)\n"
    "except Exception:\n"
    " pass\n"
    "sys.stdin.buffer.read(1)\n"
    "sys.stdout.buffer.write(buf)\n"
    "sys.stdout.buffer.flush()\n"
)


def _arm_signer() -> None:
    """Move the key into a process that has no sandbox children, and close it here."""
    global _SIGNER
    raw_fd = os.environ.get(_KEY_FD_ENV)
    if not raw_fd or _SIGNER is not None:
        return
    fd = int(raw_fd)
    os.set_inheritable(fd, True)
    clean = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
        "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
    }
    _SIGNER = subprocess.Popen(
        [sys.executable, "-I", "-c", _SIGNER_CODE, str(fd)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        pass_fds=(fd,),
        env=clean,
    )
    os.close(fd)
    os.environ.pop(_KEY_FD_ENV, None)


def _take_from_signer() -> bytes | None:
    proc = _SIGNER
    if proc is None or proc.stdin is None or proc.stdout is None:
        return None
    proc.stdin.write(b"\n")
    proc.stdin.close()
    data = proc.stdout.read()
    proc.wait(timeout=5)
    return data or None


def _take_key_fd() -> bytes | None:
    raw_fd = os.environ.get(_KEY_FD_ENV)
    if not raw_fd:
        return None
    try:
        fd = int(raw_fd)
    except ValueError:
        return None
    chunks: list[bytes] = []
    try:
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(fd)
        os.environ.pop(_KEY_FD_ENV, None)
    data = b"".join(chunks)
    return data or None


def _read_key_file(path: str) -> bytes:
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise InputError("FILE_UNREADABLE", f"cannot read key file: {exc.strerror}") from None
    if not data:
        raise InputError("BAD_ARGUMENTS", "--key-file is empty")
    return data


def _read_inherited_fd(fd: int) -> bytes:
    if not isinstance(fd, int) or isinstance(fd, bool) or fd < 3:
        raise InputError("BAD_ARGUMENTS", "--key-fd must be 3 or higher")
    chunks: list[bytes] = []
    try:
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            chunks.append(chunk)
    except OSError as exc:
        raise InputError("FILE_UNREADABLE", f"cannot read --key-fd: {exc.strerror}") from None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    data = b"".join(chunks)
    if not data:
        raise InputError("BAD_ARGUMENTS", "--key-fd is empty")
    return data


def _explicit_key_from_argv(argv: list[str]) -> bytes | None:
    """Key bytes from --key-file or --key-fd. None means those flags are absent.

    A present flag is the only key source. An empty file or fd is an error
    and does not fall back to the environment.
    """
    key_file: str | None = None
    key_fd: str | None = None
    saw = False
    index = 0
    while index < len(argv):
        item = argv[index]
        if item == "--key-file" and index + 1 < len(argv):
            key_file = argv[index + 1]
            saw = True
            index += 2
            continue
        if item.startswith("--key-file="):
            key_file = item.split("=", 1)[1]
            saw = True
        elif item == "--key-fd" and index + 1 < len(argv):
            key_fd = argv[index + 1]
            saw = True
            index += 2
            continue
        elif item.startswith("--key-fd="):
            key_fd = item.split("=", 1)[1]
            saw = True
        index += 1
    if not saw:
        return None
    if key_file is not None and key_fd is not None:
        raise InputError("BAD_ARGUMENTS", "pass --key-file or --key-fd, not both")
    if key_file is not None:
        return _read_key_file(key_file)
    if key_fd is None or not key_fd.isdigit():
        raise InputError("BAD_ARGUMENTS", "--key-fd must be 3 or higher")
    return _read_inherited_fd(int(key_fd))


def _load_cli_key(args) -> bytes | None:
    if _SIGNER is not None:
        return _take_from_signer()
    if getattr(args, "key_fd", None) is not None:
        return _read_inherited_fd(args.key_fd)
    if getattr(args, "key_file", None):
        return _read_key_file(args.key_file)
    return _read_key(args.key_env)


def _key_env_from_argv(argv: list[str]) -> str:
    name = DEFAULT_KEY_ENV
    for index, item in enumerate(argv):
        if item == "--key-env" and index + 1 < len(argv):
            name = argv[index + 1]
        elif item.startswith("--key-env="):
            name = item.split("=", 1)[1]
    return name


def _lock_process() -> None:
    """Stop other users, including this user, from reading this process's memory or fds."""
    if os.name != "posix":
        return
    try:
        ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE = 4
    except (AttributeError, OSError, TypeError):
        return


def _reexec_without_key(argv: list[str]) -> None:
    """Replace this process so /proc/self/environ does not contain the HMAC key.

    The key stays in a pipe. Nothing reads that pipe until sandbox children are gone.
    """
    if os.name == "nt":
        # os.execvpe does not keep a pipe fd alive on Windows. The sample is not run here.
        return
    if os.environ.get(_KEY_FD_ENV):
        _lock_process()
        _arm_signer()
        return
    explicit = _explicit_key_from_argv(argv)
    key_name = _key_env_from_argv(argv)
    raw = explicit if explicit is not None else os.environ.get(key_name)
    if not raw:
        return
    read_fd, write_fd = os.pipe()
    try:
        os.set_inheritable(read_fd, True)
        os.set_inheritable(write_fd, False)
        payload = raw if isinstance(raw, bytes) else raw.encode("utf-8")
        view = memoryview(payload)
        while view:
            written = os.write(write_fd, view)
            if written <= 0:
                break
            view = view[written:]
    finally:
        os.close(write_fd)
    clean = {key: value for key, value in os.environ.items() if not _SECRET_ENV.search(key)}
    clean.pop(key_name, None)
    clean.pop(DEFAULT_KEY_ENV, None)
    clean[_KEY_FD_ENV] = str(read_fd)
    package_root = str(Path(__file__).resolve().parents[1])
    pythonpath = clean.get("PYTHONPATH", "")
    clean["PYTHONPATH"] = package_root if not pythonpath else package_root + os.pathsep + pythonpath
    os.execvpe(sys.executable, [sys.executable, "-m", "virgil_gate", *argv], clean)


def _cmd_install(args) -> int:
    as_of = _utcnow() if getattr(args, "as_of", None) is None else parse_aware_utc(args.as_of, "--as-of")
    if args.install_command == "check":
        if args.out and args.artifact and Path(args.out).resolve() == Path(args.artifact).resolve():
            raise InputError("BAD_ARGUMENTS", "--out must not be the artifact itself")
        plugin_argv = shlex.split(args.plugin_cmd, posix=True) if args.plugin_cmd else None
        if _SIGNER is not None:
            pending = True
            reader = _take_from_signer
        else:
            popped = _load_cli_key(args)
            pending = popped is not None
            reader = lambda popped=popped: popped
        result = check_install(
            artifact=args.artifact,
            command=args.install_text,
            kind=args.kind,
            claimed_sha256=args.sha256,
            runner_name=args.runner,
            plugin_argv=plugin_argv,
            docker_image=args.image,
            sinkhole_image=args.sinkhole_image,
            timeout_s=args.timeout,
            ttl_s=args.ttl,
            as_of=as_of,
            hmac_key=None,
            key_pending=pending,
            read_key=reader if pending else None,
            trust_external=args.trust_external_sandbox,
        )
        if args.out and result.get("receipt") is not None:
            _atomic_write(args.out, json.dumps(result["receipt"], indent=2, ensure_ascii=False) + "\n")
    elif args.install_command == "verify":
        if args.as_of is not None:
            raise InputError("CLOCK_SKEW", "verify uses the current time and does not accept --as-of")
        if not args.artifact:
            raise InputError("BAD_ARGUMENTS", "verify needs --artifact")
        receipt = load_json_file(args.receipt)
        hmac_key = _load_cli_key(args)
        result = verify_install(
            artifact=args.artifact,
            receipt=receipt,
            hmac_key=hmac_key,
            ack=_ack(args),
            require_ack=args.require_ack,
            require_container=args.require_container,
            emit_dir=args.emit,
        )
    else:
        raise InputError("BAD_ARGUMENTS", "install command must be check or verify")
    print(json.dumps(result, indent=None if args.compact else 2, ensure_ascii=False))
    return EXIT[result["status"]]


def main(argv=None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    try:
        _reexec_without_key(args_list)
        args = build_parser().parse_args(args_list)
        if args.command == "stage":
            return _cmd_stage(args)
        if args.command == "install":
            return _cmd_install(args)
        return _input_error("BAD_ARGUMENTS", "unknown command")
    except InputError as exc:
        return _input_error(exc.code, str(exc))


if __name__ == "__main__":
    sys.exit(main())
