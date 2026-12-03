"""Command line.

    python -m virgil_gate stage --contract C.json --request R.json [--as-of ISO]
    python -m virgil_gate install check --artifact FILE [--runner audit --allow-weak-sandbox]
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
import json
import os
import shlex
import sys
from datetime import datetime, timezone
from pathlib import Path

from .canonical import InputError, load_json_file, parse_aware_utc
from .gate import GAP_REQUIRED, REFUSED, STAGED, stage
from .install_gate import check_install, verify_install
from .install_limits import DEFAULT_TIMEOUT_S, DEFAULT_TTL_S
from .install_sandbox import DEFAULT_DOCKER_IMAGE

EXIT = {STAGED: 0, GAP_REQUIRED: 2, REFUSED: 3, "BLOCKED": 3}
EXIT_INPUT_ERROR = 4
DEFAULT_KEY_ENV = "VIRGIL_GATE_HMAC_KEY"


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
        cmd.add_argument("--compact", action="store_true", help="print one-line JSON")
        cmd.add_argument("--artifact", default=None, help="file or folder to check (a skill folder is a folder)")
    # dest must not be "command": that name belongs to the subparser.
    check.add_argument("--command", dest="install_text", default=None,
                       help="install command text to reject or record. It is never run.")
    check.add_argument("--kind", default=None, help="optional: file, skill-folder, archive, wheel, or zip")
    check.add_argument("--sha256", default=None, help="expected sha256 of the file or folder fingerprint")
    check.add_argument("--runner", default="docker", choices=("docker", "audit", "plugin"),
                       help="docker (default, no network), audit (weaker Python checker), or plugin")
    check.add_argument("--allow-weak-sandbox", action="store_true",
                       help="let the Python audit checker run. It is easier to fool than Docker.")
    check.add_argument("--plugin-cmd", default=None, help="program that is the external sandbox (only with --trust-external-sandbox)")
    check.add_argument("--trust-external-sandbox", action="store_true",
                       help="run --plugin-cmd. You are trusting that program to report what it saw.")
    check.add_argument("--image", default=DEFAULT_DOCKER_IMAGE, help="container image for --runner docker")
    check.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_S, help="seconds before the sandbox is a block")
    check.add_argument("--ttl", type=int, default=DEFAULT_TTL_S, help="seconds the approval stays valid (default 24 hours)")
    check.add_argument("--out", default=None, help="write the signed receipt JSON to this path")
    verify.add_argument("--receipt", required=True, help="signed receipt JSON from install check")
    verify.add_argument("--ack", default=None, help="the receipt_sha256 a person copied, to record their yes")
    verify.add_argument("--ack-file", default=None, help="file containing the receipt_sha256")
    verify.add_argument("--require-ack", action="store_true", help="a yes is required; without it the answer is blocked")
    verify.add_argument("--require-container", action="store_true",
                        help="reject approvals that did not come from the container runner")
    return p


def _atomic_write(path: str, text: str) -> None:
    target = Path(path)
    if target.exists() and target.is_symlink():
        raise InputError("SYMLINK_REFUSED", "refusing to write a receipt through a symlink")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, target)


def _cmd_stage(args) -> int:
    as_of = _utcnow() if args.as_of is None else parse_aware_utc(args.as_of, "--as-of")
    contract = load_json_file(args.contract)
    request = load_json_file(args.request)
    key_text = os.environ.get(args.key_env)
    hmac_key = key_text.encode("utf-8") if key_text else None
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


def _cmd_install(args) -> int:
    as_of = _utcnow() if args.as_of is None else parse_aware_utc(args.as_of, "--as-of")
    key_text = os.environ.get(args.key_env)
    hmac_key = key_text.encode("utf-8") if key_text else None
    if args.install_command == "check":
        if args.out and args.artifact and Path(args.out).resolve() == Path(args.artifact).resolve():
            raise InputError("BAD_ARGUMENTS", "--out must not be the artifact itself")
        plugin_argv = shlex.split(args.plugin_cmd, posix=True) if args.plugin_cmd else None
        result = check_install(
            artifact=args.artifact,
            command=args.install_text,
            kind=args.kind,
            claimed_sha256=args.sha256,
            runner_name=args.runner,
            plugin_argv=plugin_argv,
            docker_image=args.image,
            timeout_s=args.timeout,
            ttl_s=args.ttl,
            as_of=as_of,
            hmac_key=hmac_key,
            allow_weak=args.allow_weak_sandbox,
            trust_external=args.trust_external_sandbox,
        )
        if args.out and result.get("receipt") is not None:
            _atomic_write(args.out, json.dumps(result["receipt"], indent=2, ensure_ascii=False) + "\n")
    elif args.install_command == "verify":
        if not args.artifact:
            raise InputError("BAD_ARGUMENTS", "verify needs --artifact")
        receipt = load_json_file(args.receipt)
        result = verify_install(
            artifact=args.artifact,
            receipt=receipt,
            as_of=as_of,
            hmac_key=hmac_key,
            ack=_ack(args),
            require_ack=args.require_ack,
            require_container=args.require_container,
        )
    else:
        raise InputError("BAD_ARGUMENTS", "install command must be check or verify")
    print(json.dumps(result, indent=None if args.compact else 2, ensure_ascii=False))
    return EXIT[result["status"]]


def main(argv=None) -> int:
    try:
        args = build_parser().parse_args(argv)
        if args.command == "stage":
            return _cmd_stage(args)
        if args.command == "install":
            return _cmd_install(args)
        return _input_error("BAD_ARGUMENTS", "unknown command")
    except InputError as exc:
        return _input_error(exc.code, str(exc))


if __name__ == "__main__":
    sys.exit(main())
