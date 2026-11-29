"""Command line: python -m virgil_gate stage --contract C.json --request R.json [--as-of ISO]

Exit codes:
  0  STAGED        plan staged for human review (nothing executed)
  2  GAP_REQUIRED  something required is null or unverified; zero actions staged
  3  REFUSED       contract invalid/expired/unsigned, limits exceeded, or bad request
  4  INPUT_ERROR   bad arguments, unreadable file, invalid JSON, naive --as-of
Output is JSON on stdout. Input errors are one line of JSON.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone

from .canonical import InputError, load_json_file, parse_aware_utc
from .gate import GAP_REQUIRED, REFUSED, STAGED, stage

EXIT = {STAGED: 0, GAP_REQUIRED: 2, REFUSED: 3}
EXIT_INPUT_ERROR = 4
DEFAULT_KEY_ENV = "VIRGIL_GATE_HMAC_KEY"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _input_error(code: str, message: str) -> int:
    print(json.dumps({"status": "INPUT_ERROR", "code": code, "reason": message,
                      "staged_actions": [], "executed": False}, separators=(",", ":")))
    return EXIT_INPUT_ERROR


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # one-line JSON instead of argparse's exit 2 (2 means GAP here)
        raise InputError("BAD_ARGUMENTS", message)


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog="virgil_gate", description="Stage-only safety gate for agent actions.")
    sub = p.add_subparsers(dest="command", required=True, parser_class=_Parser)
    s = sub.add_parser("stage", help="check a contract + request and stage a plan (never executes)")
    s.add_argument("--contract", required=True, help="path to signed source-check.handoff/1 contract JSON")
    s.add_argument("--request", required=True, help="path to virgil_gate.request/1 JSON")
    s.add_argument("--as-of", default=None,
                   help="ISO-8601 time WITH timezone (e.g. 2026-11-29T03:00:00Z). Default: current UTC time.")
    s.add_argument("--key-env", default=DEFAULT_KEY_ENV,
                   help=f"name of the env var holding the HMAC key (default {DEFAULT_KEY_ENV})")
    s.add_argument("--compact", action="store_true", help="print one-line JSON")
    return p


def main(argv=None) -> int:
    try:
        args = build_parser().parse_args(argv)
        as_of = _utcnow() if args.as_of is None else parse_aware_utc(args.as_of, "--as-of")
        contract = load_json_file(args.contract)
        request = load_json_file(args.request)
        key_text = os.environ.get(args.key_env)
        hmac_key = key_text.encode("utf-8") if key_text else None
        result = stage(contract, request, as_of=as_of, hmac_key=hmac_key)
    except InputError as exc:
        return _input_error(exc.code, str(exc))
    print(json.dumps(result, indent=None if args.compact else 2, ensure_ascii=False))
    return EXIT[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
