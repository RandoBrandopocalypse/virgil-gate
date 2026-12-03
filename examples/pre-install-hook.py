#!/usr/bin/env python3
"""Ask virgil-gate before installing. This script never installs.

Examples:
  export VIRGIL_GATE_HMAC_KEY='choose-a-long-random-string'
  python3 examples/pre-install-hook.py check --artifact examples/samples/harmless_hello.py --runner audit --allow-weak-sandbox
  python3 examples/pre-install-hook.py verify --artifact examples/samples/harmless_hello.py --receipt receipt.json --ack-file ack.txt --require-ack

A blocked result means do not install. A staged result means a person may install
the same file themselves. This hook will not do it for them.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from virgil_gate.cli import main


def _usage() -> int:
    sys.stderr.write("usage: pre-install-hook.py check|verify [flags]\n")
    return 4


if __name__ == "__main__":
    argv = sys.argv[1:]
    if not argv or argv[0] not in {"check", "verify"}:
        raise SystemExit(_usage())
    raise SystemExit(main(["install", *argv]))
