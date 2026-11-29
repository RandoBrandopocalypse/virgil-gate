#!/usr/bin/env python3
"""Write a freshly signed sample contract that is valid from --now for --ttl.

  python3 scripts/make_sample_contract.py --ttl 7d --out /tmp/contract.json
  python3 scripts/make_sample_contract.py --ttl 7d --now 2026-11-28T18:00:00Z --out c.json

Signing key: read from the env var named by --key-env (default ACTION_GATE_HMAC_KEY).
--use-test-key signs with the published TEST-ONLY dummy key instead (demos only).
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from action_gate.canonical import InputError, iso_z, parse_aware_utc  # noqa: E402
from action_gate.fixtures import TEST_ONLY_DUMMY_HMAC_KEY, contract_body, sign  # noqa: E402


def parse_ttl(text: str) -> timedelta:
    m = re.fullmatch(r"(\d+)([dhm])", text)
    if not m or int(m.group(1)) == 0:
        raise InputError("BAD_TTL", f"--ttl must look like 7d, 12h or 30m, got {text!r}")
    n, unit = int(m.group(1)), m.group(2)
    return {"d": timedelta(days=n), "h": timedelta(hours=n), "m": timedelta(minutes=n)}[unit]


def main(argv=None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--ttl", default="7d")
    p.add_argument("--now", default=None, help="ISO-8601 with timezone; default current UTC")
    p.add_argument("--out", required=True)
    p.add_argument("--key-env", default="ACTION_GATE_HMAC_KEY")
    p.add_argument("--use-test-key", action="store_true")
    a = p.parse_args(argv)
    try:
        now = parse_aware_utc(a.now, "--now") if a.now else datetime.now(timezone.utc).replace(microsecond=0)
        ttl = parse_ttl(a.ttl)
    except InputError as exc:
        print(json.dumps({"status": "INPUT_ERROR", "code": exc.code, "reason": str(exc)}))
        return 4
    if a.use_test_key:
        key = TEST_ONLY_DUMMY_HMAC_KEY
    else:
        text = os.environ.get(a.key_env)
        if not text:
            print(json.dumps({"status": "INPUT_ERROR", "code": "KEY_MISSING",
                              "reason": f"set {a.key_env} or pass --use-test-key"}))
            return 4
        key = text.encode("utf-8")
    contract = sign(contract_body(now=iso_z(now), ttl=ttl), key)
    with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(contract, indent=2) + "\n")
    print(json.dumps({"wrote": a.out, "verified_at": contract["verified_at"], "expires_at": contract["expires_at"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
