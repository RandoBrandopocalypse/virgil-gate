#!/usr/bin/env python3
"""virgil-gate demo: runs the real gate CLI on the shipped contractor-quote fixtures (offline,
about 3 seconds, stdlib only). Each case shows what the gate stages, what it holds for a person
to fill in, and what it refuses. It never executes anything.

The fixtures are signed with the published TEST-ONLY dummy key from virgil_gate/fixtures.py. Never use it for real.

  python3 demo.py
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from virgil_gate.fixtures import TEST_ONLY_DUMMY_HMAC_KEY

ROOT = Path(__file__).resolve().parent
FX = ROOT / "fixtures" / "contractor-quote"
AS_OF = "2026-11-29T00:00:00Z"
CASES = [  # (contract, request, expected status, expected exit)
    ("contract.valid.json", "request.valid.json", "STAGED", 0),
    ("contract.valid.json", "request.null-param.json", "GAP_REQUIRED", 2),
    ("contract.valid.json", "request.unverified-dependency.json", "GAP_REQUIRED", 2),
    ("contract.valid.json", "request.over-notional.json", "REFUSED", 3),
    ("contract.valid.json", "request.over-actions.json", "REFUSED", 3),
    ("contract.expired.json", "request.valid.json", "REFUSED", 3),
    ("contract.bad-signature.json", "request.valid.json", "REFUSED", 3),
    ("contract.schema-error.json", "request.valid.json", "REFUSED", 3),
]


def main() -> int:
    t0 = time.time()
    env = dict(os.environ, VIRGIL_GATE_HMAC_KEY=TEST_ONLY_DUMMY_HMAC_KEY.decode())
    good = True
    for contract, request, want, want_rc in CASES:
        p = subprocess.run([sys.executable, "-m", "virgil_gate", "stage", "--contract", str(FX / contract),
                            "--request", str(FX / request), "--as-of", AS_OF, "--compact"],
                           cwd=ROOT, env=env, capture_output=True, text=True)
        try:
            out = json.loads(p.stdout)
        except ValueError:
            out = {"status": "UNPARSEABLE", "raw": (p.stdout or p.stderr)[:80]}
        status = out.get("status")
        detail = out.get("code") or out.get("refusal_code") or ""
        if status == "STAGED":
            detail = f"{len(out.get('actions', out.get('staged_actions', [])))} action(s) staged, executed={out.get('executed')}, human ack={out.get('requires_human_ack')}"
        elif status == "GAP_REQUIRED":
            detail = f"{len(out.get('gaps', []))} gap(s) for a person to fill; 0 actions staged"
        ok = status == want and p.returncode == want_rc
        good &= ok
        print(f"[{'ok ' if ok else 'BAD'}] {contract:<28} + {request:<36} -> {status} (exit {p.returncode}) {detail}")
    print(f"demo: {'PASS' if good else 'FAIL'} in {time.time() - t0:.1f}s (offline, nothing executed)")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
