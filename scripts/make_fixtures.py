#!/usr/bin/env python3
"""Regenerate fixtures/contractor-quote/*.json deterministically (TEST-ONLY dummy key)."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from virgil_gate.fixtures import all_fixtures  # noqa: E402

out = ROOT / "fixtures" / "contractor-quote"
out.mkdir(parents=True, exist_ok=True)
for name, body in all_fixtures().items():
    # newline="\n": write LF on every OS so `git diff --exit-code fixtures/` is clean on Windows too
    with open(out / name, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(body, indent=2, ensure_ascii=False) + "\n")
    print(f"wrote {out / name}")
