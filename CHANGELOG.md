# Changelog

## v0.1.0 (unreleased, staged locally)
- **Renamed:** `action-gate` is now `virgil-gate`, part of the keymaker portfolio. Renamed with it: Python package `action_gate` -> `virgil_gate` (`python3 -m virgil_gate`), console script `action-gate` -> `virgil-gate`, env vars `ACTION_GATE_*` -> `VIRGIL_GATE_*`, sibling override `ACTION_GATE_NBG_SCRIPTS` -> `VIRGIL_GATE_SOURCE_CHECK_SCRIPTS`. The sibling validator repo `no-bullshit-goggles` is now `source-check`, and the contract format is `source-check.handoff/1` (fixtures regenerated).
- New `demo.py`: runs the 8 contractor-quote fixtures offline.
- Stage-only gate: contract validated first, `GAP_REQUIRED` halts with zero staged actions, `max_notional`/`max_actions` enforced in Python, `requires_human_ack: true`, never executes. CI on Linux/macOS/Windows x Python 3.10/3.13.
