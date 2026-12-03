# Changelog

## v1.2.0 (unreleased)
- **Sandbox-before-install gate.** `virgil-gate install check` fingerprints a file or folder (sha256), runs static checks (pipe-to-shell, encoded commands, persistence, secrets), and detonates only inside a sandbox you choose. The default runner is a Docker container with no network. A weaker Python audit runner and an external plugin exist and stay off until you opt in. A pass only stages a signed HMAC receipt for a person. No verdict, a failed verdict, a hash mismatch, or a timeout is blocked. This tool never installs.
- Skill folders are pinned as a canonical manifest. Zip and wheel members are scanned for path traversal and are not executed by the built-in runners. `examples/pre-install-hook.py` shows a check a person can run first.

## v1.1.0 (unreleased, staged locally)
- **Version aligned with the keymaker v1.1.0 release.** This is virgil-gate's first public release; v0.1.0 below was staged only and never published.
- **Rename:** `action-gate` is now `virgil-gate` (package `virgil_gate`, console script `virgil-gate`, `VIRGIL_GATE_*` env vars; contract format `source-check.handoff/1`). Details under v0.1.0.
- **Hardening:** CI on Linux/macOS/Windows x Python 3.10/3.13, LF-only fixture and sample writes (`.gitattributes eol=lf`), LICENSE holder, deterministic regenerated fixtures, offline `demo.py`, and a test that keeps `pyproject.toml`, `__version__` and this CHANGELOG in step.

## v0.1.0 (staged only, never released)
- **Renamed:** `action-gate` is now `virgil-gate`, part of the keymaker portfolio. Renamed with it: Python package `action_gate` -> `virgil_gate` (`python3 -m virgil_gate`), console script `action-gate` -> `virgil-gate`, env vars `ACTION_GATE_*` -> `VIRGIL_GATE_*`, sibling override `ACTION_GATE_NBG_SCRIPTS` -> `VIRGIL_GATE_SOURCE_CHECK_SCRIPTS`. The sibling validator repo `no-bullshit-goggles` is now `source-check`, and the contract format is `source-check.handoff/1` (fixtures regenerated).
- New `demo.py`: runs the 8 contractor-quote fixtures offline.
- Stage-only gate: contract validated first, `GAP_REQUIRED` halts with zero staged actions, `max_notional`/`max_actions` enforced in Python, `requires_human_ack: true`, never executes. CI on Linux/macOS/Windows x Python 3.10/3.13.
