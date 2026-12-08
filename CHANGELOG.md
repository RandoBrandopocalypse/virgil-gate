# Changelog

## Unreleased
- Raise minimum Python to 3.12; 3.10 reached end of life Oct 1, 2026.
- Tests: `tests/test_python_floor.py` fails if the README, skills or CI matrix name a Python minimum other than `requires-python` in `pyproject.toml`.

## v1.2.0 (2026-12-03, on main, not yet tagged)
- **Sandbox-before-install gate.** `virgil-gate install check` fingerprints a file or folder (sha256), runs static checks (pipe-to-shell, encoded commands, persistence, secrets), and detonates only inside a sandbox you choose. The default runner is a Docker container with no network. A weaker Python audit runner and an external plugin exist and stay off until you opt in. A pass only stages a signed HMAC receipt for a person. No verdict, a failed verdict, a hash mismatch, or a timeout is blocked. This tool never installs.
- Skill folders are pinned as a canonical manifest. Zip and wheel members are scanned for path traversal and are not executed by the built-in runners. `examples/pre-install-hook.py` shows a check a person can run first.
- **Fail closed on a forged sandbox report.** The sample runs as a child and does not receive the result file or the nonce. Shell is not executed. `check --as-of` must be within five minutes of now. `verify` uses the real clock, requires an ack and a container approval by default, and rejects a future or over-long receipt. Agent, IDE, and package config, extra Python files, and installer entrypoints are blocked. Receipt files are written with `mkstemp` and a symlink target is refused.
- **The host audit runner is gone.** It ran untrusted code on the host and could read the HMAC key out of `/proc/<pid>/environ`, which `os.environ.pop` does not clear. The checker re-execs without the key and reads it from a pipe only after children exit. On Linux the process is not dumpable.
- **Notes are not an approval.** `requirements*.txt` and `constraints*.txt` are package config. Command rules apply to fenced code, indented code (including a tab stop), and `SKILL.md`. A notes folder is `INERT_REVIEW` and the exit code is not 0.
- An empty `--key-file` or `--key-fd` is an error. It does not fall back to `VIRGIL_GATE_HMAC_KEY`.
- **Docker can stage a pass only with a host-read sinkhole log.** The sample shares the sinkhole network namespace. `verify` requires `sandbox.host_attested: true`. A clean log means no network attempt during the run, not that the file is safe. The receipt records whether IPv6 was `on`, `disabled`, or `unobservable`, and only `on` can pass. A container run that omits the state is `unobservable`. `addrgenmode none` is set only when IPv6 is on, so a disabled stack can still be recorded. A stage directory the sample made unwritable is deleted without replacing the verdict.

## v1.1.0 (2026-11-29, tagged)
- **Version aligned with the keymaker v1.1.0 release.** This is virgil-gate's first public release; v0.1.0 below was staged only and never published.
- **Rename:** `action-gate` is now `virgil-gate` (package `virgil_gate`, console script `virgil-gate`, `VIRGIL_GATE_*` env vars; contract format `source-check.handoff/1`). Details under v0.1.0.
- **Hardening:** CI on Linux/macOS/Windows x Python 3.10/3.13, LF-only fixture and sample writes (`.gitattributes eol=lf`), LICENSE holder, deterministic regenerated fixtures, offline `demo.py`, and a test that keeps `pyproject.toml`, `__version__` and this CHANGELOG in step.

## v0.1.0 (never published)
- **Renamed:** `action-gate` is now `virgil-gate`, part of the keymaker portfolio. Renamed with it: Python package `action_gate` -> `virgil_gate` (`python3 -m virgil_gate`), console script `action-gate` -> `virgil-gate`, env vars `ACTION_GATE_*` -> `VIRGIL_GATE_*`, sibling override `ACTION_GATE_NBG_SCRIPTS` -> `VIRGIL_GATE_SOURCE_CHECK_SCRIPTS`. The sibling validator repo the earlier working name is now `source-check`, and the contract format is `source-check.handoff/1` (fixtures regenerated).
- New `demo.py`: runs the 8 contractor-quote fixtures offline.
- Stage-only gate: contract validated first, `GAP_REQUIRED` halts with zero staged actions, `max_notional`/`max_actions` enforced in Python, `requires_human_ack: true`, never executes. CI on Linux/macOS/Windows x Python 3.10/3.13.
