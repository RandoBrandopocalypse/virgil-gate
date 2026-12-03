# Verification report: sandbox-before-install

This report matches the code on this branch after the security fixes. virgil-gate stages an approval. It does not install.

## What was built

`virgil-gate install check` fingerprints a file or a folder and scans those exact bytes. It may run a private copy inside a sandbox. `virgil-gate install verify` checks a signed receipt against the current time and the same bytes. `examples/pre-install-hook.py` is the same check. `verify --emit DIR` copies the approved bytes into an empty folder. That copy is still not an install.

What can be staged:

- A folder of plain notes (`.md`, `.txt`, `.rst`, `.csv`, `LICENSE`, `README`, `SKILL.md`) with no executable file and no agent, IDE, or package config. Code `INERT_OK`. `verify` rejects it unless you pass `--no-require-container`.
- A clean report from `--runner plugin --trust-external-sandbox`. The reason text says this tool did not watch that run. You are trusting the program you named.

What cannot be staged:

- The audit runner. The sample is a child of the monitor. The child does not get the result file, the nonce, or the canary path. A clean report is `MONITOR_UNTRUSTED` and is not signed.
- The Docker runner, including a clean Python run. There is no host-side network log yet, so a clean container report is not an approval. Shell is not executed (`NOT_DETONATED`). An image without an `@sha256:` digest is not run (`IMAGE_NOT_PINNED`).
- `curl | sh`, encoded `exec`, a write outside the throwaway folder, a socket, a timeout, a hash mismatch, a symlink, a hard link, zip path traversal, more than one Python file, `setup.py` / `conftest.py` / `*.pth`, `exec` or `eval` next to a network import, and agent or package config (`.mcp.json`, `.claude/`, `.cursor/`, `.vscode/`, `.devcontainer/`, `.github/workflows/`, `.yarnrc.yml`, `package.json`, `pyproject.toml`).

`check --as-of` must be within five minutes of the current time. `verify` does not accept `--as-of`. It rejects a receipt dated in the future and a receipt whose lifetime is longer than seven days. Ack and a container approval are required unless you pass `--no-require-ack` or `--no-require-container`.

The HMAC key is removed from the process environment before a sandbox child starts. Audit receipts are not signed. The MAC is HMAC-SHA256 over the prefix `virgil-gate-install-receipt-v1` plus the canonical JSON. The key must be at least 16 bytes. `--key-env` must be a plain uppercase name and cannot be `PATH`, `HOME`, `LD_PRELOAD`, or `PYTHONPATH`.

Docker's argv, when an image is pinned, includes `--network=none`, `--cap-drop=ALL`, `--read-only`, `no-new-privileges`, `--pull=never`, `--ipc=none`, `--memory-swap`, and `nofile` / `fsize` ulimits. Docker's own default seccomp profile is left in place. A short custom profile would replace that default, so one was not substituted. The client is looked up on `PATH` plus `/usr/local/bin`, and `DOCKER_HOST` / `DOCKER_CONTEXT` are passed only to that client. Rootless Docker with user namespaces is the setup to prefer. The host re-scans the staged copy after a run. That scan can add blocks. It cannot by itself turn a Docker or audit run into a pass.

A sample can tell it is being checked: `HOME` is the throwaway folder, bytecode writing is off, and secret environment variables are absent. Seeing that does not make a quiet sample an approval.

## Tests

Command: `python3 -W error::ResourceWarning -m unittest discover -s tests -t .`

| Result | Count |
|---|---|
| Passed | 123 |
| Skipped | 2 (sibling `source-check` checkout is not on this machine) |
| Failed | 0 |

`tests/test_install_regressions.py` reproduces the eight review exploits through the stock CLI or the stock runner and expects a block:

1. A payload that writes a clean report to every open fd and calls `os._exit(0)` is not `STAGED`, has no receipt, and is not `PASS`.
2. A payload that reads `/proc/<pid>/environ` and its own environment does not observe the HMAC key. The Docker-missing error does not suggest the audit runner.
3. `check --as-of 2099-…` is `CLOCK_SKEW` and does not sign a 2099 expiry. `verify --as-of` is rejected. A future receipt and a receipt longer than seven days are blocked.
4. A skill folder with `.mcp.json` and `.claude/settings.json` is not `INERT_OK`.
5. `main.py` plus `setup.py` that does `exec(urlopen(...))` is not staged.
6. An obfuscated `curl` shell script is not executed. The Docker runner returns `NOT_DETONATED`.
7. A receipt path that is a symlink, and a planted `receipt.json.tmp` symlink, do not change the victim file or its mode.
8. The account local-part is compared as a sha256. The plaintext is not in the tree.

`python3 demo.py` still passes the original contract fixtures.

## Threat model

The attacker is the artifact someone is about to install, and they can race the path (swap, symlink, hard link) and look for a way to write the checker's own report.

The gate assumes the HMAC key is not in the environment while a child runs, and that whoever holds the key can still sign a verdict after the fact. A plugin you opt into is a trust boundary this tool does not watch. The Docker daemon and a digest-pinned image are a trust boundary for a future container pass. This branch does not issue that pass.

## Known limits

- No built-in runner can approve a program it executed. Host file scans catch dropped files. They do not prove the sample made no network call. There is no sinkhole log. Until there is one, Docker and audit stay fail-closed on a clean run.
- The audit child and the monitor are the same user id. A payload that can ptrace the monitor is outside the model this process split stops. Different uids need a container that is allowed to `setuid`, which `--cap-drop=ALL` prevents. The container is not asked to do that.
- `verify --emit` copies the pinned bytes. The person can still swap a different file afterwards if they install from somewhere else.
- On Windows, `O_NOFOLLOW` may be missing, so a folder there is walked by path. File bytes are read and written in binary mode, so Windows does not turn newlines into a different hash or stop a zip at byte `0x1a`. The Docker runner does not start there. A timed-out audit child is killed with its descendants so the staged folder can be removed.
- Comments that contain `curl | sh` are still blocked on purpose.
- Git history of this branch still contains the account local-part that finding 8 removed from the tree. Rewriting that history is pending the owner's decision. This change does not force-push.
- A folder is opened with `O_NOFOLLOW` and walked from that file descriptor, so swapping the directory for a symlink after the first check does not change which tree is hashed. Files inside are opened with `O_NOFOLLOW` as well.
- When Docker runs, the staged copy is mounted at `/work` on the host (not a container tmpfs). The host scans files created there with the full checker. `/tmp` and `/out` are `noexec`. Shell is not executed, so a binary dropped into `/work` is not started by `/bin/sh`.

## Leak scan

`test_repo_has_no_personal_or_secret_material` walks the repo, skipping `.git` and `__pycache__`. It fails on a gmail address, an `AKIA` key id, an OpenSSH private-key block, or any token whose sha256 is the stored hash of an account local-part. The plaintext of that local-part is not in the tree. The published test HMAC string `TEST-ONLY-DUMMY-KEY-not-a-secret-virgil-gate-fixtures` is a fixture, not a secret.

The scan passed. History rewrite was not done.

## Not done

Docker was not installed here, so no live container was started. Shell is not run, and an unpinned image is not run, which is what the tests assert. Nothing was merged, tagged, or released.
