# Verification report: sandbox-before-install

This report matches the code on this branch after the security fixes. virgil-gate stages an approval. It does not install.

## What was built

`virgil-gate install check` fingerprints a file or a folder and scans those exact bytes. It may run a private copy inside a sandbox. `virgil-gate install verify` checks a signed receipt against the current time and the same bytes. `examples/pre-install-hook.py` is the same check. `verify --emit DIR` copies the approved bytes into an empty folder. That copy is still not an install.

What can be staged:

- A Docker run whose sinkhole log shows the ready nonce and zero network attempts, the sample exits 0, the original bytes are unchanged, and the host scan of `/work` is clean. The receipt has `sandbox.host_attested: true`. `verify` requires that flag.
- A clean report from `--runner plugin --trust-external-sandbox` can be staged. The reason text says this tool did not watch that run. `verify` rejects it because it is not host-attested. A local plugin is a process on this machine. The key is not in its environment and is not read until it exits. You are still trusting that program.

What cannot be staged:

- The host audit runner. It has been removed. It ran untrusted code on the host.
- Docker when the sinkhole did not become ready, when any packet was logged (`NETWORK_ATTEMPT`), when a startup file such as `.bashrc` or `.profile` was created in `/work`, or when the image is not pinned by `@sha256:` (`IMAGE_NOT_PINNED`). Shell is not executed (`NOT_DETONATED`).
- A folder of notes. Code `INERT_REVIEW`. The exit code is not 0. Nothing ran.
- `curl | sh`, a shell command in `SKILL.md` or in a fenced block, encoded `exec`, a write outside the throwaway folder, a timeout, a hash mismatch, a symlink, a hard link, zip path traversal, more than one Python file, `setup.py` / `conftest.py` / `*.pth`, `exec` or `eval` next to a network import, and agent or package config (`.mcp.json`, `.claude/`, `.cursor/`, `.vscode/`, `.devcontainer/`, `.github/workflows/`, `.yarnrc.yml`, `package.json`, `pyproject.toml`, `requirements*.txt`, `constraints*.txt`).

`check --as-of` must be within five minutes of the current time. `verify` does not accept `--as-of`. It rejects a receipt dated in the future and a receipt whose lifetime is longer than seven days. An ack is required unless you pass `--no-require-ack`. `verify` also requires `sandbox.host_attested: true`.

The checker re-execs at startup without the HMAC key in its environment. `os.environ.pop` does not change `/proc/<pid>/environ`, so that is not the mechanism. The key stays in a pipe and is read only after sandbox children have exited. On Linux the process is marked not dumpable, so another process cannot read its file descriptors or memory. The MAC is HMAC-SHA256 over the prefix `virgil-gate-install-receipt-v1` plus the canonical JSON. The key must be at least 16 bytes. `--key-env` must be a plain uppercase name and cannot be `PATH`, `HOME`, `LD_PRELOAD`, or `PYTHONPATH`.

The sample container keeps `--cap-drop=ALL`, `--read-only`, `no-new-privileges`, `--pull=never`, `--ipc=none`, `--memory-swap`, and `nofile` / `fsize` ulimits. Its network is `--network=container:<sinkhole>`. The sinkhole container is `--network=none --cap-drop=ALL --cap-add=NET_ADMIN`. Docker's own default seccomp profile is left in place. A short custom profile would replace that default, so one was not substituted. The client is looked up on `PATH` plus `/usr/local/bin`, and `DOCKER_HOST` / `DOCKER_CONTEXT` are passed only to that client. Rootless Docker with user namespaces is the setup to prefer. The host re-scans `/work`, which is the staged copy, not a container tmpfs. A created `.bashrc`, `.profile`, or similar name is `STARTUP_FILE`. The default images are `python:3.12-alpine` and `nicolaka/netshoot`, each pinned by digest.

A sample can tell it is being checked: `HOME` is the throwaway folder, bytecode writing is off, and secret environment variables are absent. A quiet sample is not proof that the file is safe. The attestation is "no network attempt was logged during this run."

## Tests

Command: `python3 -W error::ResourceWarning -m unittest discover -s tests -t .`

| Result | Count |
|---|---|
| Passed | 140 |
| Skipped | 5 (2 sibling `source-check` checkout; 3 live Docker tests unless `VIRGIL_GATE_LIVE_DOCKER=1`) |
| Failed | 0 |

`tests/test_install_regressions.py` reproduces the review exploits through the stock CLI and expects a block:

1. A payload that writes a clean report to every open fd and calls `os._exit(0)` is not `STAGED` and is not `PASS`.
2. A plugin walks every ancestor, writes a probe, and the gate process's environment does not contain the HMAC key. The test fails if the probe was never written. The Docker-missing error does not suggest an audit runner.
3. `check --as-of 2099-…` is `CLOCK_SKEW` and does not sign a 2099 expiry. `verify --as-of` is rejected. A future receipt and a receipt longer than seven days are blocked.
4. A skill folder with `.mcp.json` and `.claude/settings.json` is not a notes approval. A `SKILL.md` whose fenced block runs `curl … && sh` is blocked. `requirements.txt` with an extra index is `PACKAGE_CONFIG`. A plain notes folder is `INERT_REVIEW` and does not exit 0.
5. `main.py` plus `setup.py` that does `exec(urlopen(...))` is not staged.
6. An obfuscated `curl` shell script is not executed. The Docker runner returns `NOT_DETONATED`.
7. A receipt path that is a symlink, and a planted `receipt.json.tmp` symlink, do not change the victim file or its mode.
8. The account local-part is compared as a sha256. The plaintext is not in the tree.

`python3 demo.py` still passes the original contract fixtures.

## Threat model

The attacker is the artifact someone is about to install, and they can race the path (swap, symlink, hard link) and look for a way to write the checker's own report.

The checker process does not hold the HMAC key in its environment or in memory while a sandbox child runs. Whoever holds the key can still sign a verdict after the fact. A plugin you opt into is code on this machine. The invoking shell may still have the key in its own environment; the sample's parent, the checker, does not. The Docker daemon and the two digest-pinned images are a trust boundary for an attested pass. An attested pass also means IPv6 was on and its packets were counted. A sandbox whose IPv6 stack is disabled or unreadable is recorded on the receipt and is not a pass.

## Known limits

- An attested pass means the sinkhole logged no network attempt during the timeout, the sample exited 0, and the host scan was clean. It does not mean the file is safe. A sample that can tell it is being checked can do nothing and still pass.
- Docker refuses `--dns` together with `--network=container`. The sinkhole writes `nameserver 127.0.0.1` and redirects TCP and UDP on IPv4 and IPv6. Anything else that is not loopback, including ICMP, hits a drop counter. The host runs `docker stop` before it reads the log, and a missing counter line, a missing flush line, or a nonzero counter is not a pass. When IPv6 is on, `dummy0` is set to `addrgenmode none` before it is brought up, so the kernel does not emit a router solicitation. That command is skipped when IPv6 is off so the disabled state can still be recorded. The receipt records `sandbox.ipv6` as `on`, `disabled`, or `unobservable`. A container run with no IPv6 state is recorded as `unobservable`. Only `on` can be attested, and `verify` rejects any other value, including a missing field.
- Prose in a note that is not a fenced block, an inline span, an indented code block, or the body of `SKILL.md` is not fully scanned. An indented block includes a CommonMark tab stop (one to three spaces and a tab). A zero-width character before the indent is stripped first. Three spaces of ordinary indent is still prose.
- `--key-file` and `--key-fd` keep the key out of the shell environment. When either flag is present it is the only key, and an empty file or fd is an error instead of the environment key. If you still export it, that shell is an ancestor and this tool does not clear it. Windows does not re-exec.
- The `/work` bind mount cannot take a tmpfs size cap. The host measures the tree during the run and kills the sample if it grows past the folder limit.
- `verify --emit` copies the pinned bytes with the recorded permission bits and does not follow symlinks. The person can still swap a different file afterwards if they install from somewhere else.
- On Windows, `O_NOFOLLOW` may be missing, so a folder there is walked by path. Junctions and reparse points are refused. Where `O_NOFOLLOW` is missing, the name is `lstat`ed before the open and `fstat`ed after, and a changed device or inode is refused. File bytes are read and written in binary mode. The Docker runner does not start there. A timed-out child is killed with `%SystemRoot%\System32\taskkill.exe`.
- Comments that contain `curl | sh` are still blocked on purpose.
- Git history of this branch still contains the account local-part that finding 8 removed from the tree. Rewriting that history is pending the owner's decision. This change does not force-push.
- A folder is opened with `O_NOFOLLOW` and walked from that file descriptor, so swapping the directory for a symlink after the first check does not change which tree is hashed. Files inside are opened with `O_NOFOLLOW` as well.
- When Docker runs, the staged copy is mounted at `/work` on the host (not a container tmpfs). The host scans files created there with the full checker. `/tmp` and `/out` are `noexec`. Shell is not executed, so a binary dropped into `/work` is not started by `/bin/sh`.
- Deleting the stage directory restores write permission if the sample removed it. If the directory still cannot be deleted, that error does not replace the decision.

## Leak scan

`test_repo_has_no_personal_or_secret_material` walks the repo, skipping `.git` and `__pycache__`. It fails on a gmail address, an `AKIA` key id, an OpenSSH private-key block, or any token whose sha256 is the stored hash of an account local-part. The plaintext of that local-part is not in the tree. The published test HMAC string `TEST-ONLY-DUMMY-KEY-not-a-secret-virgil-gate-fixtures` is a fixture, not a secret.

The scan passed. History rewrite was not done.

## Not done

Docker is not installed in the environment that ran the unit tests. CI job `live-docker` builds `docker/sinkhole.Dockerfile` and runs `tests/test_install_live.py`. On commit `16921c3` the pull-request run `47079533222` was green, including that job and both Windows jobs: a harmless sample was attested, and IPv4 HTTP, IPv6 TCP, IPv6 UDP, and an ICMP ping socket failed closed. Nothing was merged, tagged, or released. History was not rewritten.
