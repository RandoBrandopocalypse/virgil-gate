# Verification report: sandbox-before-install

This report covers the install gate added in virgil-gate 1.2.0. It is experimental reference software. It stages an approval. It does not install.

## What was built

`virgil-gate install check` fingerprints a file or a folder, scans those exact bytes, and only then hands a private copy to a sandbox runner. `virgil-gate install verify` checks that a signed receipt still matches the same bytes. `examples/pre-install-hook.py` is the same check, for a person to run first.

Decision order:

1. Copy the artifact into a private directory and hash it (plain sha256 for one file, a canonical manifest hash for a folder). Symlinks and hard links are refused. A claimed sha256 that does not match is a block. A zip renamed to `.py` is still treated as a zip.
2. Static scan before any detonation: pipe-to-shell, base64-to-shell, encoded `exec`, PowerShell `-enc`, reverse shells, inline `python -c`, `os.system` / `shell=True`, privilege escalation, startup files, secret-shaped text, npm lifecycle scripts, zip path traversal. The matched text is not copied into the result.
3. No HMAC key means no signed approval and no detonation.
4. Detonate only in the selected runner. The runner reports observations. It cannot set a pass bit.
5. A pass signs an HMAC-SHA256 receipt (same canonical-JSON construction as the contract signature) and returns `STAGED` with `installed: false` and `executed: false`. Anything else is `BLOCKED`.

Runners:

| Runner | When it runs | What it is |
|---|---|---|
| `docker` (default) | Always, if Docker is installed and this program is not root | `docker run` with `--network=none`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, a non-root user, pid and memory limits, and no Docker socket. The image name is checked. Paths that contain `:` or a comma are refused so they cannot be read as volume options. |
| `audit` | Only with `--allow-weak-sandbox` | A child process (`python -I`) with an audit hook. It stops sockets, writes outside the throwaway folder, startup-file names, and dynamic exec of a dangerous snippet. It does not run shell scripts. |
| `plugin` | Only with `--trust-external-sandbox` | A program you supply, for a later cloud VM. Its JSON is judged here. Extra keys, a hash mismatch, or a bad event is a block. |
| inspect | Folders with no executable file | Nothing is executed. The text is still scanned. `verify --require-container` rejects this receipt. |

Zip and wheel members are scanned in memory (path traversal, symlink members, `os.system`, lifecycle scripts) and are not executed by the built-in runners.

## Tests

Command: `python3 -m unittest discover -s tests -t . -v`

| Result | Count |
|---|---|
| Passed | 113 |
| Skipped | 2 (sibling `source-check` checkout is not on this machine) |
| Failed | 0 |
| Install-gate tests (`tests/test_install.py`, `tests/test_install_cli.py`) | 53 |

`python3 demo.py` still passes (the original 8 contract fixtures, nothing executed).

Resource warnings were treated as errors for that run (`python3 -W error::ResourceWarning`). None fired.

The install tests include:

- A harmless Python sample, run through the audit checker, stages. The original file is unchanged. `note.txt` is not written beside it. `install verify` accepts the receipt. A flipped signature, a wrong file, an expired receipt, a wrong human ack, and `--require-container` all block.
- `examples/samples/malicious_encoded.py` (`exec` of base64) is blocked before the runner is called.
- `examples/samples/malicious_runtime.py` (write outside the folder) is blocked. The escape file is not created.
- `examples/samples/malicious_socket.py` is blocked for a network attempt.
- `curl … \| sh` is blocked and is not run. A command that would create a marker file if it were a shell is not run, and the marker is absent.
- A script that writes `curl | sh` into a new file during the run is blocked by the post-scan.
- A script that rewrites itself is blocked as a swap.
- A one-second infinite loop is a timeout, which is a block.
- Symlinks, hard links, zip-slip (`../`), a zip symlink member, a zip disguised as `.py`, and an oversize file are refused.
- The child process does not see `VIRGIL_GATE_HMAC_KEY` or a stand-in cloud key.
- A plugin does not start without `--trust-external-sandbox`. With the flag, a clean report can stage and a report that lists a network attempt cannot. `; touch` in the plugin command is not interpreted by a shell.
- Docker's argument list contains `--network=none` and `--cap-drop=ALL`, and rejects an image name with a semicolon, a volume path that smuggles `docker.sock`, and user id 0.
- The package source contains no `shell=True` and no `os.system(`.

CLI end-to-end (`python3 -m virgil_gate`, not an in-process call) covers the harmless sample (stage, save receipt, verify with an ack file) and the malicious samples.

## Threat model

The attacker is an artifact a person or an agent is about to install: a script, a skill folder, a wheel, or a one-line install command. They can also race the path (swap the file, plant a symlink or a hard link) and they can aim the static scanner at lookalike Unicode.

The gate assumes:

- The HMAC key stays in the environment and is not given to the artifact. Whoever holds the key can sign any verdict. That is the same limit as the contract gate.
- The human is the last control. A staged receipt is not an install.
- The Docker daemon and the image you name are a trust boundary for the container runner. A moved tag is a supply-chain risk; pass an image with a digest for anything real.
- An external plugin is a trust boundary. It is off until you opt in, and it still cannot force a pass by adding a `verdict` field.

In scope and tested: pinning the bytes that are scanned, refusing symlink and hard-link tricks, zip path traversal, not executing the install command, default deny (no report, bad report, hash mismatch, timeout, missing key, missing Docker), and a receipt that fails closed if it is edited or if it claims the tool executed or installed anything.

## Review passes

A second pass looked for bypasses and fixed what it found:

- `--command` used the same argparse destination as the subcommand name, so the install text replaced `install` and the CLI returned "unknown command". The flag now has its own destination.
- A script that builds `curl | sh` at runtime and writes it beside itself is blocked by a post-scan of new files, not only by the hook.
- Dynamic findings are collapsed to one entry per code so a double scan cannot bury the receipt.
- Docker error text and other reasons are passed through the same home-directory redaction as paths.
- The result-file pipes are closed, including when a plugin exits early.

Still out of reach of this pass: a payload that is purpose-built to lie to the in-process audit hook, and a container image that lies. Both are in the limits below. Neither one causes this tool to install.

## Known limits

- The audit runner shares a process with the audit hook. A payload written to attack that hook (walk frames, guess the result-file descriptor, exit before the parent finishes) can omit events. The parent still re-hashes the original bytes, checks a canary file, and scans files that remain. A network action that leaves no file and bypasses the hook is the residual. Do not treat an audit PASS as a strong guarantee. The receipt sets `"weak": true`.
- The Docker probe is the same worker, inside the container. A payload that fools the probe can produce a clean report. The container still has no network, no capabilities, and is not root, but a clean report is what gets staged. The human still has to agree, and this tool still does not install.
- There is no syscall log for a shell script. Shell is not run by the audit runner. In Docker, network is off and new files are scanned; a lone `curl` or `wget` in a shell script is a static block because the probe would not otherwise see the attempt.
- A folder of only notes can be staged without running anything, after the text scan. `--require-container` rejects that receipt.
- Wheels and zips are not executed by the built-in runners. A clean archive stays blocked (`NOT_DETONATED`) unless a sandbox you trust reports that it actually ran it.
- Comments that contain `curl | sh` are blocked. That is deliberate.
- After `verify` returns, a person could still swap the file before they install it themselves. This tool does not perform that install, so it cannot close that last race.
- On Windows, `O_NOFOLLOW` may be missing, so the symlink check is a name check with a race. The Docker runner in this build refuses to start on Windows.
- The default image is `python:3.12-alpine` by tag, not by digest.

## Leak scan

`tests/test_install.py` `test_repo_has_no_personal_or_secret_material` walks the repo (skipping `.git` and `__pycache__`) and fails if it finds:

- an address at gmail.com
- an `AKIA` access-key id
- an OpenSSH private key block with key material under the header
- the owner's personal email local-part

That test passed. The HMAC key in the repo is the existing published test string `TEST-ONLY-DUMMY-KEY-not-a-secret-virgil-gate-fixtures`. It is not a secret. No family, employer, or account material was added.

## Not done

Docker was not installed on the machine that ran these tests, so no live container was started. The Docker command line is tested as a list, and the same worker the container would run is what the audit tests execute. Nothing was merged, tagged, or released.
