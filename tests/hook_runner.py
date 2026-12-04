"""Test-only stand-in that runs the in-container worker on the host.

The product does not expose this. The install command cannot select it.
Tests use it to check the worker's own observations. It is not an approval path.
"""
from __future__ import annotations

import hmac
import secrets
import sys
from pathlib import Path

from virgil_gate.canonical import InputError, loads_strict
from virgil_gate.install_pin import PinnedArtifact
from virgil_gate.install_sandbox import (
    WORKER_PATH,
    SandboxError,
    _apply_host,
    _note_overflow,
    _short,
    blank_observation,
    child_env,
    run_capped,
)


class HookRunner:
    name = "hook-test"
    isolation = "container"
    host_attested = False

    def __init__(self) -> None:
        self.calls = 0

    def detonate(self, pinned: PinnedArtifact, *, timeout_s: float) -> dict:
        self.calls += 1
        self.host_attested = False
        if pinned.detonation == "shell":
            return blank_observation(
                pinned.sha256, monitor="hook-test/refuse", detonated=False, refuse="NOT_DETONATED"
            )
        if pinned.detonation != "python" or not pinned.entry_rel:
            return blank_observation(
                pinned.sha256, monitor="hook-test/refuse", detonated=False, refuse="NOT_DETONATED"
            )
        base = Path(pinned.staged_dir).parent
        canary = base / "canary"
        result = base / "result.json"
        nonce = secrets.token_hex(16)
        token = secrets.token_bytes(16)
        canary.write_bytes(token)
        canary_inode = canary.stat().st_ino
        result.write_bytes(b"")
        result_inode = result.stat().st_ino
        argv = [
            sys.executable,
            "-I",
            str(WORKER_PATH),
            "--work",
            pinned.staged_dir,
            "--result",
            str(result),
            "--canary",
            str(canary),
            "--nonce",
            nonce,
            "--sha256",
            pinned.sha256,
            "--timeout",
            str(int(timeout_s)),
            "--exec",
            "python",
            "--entry",
            pinned.entry_rel,
            "--stdout-result",
            "0",
            "--inside-container",
            "0",
        ]
        _code, _out, err, timed_out, overflow = run_capped(
            argv, timeout=float(timeout_s) + 2.0, env=child_env(), cwd=pinned.staged_dir
        )
        obs = self._read_result(result, result_inode, nonce, pinned.sha256, timed_out, err)
        try:
            if canary.stat().st_ino != canary_inode or canary.read_bytes() != token:
                obs["canary_ok"] = False
        except OSError:
            obs["canary_ok"] = False
        _note_overflow(obs, overflow)
        _apply_host(obs, pinned)
        return obs

    def _read_result(self, result: Path, inode: int, nonce: str, sha: str, timed_out: bool, err: bytes) -> dict:
        try:
            if result.stat().st_ino != inode:
                raise SandboxError("SANDBOX_ESCAPE", "the sandbox result file was replaced")
            text = result.read_text(encoding="utf-8")
        except SandboxError:
            raise
        except OSError as exc:
            raise SandboxError("SANDBOX_PROTOCOL", "the sandbox result could not be read") from exc
        if not text.strip():
            if timed_out:
                obs = blank_observation(sha, monitor="hook-test", detonated=False, timed_out=True, exit_code=124)
                obs["stderr_excerpt"] = _short(err.decode("utf-8", "replace"), 200)
                return obs
            raise SandboxError("SANDBOX_PROTOCOL", "the sandbox exited without a result")
        try:
            raw = loads_strict(text)
        except InputError as exc:
            raise SandboxError("SANDBOX_PROTOCOL", "the sandbox result was not valid JSON") from exc
        if not isinstance(raw, dict):
            raise SandboxError("SANDBOX_PROTOCOL", "the sandbox result was not an object")
        reported = raw.get("nonce")
        if not isinstance(reported, str) or not hmac.compare_digest(reported, nonce):
            raise SandboxError("SANDBOX_PROTOCOL", "the sandbox result did not match this run")
        raw.pop("nonce", None)
        if timed_out:
            raw["timed_out"] = True
            raw["complete"] = False
        return raw
