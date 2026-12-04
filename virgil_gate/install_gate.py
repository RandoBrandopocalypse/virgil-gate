"""Sandbox-before-install gate.

Order, and the first failure wins the status (every reason is still listed):

1. Pin the artifact to a private copy and fingerprint it. A symlink, a hard link,
   a path that escapes the folder, or a claimed sha256 that does not match is a block.
2. Static scan of those exact bytes (and of an optional install command). Obvious
   traps such as ``curl | sh`` are blocked here, and the command is never run.
3. Refuse to detonate when there is no HMAC key. A pass has to be signed.
4. Detonate only inside Docker or an opted-in plugin. Docker shares a network
   namespace with a sinkhole container. A pass requires the host's own reading of
   that log: no attempts, a clean exit, and a clean scan of the work directory.
   There is no host audit runner. Archives are scanned but not executed.
5. Judge the runner's report. The runner does not get to declare a pass. No report,
   a bad report, a hash mismatch, a timeout, or a bad behavior is a block.
6. A pass only stages a signed receipt for a person. This module never installs.
   The HMAC key is read only after every sandbox child has exited.

A folder of notes is not an approval. Nothing ran, so the result is ``INERT_REVIEW``
and the process does not exit 0. ``verify`` accepts a receipt only when it is signed
with ``sandbox.host_attested`` true.
"""
from __future__ import annotations

import errno
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import DISCLAIMER, __version__
from .canonical import InputError, iso_z, parse_aware_utc
from .install_limits import (
    CLOCK_SKEW_S,
    DEFAULT_TIMEOUT_S,
    DEFAULT_TTL_S,
    MAX_COMMAND_CHARS,
    MAX_FILE_BYTES,
    MAX_TIMEOUT_S,
    MAX_TTL_S,
    MIN_KEY_BYTES,
    MIN_TIMEOUT_S,
    MIN_TTL_S,
    RECEIPT_VERSION,
)
from .install_pin import PinError, PinnedArtifact, config_blocks, pin_path, staged_bytes
from .install_receipt import (
    ReceiptError,
    command_sha256,
    hashes_equal,
    receipt_sha256,
    sign_receipt,
    verify_receipt_signature,
)
from .install_sandbox import (
    DEFAULT_SINKHOLE_IMAGE,
    DockerRunner,
    PluginRunner,
    SandboxError,
    blank_observation,
    host_post_scan,
    normalize_observation,
)
from .install_static import primary_block, scan_bytes, scan_command, scan_zip, sniff_kind

_KIND_ALIASES = {
    "file": "file",
    "script": "file",
    "skill": "skill-folder",
    "skill-folder": "skill-folder",
    "archive": "archive",
    "wheel": "archive",
    "zip": "archive",
    "binary": "binary",
}
_STRUCTURAL = {
    "binary": ("UNSUPPORTED_BINARY", "This is a binary. The built-in checkers do not run binaries."),
    "unsupported": ("UNSUPPORTED_ARCHIVE", "This archive type is not unpacked. Unpack it yourself and check the folder."),
    "unknown": ("UNKNOWN_CONTENT", "A file in this artifact is not a kind of file the checker accepts."),
    "mixed": ("MIXED_EXECUTABLES", "This folder mixes scripts of different kinds. Split them and check each one."),
    "multiple-python": (
        "MULTIPLE_PYTHON",
        "This folder has more than one Python file. The checker will not run one of them and skip the rest.",
    ),
}
_PLAIN = {
    "PASS": "The checks finished without a blocked behavior. Nothing was installed. A person still has to agree.",
    "INERT_OK": "No executable file was found, and the text scan was clean. Nothing was run and nothing was installed.",
    "INERT_REVIEW": "Nothing was executed. Notes are not an approval. A person has to read them. Nothing was installed.",
    "NOT_ATTESTED": "This approval was not backed by the host's own network log. Nothing was installed.",
    "SINKHOLE_FAILED": "The network log did not start or could not be read. Nothing was approved.",
    "STARTUP_FILE": "A startup file such as .bashrc or .profile was created in the work directory.",
    "PIPE_TO_SHELL": "This looks like a pipe-to-shell install. It was not downloaded and not run.",
    "BASE64_PIPE": "This looks like a decoded payload piped into a shell. It was not run.",
    "EXEC_DECODE": "This looks like an encoded command passed to exec or eval. It was not run.",
    "PROCESS_SUBSTITUTION": "This looks like a shell process substitution that downloads a script. It was not run.",
    "POWERSHELL_ENCODED": "This looks like an encoded PowerShell command. It was not run.",
    "REVERSE_SHELL": "This looks like a reverse shell. It was not run.",
    "INLINE_CODE": "This command runs inline code. It was not run.",
    "OS_SYSTEM": "This runs a shell command from inside the file. It was not run.",
    "NPM_LIFECYCLE": "An install script (preinstall, install, postinstall, or prepare) is present. It was not run.",
    "PRIVILEGE_ESCALATION": "This asks for higher privileges. It was not run.",
    "PERSISTENCE": "This touches a startup file such as a shell rc, cron, or a login item.",
    "SECRET_MATERIAL": "This looks for a key, a credential, or a secret file.",
    "NETWORK_COMMAND": "This shell command uses the network. It was not run.",
    "NETWORK_ATTEMPT": "The sandbox saw a network attempt. The install is blocked.",
    "FILE_OUTSIDE_WORKDIR": "The sandbox saw a write or read outside the throwaway folder.",
    "OBFUSCATION": "The sandbox saw an encoded or dynamic command.",
    "SECRET_ACCESS": "The sandbox saw an attempt to read a secret.",
    "HASH_MISMATCH": "The file that was checked is not the file you asked to install.",
    "ARTIFACT_MUTATED": "The file changed while it was being checked. That is treated as a swap.",
    "SANDBOX_ESCAPE": "The sandbox's own control file was modified.",
    "TIMEOUT": "The sandbox timed out. A timeout is a block, not a pass.",
    "SANDBOX_EXIT": "The sandbox did not exit cleanly.",
    "SANDBOX_PROTOCOL": "The sandbox did not return a report this checker could trust.",
    "SANDBOX_UNAVAILABLE": "No sandbox was available, so nothing was run and the install is blocked.",
    "NOT_DETONATED": "The file was not executed in a sandbox, so it cannot be approved.",
    "NEEDS_CONTAINER": "This file needs the container runner. The Python checker will not run shell scripts.",
    "WEAK_SANDBOX": "This approval did not come from a container the checker controlled. Nothing was installed.",
    "MONITOR_UNTRUSTED": (
        "The host did not attest this run from its own network log and work-directory scan. "
        "A container report on its own is not an approval. Nothing was installed."
    ),
    "IMAGE_NOT_PINNED": "The container image is not pinned by sha256 digest, so it was not run.",
    "EXEC_NETWORK": "This file uses exec or eval next to a network import. It was not run.",
    "INSTALLER_FILE": "setup.py, conftest.py, or a .pth file is an installer entrypoint. It was not run.",
    "AGENT_CONFIG": "This folder contains agent, IDE, or editor config that can run code. It was not approved.",
    "PACKAGE_CONFIG": "package.json or pyproject.toml can run code at install time. It was not approved.",
    "MULTIPLE_PYTHON": "This folder has more than one Python file. The checker will not run just one of them.",
    "CLOCK_SKEW": "The time on this approval is too far from the current time.",
    "TTL_TOO_LONG": "This approval is valid for longer than the checker allows.",
    "KEY_TOO_SHORT": "The HMAC key is shorter than 16 bytes, so nothing was signed.",
    "FUTURE_RECEIPT": "This approval says it was checked in the future.",
    "EXTERNAL_UNTRUSTED": "An external sandbox is not used unless you pass --trust-external-sandbox. Nothing was run.",
    "KEY_MISSING": "No HMAC key was set, so a pass cannot be signed. Nothing was run.",
    "ARTIFACT_REQUIRED": "There is no file to fingerprint. Pass the downloaded file or folder. The command was not run.",
    "SYMLINK_REFUSED": "A symlink was refused so the checker cannot be pointed at a different file.",
    "HARDLINK_REFUSED": "A hard link was refused so the same bytes cannot also live somewhere else.",
    "PATH_TRAVERSAL": "A path tried to leave the artifact. It was not unpacked.",
    "KIND_MISMATCH": "The file you have now is not the same kind of file that was approved.",
    "EXPIRED": "This approval has expired. Check the file again.",
    "SIGNATURE_INVALID": "The approval signature does not match. It was edited, or it was signed with a different key.",
    "ACK_MISMATCH": "The human agreement does not match this approval.",
    "ACK_REQUIRED": "This check wants the human agreement (the receipt sha256) and it was not provided.",
    "NOT_AN_APPROVAL": "This receipt is not an approval. A blocked receipt cannot be used to install.",
    "RECEIPT_OK": "The approval matches this exact file and is still in date. Nothing was installed.",
    "ENTRYPOINT_AMBIGUOUS": "More than one Python file is present and none is main.py. Name one main.py.",
    "OUTPUT_LIMIT": "The sandbox produced too much output and was stopped.",
    "REFUSING_ROOT": "Refusing to start a container while running as root.",
    "ISOLATION_UNKNOWN": "The sandbox did not name a kind of isolation this checker accepts.",
    "SCHEMA_ERROR": "The receipt is not in the expected shape.",
    "UNSAFE_PATH": "A path was refused because a sandbox could misread it.",
    "UNSAFE_IMAGE": "That container image name was refused.",
    "UNSUPPORTED_BINARY": "This is a binary. The built-in checkers do not run binaries.",
    "UNSUPPORTED_ARCHIVE": "This archive type is not unpacked. Unpack it yourself and check the folder.",
    "UNKNOWN_CONTENT": "A file in this artifact is not a kind of file the checker accepts.",
    "MIXED_EXECUTABLES": "This folder mixes scripts of different kinds. Split them and check each one.",
    "TOO_LARGE": "The artifact is larger than the checker allows.",
    "TOO_MANY_FILES": "The artifact has too many files.",
    "ENCRYPTED_ARCHIVE": "An encrypted archive cannot be scanned.",
    "ARCHIVE_UNREADABLE": "The archive could not be read.",
    "NPM_PARSE": "package.json is not valid JSON.",
    "UNSAFE_NAME": "A file name in the artifact is not safe to pin.",
    "UNSAFE_FILE_TYPE": "Only regular files and folders can be checked.",
    "DROPPED_PAYLOAD": "The sandbox left behind a file the checker could not read.",
    "FILE_UNREADABLE": "The file could not be read.",
}


def _plain(code: str) -> str:
    return _PLAIN.get(code, "The install is blocked.")


def _dedupe(items: list[str]) -> list[str]:
    seen: list[str] = []
    for item in items:
        if item not in seen:
            seen.append(item)
    return seen


def normalize_sha256(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise InputError("BAD_ARGUMENTS", "sha256 must be 64 hex characters")
    folded = value.strip().lower()
    if len(folded) != 64 or any(ch not in "0123456789abcdef" for ch in folded):
        raise InputError("BAD_ARGUMENTS", "sha256 must be 64 hex characters")
    return folded


def normalize_kind(value: str | None) -> str | None:
    if value is None:
        return None
    key = value.strip().lower()
    if key not in _KIND_ALIASES:
        raise InputError("BAD_ARGUMENTS", "kind must be file, skill-folder, archive, wheel, or zip")
    return _KIND_ALIASES[key]


def _aware(as_of: datetime) -> datetime:
    if as_of.tzinfo is None or as_of.utcoffset() is None:
        raise InputError("NAIVE_TIMESTAMP", "as_of must be timezone-aware")
    return as_of.astimezone(timezone.utc)


def _reject_skew(as_of: datetime) -> None:
    delta = abs((as_of - datetime.now(timezone.utc)).total_seconds())
    if delta > CLOCK_SKEW_S:
        raise InputError("CLOCK_SKEW", "as_of is more than 5 minutes from the current time")


_SECRET_ENV = re.compile(r"(KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL)", re.IGNORECASE)


def _pop_secret_env() -> dict[str, str]:
    """Take secrets out of this process's environment before a child can read /proc/pid/environ."""
    saved: dict[str, str] = {}
    for key in list(os.environ):
        if _SECRET_ENV.search(key):
            saved[key] = os.environ.pop(key)
    return saved


def _restore_env(saved: dict[str, str]) -> None:
    os.environ.update(saved)


def _redact(text: str) -> str:
    try:
        home = str(Path.home())
    except RuntimeError:
        return text
    if home and home not in {"/", ""} and home in text:
        return text.replace(home, "~")
    return text


def _scan_pinned(pinned: PinnedArtifact) -> list[dict]:
    findings: list[dict] = []
    for rel in sorted(pinned.file_hashes):
        data = staged_bytes(pinned, rel)
        findings.extend(scan_bytes(data, filename=rel))
        if sniff_kind(data, rel) == "archive":
            findings.extend(scan_zip(Path(pinned.staged_dir) / rel))
    if pinned.detonation in _STRUCTURAL:
        code, detail = _STRUCTURAL[pinned.detonation]
        findings.append({"source": "static", "severity": "block", "code": code, "detail": detail, "path": pinned.filename})
    if pinned.detonation == "python" and not pinned.entry_rel:
        findings.append(
            {
                "source": "static",
                "severity": "block",
                "code": "ENTRYPOINT_AMBIGUOUS",
                "detail": _plain("ENTRYPOINT_AMBIGUOUS"),
                "path": pinned.filename,
            }
        )
    for code, rel in config_blocks(list(pinned.file_hashes) + [item.get("path", "") for item in pinned.manifest]):
        findings.append(
            {"source": "static", "severity": "block", "code": code, "detail": _plain(code), "path": rel}
        )
    return findings


def _dynamic_findings(obs: dict) -> list[dict]:
    mapping = (
        ("files_outside_workdir", "FILE_OUTSIDE_WORKDIR"),
        ("network_attempts", "NETWORK_ATTEMPT"),
        ("persistence", "PERSISTENCE"),
        ("privilege_escalation", "PRIVILEGE_ESCALATION"),
        ("obfuscation", "OBFUSCATION"),
        ("secrets_access", "SECRET_ACCESS"),
    )
    found = []
    seen: set[str] = set()
    for key, code in mapping:
        for detail in obs.get(key) or []:
            if code in seen:
                continue
            seen.add(code)
            found.append({"source": "sandbox", "severity": "block", "code": code, "detail": _redact(str(detail))[:180]})
    for item in obs.get("dropped_findings") or []:
        if item.get("severity") != "block":
            continue
        code = str(item.get("code") or "DROPPED_PAYLOAD")
        if code in seen:
            continue
        seen.add(code)
        found.append(
            {
                "source": "sandbox",
                "severity": "block",
                "code": code,
                "detail": _redact(str(item.get("detail") or ""))[:180],
            }
        )
    return found[:40]


def _judge(obs: dict, problems: list[str]) -> list[str]:
    reasons: list[str] = []
    if obs.get("files_outside_workdir"):
        reasons.append("FILE_OUTSIDE_WORKDIR")
    if obs.get("network_attempts"):
        reasons.append("NETWORK_ATTEMPT")
    if obs.get("persistence"):
        reasons.append("PERSISTENCE")
    if obs.get("privilege_escalation"):
        reasons.append("PRIVILEGE_ESCALATION")
    if obs.get("obfuscation"):
        reasons.append("OBFUSCATION")
    if obs.get("secrets_access"):
        reasons.append("SECRET_ACCESS")
    for item in obs.get("dropped_findings") or []:
        if item.get("severity") == "block":
            reasons.append(str(item.get("code") or "DROPPED_PAYLOAD"))
    reasons.extend(problems)
    return _dedupe(reasons)


class _Built(tuple):
    pass


def build_runner(name: str, *, plugin_argv: list[str] | None, docker_image: str, sinkhole_image: str = DEFAULT_SINKHOLE_IMAGE):
    if name == "docker":
        return DockerRunner(image=docker_image, sinkhole_image=sinkhole_image)
    if name == "audit":
        raise InputError(
            "BAD_ARGUMENTS",
            "the host audit runner has been removed because it ran untrusted code on this machine",
        )
    if name == "plugin":
        if not plugin_argv:
            raise InputError("BAD_ARGUMENTS", "--runner plugin needs --plugin-cmd")
        return PluginRunner(plugin_argv)
    raise InputError("BAD_ARGUMENTS", "runner must be docker or plugin")


def check_install(
    *,
    artifact: str | None = None,
    command: str | None = None,
    kind: str | None = None,
    claimed_sha256: str | None = None,
    runner=None,
    runner_name: str = "docker",
    plugin_argv: list[str] | None = None,
    docker_image: str = "python:3.12-alpine",
    sinkhole_image: str = DEFAULT_SINKHOLE_IMAGE,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    ttl_s: int = DEFAULT_TTL_S,
    as_of: datetime,
    hmac_key: bytes | None,
    allow_weak: bool = False,
    trust_external: bool = False,
    allow_clock_override: bool = False,
    key_pending: bool = False,
    read_key=None,
) -> dict:
    as_of = _aware(as_of)
    if not allow_clock_override:
        _reject_skew(as_of)
    if timeout_s < MIN_TIMEOUT_S or timeout_s > MAX_TIMEOUT_S:
        raise InputError("BAD_ARGUMENTS", f"timeout must be between {MIN_TIMEOUT_S} and {MAX_TIMEOUT_S} seconds")
    if ttl_s < MIN_TTL_S or ttl_s > MAX_TTL_S:
        raise InputError("BAD_ARGUMENTS", "ttl must be between 60 seconds and 7 days")
    if command is not None and (not isinstance(command, str) or len(command) > MAX_COMMAND_CHARS):
        raise InputError("BAD_ARGUMENTS", "command is missing or too long")
    claimed = normalize_sha256(claimed_sha256)
    held = {"key": hmac_key, "read": read_key}

    def materialize() -> bytes | None:
        """Read the HMAC key. Call this only after every sandbox child has exited."""
        if held["read"] is not None:
            held["key"] = held["read"]()
            held["read"] = None
        return held["key"]
    claimed_kind = normalize_kind(kind)
    command_text = command.strip() if isinstance(command, str) else ""
    if not artifact and not command_text:
        raise InputError("BAD_ARGUMENTS", "provide a file or folder with --artifact, or a command to reject")

    pinned: PinnedArtifact | None = None
    try:
        static: list[dict] = []
        if command_text:
            static.extend(scan_command(command_text))
        if artifact:
            try:
                pinned = pin_path(artifact, claimed_kind=claimed_kind)
            except PinError as exc:
                if exc.code == "FILE_UNREADABLE":
                    raise InputError("FILE_UNREADABLE", str(exc)) from None
                return _finish(
                    status="BLOCKED",
                    verdict="FAIL",
                    reasons=[exc.code],
                    as_of=as_of,
                    ttl_s=ttl_s,
                    hmac_key=materialize(),
                    pinned=None,
                    command_text=command_text,
                    static=[{"source": "static", "severity": "block", "code": exc.code, "detail": str(exc)}],
                    obs=None,
                    sandbox_meta={"runner": runner_name, "isolation": "none", "ran": False, "monitor": ""},
                    timeout_s=timeout_s,
                )
            static.extend(_scan_pinned(pinned))
            if claimed is not None and not hashes_equal(claimed, pinned.sha256):
                static.append(
                    {
                        "source": "static",
                        "severity": "block",
                        "code": "HASH_MISMATCH",
                        "detail": _plain("HASH_MISMATCH"),
                        "path": pinned.filename,
                    }
                )
        block = primary_block(static)
        if block is not None or pinned is None:
            codes = [str(item["code"]) for item in static if item.get("severity") == "block"]
            if block is not None:
                lead = str(block["code"])
                codes = [lead] + [code for code in codes if code != lead]
            reasons = codes or ["ARTIFACT_REQUIRED"]
            return _finish(
                status="BLOCKED",
                verdict="FAIL",
                reasons=reasons,
                as_of=as_of,
                ttl_s=ttl_s,
                hmac_key=materialize(),
                pinned=pinned,
                command_text=command_text,
                static=static,
                obs=None,
                sandbox_meta={"runner": runner_name, "isolation": "none", "ran": False, "monitor": ""},
                timeout_s=timeout_s,
            )
        if pinned.detonation == "inert":
            # Nothing ran. Exit is not 0, and this is not an approval.
            return _finish(
                status="BLOCKED",
                verdict="FAIL",
                reasons=["INERT_REVIEW"],
                as_of=as_of,
                ttl_s=ttl_s,
                hmac_key=materialize() if (hmac_key or key_pending) else None,
                pinned=pinned,
                command_text=command_text,
                static=static,
                obs=blank_observation(pinned.sha256, monitor="virgil-gate-inspect", detonated=False),
                sandbox_meta={"runner": "inspect", "isolation": "inert-inspect", "ran": False, "monitor": "virgil-gate-inspect", "host_attested": False},
                timeout_s=timeout_s,
            )
        if not hmac_key and not key_pending:
            return _finish(
                status="BLOCKED",
                verdict="FAIL",
                reasons=["KEY_MISSING"],
                as_of=as_of,
                ttl_s=ttl_s,
                hmac_key=None,
                pinned=pinned,
                command_text=command_text,
                static=static,
                obs=None,
                sandbox_meta={"runner": runner_name, "isolation": "none", "ran": False, "monitor": ""},
                timeout_s=timeout_s,
            )
        active = runner if runner is not None else build_runner(
            runner_name, plugin_argv=plugin_argv, docker_image=docker_image, sinkhole_image=sinkhole_image
        )
        isolation = getattr(active, "isolation", "none")
        active_name = getattr(active, "name", runner_name)
        if isolation == "external" and not trust_external:
            return _finish(
                status="BLOCKED",
                verdict="FAIL",
                reasons=["EXTERNAL_UNTRUSTED"],
                as_of=as_of,
                ttl_s=ttl_s,
                hmac_key=materialize(),
                pinned=pinned,
                command_text=command_text,
                static=static,
                obs=None,
                sandbox_meta={"runner": active_name, "isolation": isolation, "ran": False, "monitor": ""},
                timeout_s=timeout_s,
            )
        if isolation not in {"container", "external"}:
            return _finish(
                status="BLOCKED",
                verdict="FAIL",
                reasons=["ISOLATION_UNKNOWN"],
                as_of=as_of,
                ttl_s=ttl_s,
                hmac_key=materialize(),
                pinned=pinned,
                command_text=command_text,
                static=static,
                obs=None,
                sandbox_meta={"runner": active_name, "isolation": str(isolation), "ran": False, "monitor": ""},
                timeout_s=timeout_s,
            )
        hidden = _pop_secret_env()
        try:
            try:
                raw = active.detonate(pinned, timeout_s=float(timeout_s))
            except SandboxError as exc:
                # Unavailable means the sandbox never started. Do not tell the person it ran.
                started = exc.code not in {"SANDBOX_UNAVAILABLE", "REFUSING_ROOT", "UNSAFE_IMAGE", "UNSAFE_PATH"}
                return _finish(
                    status="BLOCKED",
                    verdict="FAIL",
                    reasons=[exc.code],
                    as_of=as_of,
                    ttl_s=ttl_s,
                    hmac_key=materialize(),
                    pinned=pinned,
                    command_text=command_text,
                    static=static,
                    obs=None,
                    sandbox_meta={"runner": active_name, "isolation": isolation, "ran": started, "monitor": ""},
                    timeout_s=timeout_s,
                    reason=str(exc),
                )
            if isinstance(raw, dict):
                # Host scan is the evidence. A report written by the payload cannot erase it.
                _merge_host(raw, pinned)
            try:
                obs, problems = normalize_observation(raw, expected_sha=pinned.sha256)
            except SandboxError as exc:
                return _finish(
                    status="BLOCKED",
                    verdict="FAIL",
                    reasons=[exc.code],
                    as_of=as_of,
                    ttl_s=ttl_s,
                    hmac_key=materialize(),
                    pinned=pinned,
                    command_text=command_text,
                    static=static,
                    obs=None,
                    sandbox_meta={"runner": active_name, "isolation": isolation, "ran": True, "monitor": ""},
                    timeout_s=timeout_s,
                    reason=str(exc),
                )
            return _decide(
                pinned=pinned,
                command_text=command_text,
                static=static,
                obs=obs,
                problems=problems,
                sandbox_meta=_sandbox_meta(
                    active,
                    runner=active_name,
                    isolation=isolation,
                    ran=True,
                    monitor=str(obs.get("monitor", "")),
                ),
                as_of=as_of,
                ttl_s=ttl_s,
                hmac_key=materialize(),
                timeout_s=timeout_s,
                inert=False,
            )
        finally:
            _restore_env(hidden)
    finally:
        if pinned is not None:
            try:
                pinned.cleanup()
            except OSError:
                # A sample can remove write permission on its own work directory.
                # That must not replace the decision with a traceback.
                pass


def _sandbox_meta(active: object, *, runner: str, isolation: str, ran: bool, monitor: str) -> dict:
    """Copy the runner's attestation. A container pass requires IPv6 ``on``.

    A missing value on a container run is ``unobservable`` and is not attested.
    """
    ipv6 = getattr(active, "ipv6_state", None)
    attested = bool(getattr(active, "host_attested", False))
    if isolation == "container" and ipv6 != "on":
        attested = False
        if ipv6 not in {"disabled", "unobservable"}:
            ipv6 = "unobservable"
    elif isinstance(ipv6, str) and ipv6 != "on":
        attested = False
    meta = {
        "runner": runner,
        "isolation": isolation,
        "ran": ran,
        "monitor": monitor,
        "host_attested": attested,
    }
    if ipv6 in {"on", "disabled", "unobservable"}:
        meta["ipv6"] = ipv6
    return meta


def _merge_host(raw: dict, pinned: PinnedArtifact) -> None:
    problem, dropped, created = host_post_scan(pinned)
    current = list(raw.get("dropped_findings") or [])
    raw["dropped_findings"] = current + dropped
    if problem == "ARTIFACT_MUTATED":
        raw["artifact_mutated"] = True
    elif problem:
        raw["dropped_findings"].append(
            {"source": "sandbox", "severity": "block", "code": problem, "detail": problem}
        )
    if created:
        existing = [item for item in raw.get("files_inside_workdir") or [] if isinstance(item, str)]
        raw["files_inside_workdir"] = list(dict.fromkeys([*existing, *created]))[:30]


def _external_pass_reason() -> str:
    return (
        "The external sandbox you named reported a clean run. This tool did not watch that run. "
        "Nothing was installed. A person still has to agree."
    )


def _decide(
    *,
    pinned: PinnedArtifact,
    command_text: str,
    static: list[dict],
    obs: dict,
    problems: list[str],
    sandbox_meta: dict,
    as_of: datetime,
    ttl_s: int,
    hmac_key: bytes,
    timeout_s: int,
    inert: bool,
) -> dict:
    reasons = _judge(obs, problems)
    sandbox_meta = dict(sandbox_meta)
    if sandbox_meta.get("isolation") != "inert-inspect":
        sandbox_meta["ran"] = bool(obs.get("detonated"))
    # The payload can rewrite an in-process or container report, and there is no
    # separate network log on the host. A clean report from those runners is not a pass.
    if (
        not reasons
        and not inert
        and sandbox_meta.get("isolation") == "container"
        and not sandbox_meta.get("host_attested")
    ):
        reasons = ["MONITOR_UNTRUSTED"]
    if not reasons and inert:
        reasons = ["INERT_REVIEW"]
    if not reasons:
        reasons = ["PASS"]
    blocked = reasons[0] != "PASS"
    if blocked:
        return _finish(
            status="BLOCKED",
            verdict="FAIL",
            reasons=reasons,
            as_of=as_of,
            ttl_s=ttl_s,
            hmac_key=hmac_key,
            pinned=pinned,
            command_text=command_text,
            static=static,
            obs=obs,
            sandbox_meta=sandbox_meta,
            timeout_s=timeout_s,
        )
    code = "PASS"
    reason = _external_pass_reason() if sandbox_meta.get("isolation") == "external" and code == "PASS" else None
    return _finish(
        status="STAGED",
        verdict="PASS",
        reasons=[code],
        as_of=as_of,
        ttl_s=ttl_s,
        hmac_key=hmac_key,
        pinned=pinned,
        command_text=command_text,
        static=static,
        obs=obs,
        sandbox_meta=sandbox_meta,
        timeout_s=timeout_s,
        reason=reason,
    )


def verify_install(
    *,
    artifact: str,
    receipt: dict,
    as_of: datetime | None = None,
    hmac_key: bytes | None,
    ack: str | None = None,
    require_ack: bool = True,
    require_container: bool = True,
    allow_clock_override: bool = False,
    emit_dir: str | None = None,
) -> dict:
    """Confirm a signed approval still matches this exact file. This does not install it.

    The clock is the real current time. ``as_of`` is accepted only when
    ``allow_clock_override`` is set, which the CLI never does.
    """
    if as_of is not None and not allow_clock_override:
        raise InputError("CLOCK_SKEW", "verify uses the current time and does not accept --as-of")
    as_of = _aware(as_of) if as_of is not None else datetime.now(timezone.utc)
    if not allow_clock_override:
        _reject_skew(as_of)
    if not hmac_key:
        return _verify_result("BLOCKED", ["KEY_MISSING"], as_of, artifact_sha=None)
    try:
        body = verify_receipt_signature(receipt, hmac_key)
    except ReceiptError as exc:
        return _verify_result("BLOCKED", [exc.code], as_of, artifact_sha=None, reason=str(exc))
    if body.get("receipt") != RECEIPT_VERSION or body.get("verdict") != "PASS" or body.get("status") != "STAGED":
        return _verify_result("BLOCKED", ["NOT_AN_APPROVAL"], as_of, artifact_sha=None)
    if body.get("executed") is not False or body.get("installed") is not False or body.get("requires_human_ack") is not True:
        return _verify_result("BLOCKED", ["NOT_AN_APPROVAL"], as_of, artifact_sha=None)
    try:
        expires = parse_aware_utc(body.get("expires_at"), "expires_at")
    except InputError as exc:
        return _verify_result("BLOCKED", ["SCHEMA_ERROR"], as_of, artifact_sha=None, reason=str(exc))
    if expires <= as_of:
        return _verify_result("BLOCKED", ["EXPIRED"], as_of, artifact_sha=None)
    try:
        receipt_as_of = parse_aware_utc(body.get("as_of"), "as_of")
    except InputError as exc:
        return _verify_result("BLOCKED", ["SCHEMA_ERROR"], as_of, artifact_sha=None, reason=str(exc))
    if (receipt_as_of - as_of).total_seconds() > CLOCK_SKEW_S:
        return _verify_result("BLOCKED", ["FUTURE_RECEIPT"], as_of, artifact_sha=None)
    if (expires - receipt_as_of).total_seconds() > MAX_TTL_S:
        return _verify_result("BLOCKED", ["TTL_TOO_LONG"], as_of, artifact_sha=None)
    sandbox = body.get("sandbox") if isinstance(body.get("sandbox"), dict) else {}
    isolation = sandbox.get("isolation")
    if require_container and isolation != "container":
        return _verify_result("BLOCKED", ["WEAK_SANDBOX"], as_of, artifact_sha=None)
    if sandbox.get("host_attested") is not True or sandbox.get("ipv6") != "on":
        return _verify_result("BLOCKED", ["NOT_ATTESTED"], as_of, artifact_sha=None)
    if isolation not in {"container", "external", "inert-inspect"}:
        return _verify_result("BLOCKED", ["ISOLATION_UNKNOWN"], as_of, artifact_sha=None)
    artifact_info = body.get("artifact") if isinstance(body.get("artifact"), dict) else {}
    try:
        pinned = pin_path(artifact)
    except PinError as exc:
        if exc.code == "FILE_UNREADABLE":
            raise InputError("FILE_UNREADABLE", str(exc)) from None
        return _verify_result("BLOCKED", [exc.code], as_of, artifact_sha=None, reason=str(exc))
    try:
        if not hashes_equal(pinned.sha256, artifact_info.get("sha256")):
            return _verify_result("BLOCKED", ["HASH_MISMATCH"], as_of, artifact_sha=pinned.sha256)
        if pinned.kind != artifact_info.get("kind") or pinned.detonation != artifact_info.get("detonation"):
            return _verify_result("BLOCKED", ["KIND_MISMATCH"], as_of, artifact_sha=pinned.sha256)
        findings = _scan_pinned(pinned)
        block = primary_block(findings)
        if block is not None:
            return _verify_result("BLOCKED", [str(block["code"])], as_of, artifact_sha=pinned.sha256)
        digest = receipt_sha256(receipt)
        if require_ack and not ack:
            return _verify_result("BLOCKED", ["ACK_REQUIRED"], as_of, artifact_sha=pinned.sha256, receipt_digest=digest)
        if ack is not None:
            try:
                ack_norm = normalize_sha256(ack)
            except InputError:
                ack_norm = None
            if not hashes_equal(ack_norm, digest):
                return _verify_result("BLOCKED", ["ACK_MISMATCH"], as_of, artifact_sha=pinned.sha256, receipt_digest=digest)
        if emit_dir:
            _emit_pinned(pinned, emit_dir)
        return _verify_result(
            "STAGED",
            ["RECEIPT_OK"],
            as_of,
            artifact_sha=pinned.sha256,
            receipt_digest=digest,
            isolation=str(isolation),
        )
    finally:
        pinned.cleanup()


def _emit_dir_flags() -> int:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    return flags


def _emit_subdir(parent_fd: int, name: str) -> int:
    """Open or create a directory without following a symlink."""
    flags = _emit_dir_flags()
    try:
        return os.open(name, flags, dir_fd=parent_fd)
    except FileNotFoundError:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
        return os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            raise InputError("SYMLINK_REFUSED", "refusing to emit through a symlink") from None
        raise InputError("FILE_UNREADABLE", f"cannot create {name}: {exc.strerror}") from None


def _emit_pinned(pinned: PinnedArtifact, emit_dir: str) -> None:
    """Copy the exact pinned bytes into a new folder. This still does not install them."""
    dest = Path(emit_dir)
    if dest.is_symlink() or os.path.islink(dest):
        raise InputError("SYMLINK_REFUSED", "refusing to emit through a symlink")
    dest.mkdir(parents=True, exist_ok=True)
    if any(dest.iterdir()):
        raise InputError("BAD_ARGUMENTS", "emit directory must be empty")
    modes = {
        str(item.get("path")): int(item.get("mode") or 0o644) & 0o777
        for item in pinned.manifest
        if item.get("kind") == "file"
    }
    root_fd = os.open(dest, _emit_dir_flags())
    try:
        for rel in sorted(pinned.file_hashes):
            parts = rel.split("/")
            if not parts or any(part in {"", ".", ".."} for part in parts):
                raise InputError("SYMLINK_REFUSED", "refusing an unsafe emit path")
            parent = root_fd
            opened: list[int] = []
            try:
                for part in parts[:-1]:
                    parent = _emit_subdir(parent, part)
                    opened.append(parent)
                data = staged_bytes(pinned, rel)
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                if hasattr(os, "O_CLOEXEC"):
                    flags |= os.O_CLOEXEC
                if hasattr(os, "O_BINARY"):
                    flags |= os.O_BINARY
                mode = modes.get(rel, 0o644) or 0o644
                fd = os.open(parts[-1], flags, mode, dir_fd=parent)
                try:
                    view = memoryview(data)
                    while view:
                        written = os.write(fd, view)
                        if written <= 0:
                            raise InputError("FILE_UNREADABLE", "could not finish writing the approved bytes")
                        view = view[written:]
                finally:
                    os.close(fd)
            finally:
                for fd in reversed(opened):
                    os.close(fd)
    finally:
        os.close(root_fd)


def _merge_static_reasons(reasons: list[str]) -> list[str]:
    return _dedupe(reasons)


def _finish(
    *,
    status: str,
    verdict: str,
    reasons: list[str],
    as_of: datetime,
    ttl_s: int,
    hmac_key: bytes | None,
    pinned: PinnedArtifact | None,
    command_text: str,
    static: list[dict],
    obs: dict | None,
    sandbox_meta: dict,
    timeout_s: int,
    reason: str | None = None,
) -> dict:
    reasons = _merge_static_reasons(reasons) or ["NOT_DETONATED"]
    if hmac_key is not None and len(bytes(hmac_key)) < MIN_KEY_BYTES:
        hmac_key = None
        if status == "STAGED":
            status, verdict, reasons = "BLOCKED", "FAIL", ["KEY_TOO_SHORT"]
    if verdict == "PASS" and not hmac_key:
        status, verdict, reasons = "BLOCKED", "FAIL", ["KEY_MISSING"]
    code = reasons[0]
    if status == "STAGED" and code not in {"PASS", "RECEIPT_OK"}:
        status, verdict = "BLOCKED", "FAIL"
    static_out = [_public_finding(item) for item in static][:40]
    dynamic_out = _dynamic_findings(obs) if obs else []
    created = list(obs.get("files_inside_workdir") or []) if obs else []
    artifact = _artifact_block(pinned)
    expires = as_of + timedelta(seconds=ttl_s)
    body = {
        "receipt": RECEIPT_VERSION,
        "gate": f"virgil-gate/{__version__}",
        "verdict": "PASS" if status == "STAGED" else "FAIL",
        "status": "STAGED" if status == "STAGED" else "BLOCKED",
        "code": code,
        "reason": _redact(reason or _plain(code)),
        "reasons": reasons,
        "as_of": iso_z(as_of),
        "expires_at": iso_z(expires),
        "artifact": artifact,
        "command_sha256": command_sha256(command_text) if command_text else None,
        "static_findings": static_out,
        "dynamic_findings": dynamic_out,
        "sandbox": {
            "runner": sandbox_meta.get("runner"),
            "isolation": sandbox_meta.get("isolation"),
            "monitor": sandbox_meta.get("monitor") or "",
            "ran": bool(sandbox_meta.get("ran")),
            "detonated": bool(obs.get("detonated")) if obs else False,
            "weak": False,
            "host_attested": bool(sandbox_meta.get("host_attested")) and status == "STAGED",
            "created_files": [_redact(item) for item in created[:30]],
            "stdout_excerpt": _excerpt(obs, hmac_key),
            **(
                {"ipv6": sandbox_meta["ipv6"]}
                if sandbox_meta.get("ipv6") in {"on", "disabled", "unobservable"}
                else {}
            ),
        },
        "requires_human_ack": status == "STAGED",
        "executed": False,
        "installed": False,
        "limits": {"timeout_s": timeout_s, "max_file_bytes": MAX_FILE_BYTES},
    }
    signed = None
    digest = None
    # The audit runner shares a machine with the payload. Do not sign its receipts:
    # a forged PASS must not become a verifiable approval.
    sign_this = hmac_key
    if sign_this and status in {"STAGED", "BLOCKED"}:
        try:
            signed = sign_receipt(body, sign_this)
            digest = receipt_sha256(signed)
        except ReceiptError:
            signed = None
    if status == "STAGED" and signed is None:
        status = "BLOCKED"
        code = "KEY_MISSING"
        body["status"] = "BLOCKED"
        body["verdict"] = "FAIL"
        body["code"] = code
        body["reason"] = _plain(code)
        body["requires_human_ack"] = False
        if isinstance(body.get("sandbox"), dict):
            body["sandbox"]["host_attested"] = False
    result = {
        "gate": f"virgil-gate/{__version__}",
        "command": "install",
        "status": body["status"],
        "verdict": body["verdict"],
        "code": body["code"],
        "reason": body["reason"],
        "reasons": body["reasons"],
        "as_of": body["as_of"],
        "expires_at": body["expires_at"],
        "artifact_sha256": artifact.get("sha256"),
        "static_findings": static_out,
        "dynamic_findings": dynamic_out,
        "sandbox": body["sandbox"],
        "requires_human_ack": body["requires_human_ack"],
        "executed": False,
        "installed": False,
        "receipt": signed,
        "receipt_sha256": digest,
        "next_step": _next_step(body["status"], digest),
        "disclaimer": DISCLAIMER,
    }
    return result


def _public_finding(item: dict) -> dict:
    out = {
        "source": item.get("source", "static"),
        "severity": item.get("severity", "block"),
        "code": item.get("code"),
        "detail": _redact(str(item.get("detail", "")))[:180],
        "path": item.get("path", ""),
    }
    if "line" in item:
        out["line"] = item["line"]
    return out


def _artifact_block(pinned: PinnedArtifact | None) -> dict:
    if pinned is None:
        return {"kind": None, "filename": None, "sha256": None, "size": 0, "detonation": None, "files": []}
    return {
        "kind": pinned.kind,
        "filename": pinned.filename,
        "sha256": pinned.sha256,
        "size": pinned.size,
        "detonation": pinned.detonation,
        "files": list(pinned.manifest),
    }


def _excerpt(obs: dict | None, hmac_key: bytes | None) -> str:
    if not obs:
        return ""
    text = _redact(str(obs.get("stdout_excerpt") or ""))
    if hmac_key:
        try:
            token = bytes(hmac_key).decode("utf-8")
        except UnicodeDecodeError:
            token = ""
        if token:
            text = text.replace(token, "[redacted]")
    if "PRIVATE KEY" in text.upper():
        return "[redacted]"
    return text[:200]


def _next_step(status: str, digest: str | None) -> str:
    if status == "STAGED" and digest:
        return (
            "Nothing was installed. If a person agrees, they save this receipt_sha256 and run "
            "install verify with the same file. This tool will not install it."
        )
    return "Do not install this. Nothing was installed."


def _verify_result(status: str, reasons: list[str], as_of: datetime, *, artifact_sha, reason: str | None = None, receipt_digest: str | None = None, isolation: str | None = None) -> dict:
    code = reasons[0]
    staged = status == "STAGED"
    return {
        "gate": f"virgil-gate/{__version__}",
        "command": "install-verify",
        "status": "STAGED" if staged else "BLOCKED",
        "verdict": "PASS" if staged else "FAIL",
        "code": code,
        "reason": _redact(reason or _plain(code)),
        "reasons": reasons,
        "as_of": iso_z(as_of),
        "artifact_sha256": artifact_sha,
        "sandbox": {"isolation": isolation} if isolation else None,
        "requires_human_ack": False,
        "executed": False,
        "installed": False,
        "receipt_sha256": receipt_digest,
        "next_step": (
            "The approval matches this file. This tool still did not install it. A person may install it themselves."
            if staged
            else "Do not install this. Nothing was installed."
        ),
        "disclaimer": DISCLAIMER,
    }

