"""Canonical JSON, strict JSON loading, and timestamp parsing shared by every module."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


class InputError(ValueError):
    """Bad input file or argument (not a contract decision). CLI exit code 4."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def canonical_bytes(obj) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _no_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise InputError("DUPLICATE_KEY", f"duplicate JSON key {key!r}")
        out[key] = value
    return out


def _no_nan(token):
    raise InputError("NON_FINITE_NUMBER", f"non-finite number {token!r} is not allowed")


def loads_strict(text: str):
    """json.loads that rejects duplicate keys and NaN/Infinity (both can smuggle values)."""
    try:
        return json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_constant=_no_nan)
    except json.JSONDecodeError as exc:
        raise InputError("INVALID_JSON", f"invalid JSON: {exc.msg} at line {exc.lineno}") from None


def load_json_file(path: str | Path):
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise InputError("FILE_UNREADABLE", f"cannot read {path}: {exc.strerror}") from None
    return loads_strict(text)


def parse_aware_utc(value: str, field: str = "timestamp") -> datetime:
    """Parse an ISO-8601 timestamp. Naive timestamps (no Z / offset) are rejected."""
    if not isinstance(value, str):
        raise InputError("INVALID_TIMESTAMP", f"{field} must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise InputError("INVALID_TIMESTAMP", f"{field} is not ISO-8601: {value!r}") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise InputError(
            "NAIVE_TIMESTAMP", f"{field} {value!r} has no timezone; add Z or an offset like -06:00"
        )
    return parsed.astimezone(timezone.utc)


def iso_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
