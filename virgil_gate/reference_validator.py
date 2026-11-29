"""Bundled reference copy of the HARDENED source-check contract_validate interface.

It matches the hardened validator in source-check v1.1
(scripts/contract_validate.py, Nov 28 2026): same signature, same report keys, same error
codes, same canonical JSON, so contracts signed by either one verify in the other.

  validate_contract(data, agent_tools=None, *, key=None, now=None, schema=None) -> dict
  raises ContractError(code, detail) with code in:
    SCHEMA, NAIVE_TIMESTAMP, BAD_SIGNATURE, NO_KEY, BAD_WINDOW, EXPIRED

Order of checks (first failure wins): schema -> HMAC signature over the ENTIRE contract
-> time window against `now` (the caller's --as-of) -> capability intersection.

Unlike upstream, this copy never reads a key file: key=None is NO_KEY (fail closed).
Set VIRGIL_GATE_SOURCE_CHECK_SCRIPTS to use the upstream file instead (see contract_adapter.py).
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_PATH = Path(__file__).with_name("schemas") / "source-check.handoff.v1.schema.json"
SIG_ALG = "HMAC-SHA256"
CLOCK_SKEW_SECONDS = 300


class ContractError(ValueError):
    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


def parse_aware(value, field: str) -> datetime:
    if not isinstance(value, str):
        raise ContractError("SCHEMA", f"{field} must be an ISO-8601 string")
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ContractError("SCHEMA", f"{field} is not an ISO-8601 date-time: {value!r}") from None
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ContractError("NAIVE_TIMESTAMP", f"{field} has no timezone: {value!r}")
    return dt


_TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "boolean": lambda v: isinstance(v, bool),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and v == v and abs(v) != float("inf"),
}


def schema_errors(value, schema: dict, path: str = "$") -> list[str]:
    t = schema.get("type")
    if t is not None and not _TYPES[t](value):
        return [f"{path}: expected {t}, got {type(value).__name__}"]
    errs: list[str] = []
    if "const" in schema and value != schema["const"]:
        errs.append(f"{path}: must equal {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errs.append(f"{path}: {value!r} not in {schema['enum']}")
    if isinstance(value, str):
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errs.append(f"{path}: does not match {schema['pattern']}")
        if "minLength" in schema and len(value) < schema["minLength"]:
            errs.append(f"{path}: shorter than {schema['minLength']}")
        if schema.get("format") == "date-time":
            try:
                parse_aware(value, path)
            except ContractError as exc:
                errs.append(exc.detail)
    if _TYPES["number"](value) and "minimum" in schema and value < schema["minimum"]:
        errs.append(f"{path}: below minimum {schema['minimum']}")
    if isinstance(value, dict):
        for req in schema.get("required", []):
            if req not in value:
                errs.append(f"{path}: missing required field {req!r}")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = sorted(set(value) - set(props))
            if extra:
                errs.append(f"{path}: unexpected fields {extra}")
        for k, sub in props.items():
            if k in value:
                errs.extend(schema_errors(value[k], sub, f"{path}.{k}"))
    if isinstance(value, list) and "items" in schema:
        for i, item in enumerate(value):
            errs.extend(schema_errors(item, schema["items"], f"{path}[{i}]"))
        if schema.get("uniqueItems") and len({json.dumps(x, sort_keys=True) for x in value}) != len(value):
            errs.append(f"{path}: items must be unique")
    return errs


def load_schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def canonical_payload(data: dict) -> bytes:
    body = copy.deepcopy(data)
    if isinstance(body.get("provenance"), dict):
        body["provenance"].pop("signature", None)
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_contract(data: dict, key: bytes, key_id: str = "local") -> dict:
    signed = copy.deepcopy(data)
    signed.setdefault("provenance", {})
    signed["provenance"].pop("signature", None)
    mac = hmac.new(key, canonical_payload(signed), hashlib.sha256).hexdigest()
    signed["provenance"]["signature"] = {"alg": SIG_ALG, "key_id": key_id, "value": mac}
    return signed


def verify_signature(data: dict, key: bytes) -> None:
    sig = (data.get("provenance") or {}).get("signature") or {}
    if sig.get("alg") != SIG_ALG:
        raise ContractError("BAD_SIGNATURE", f"unsupported signature alg {sig.get('alg')!r}")
    expected = hmac.new(key, canonical_payload(data), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, str(sig.get("value", ""))):
        raise ContractError("BAD_SIGNATURE",
                            "signature does not match: the contract was edited after signing, or signed with another key")


def validate_contract(data, agent_tools: set[str] | None = None, *, key: bytes | None = None,
                      now: datetime | None = None, schema: dict | None = None) -> dict:
    if not isinstance(data, dict):
        raise ContractError("SCHEMA", "contract root must be a JSON object")
    errs = schema_errors(data, schema or load_schema())
    if errs:
        naive = [e for e in errs if "has no timezone" in e]
        raise ContractError("NAIVE_TIMESTAMP" if naive else "SCHEMA", "; ".join(errs[:5]))

    if not key:
        raise ContractError("NO_KEY", "no HMAC key provided; refusing to trust an unsigned check")
    verify_signature(data, key)

    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None or now.utcoffset() is None:
        raise ContractError("NAIVE_TIMESTAMP", "now must include a timezone")
    verified = parse_aware(data["verified_at"], "verified_at")
    expires = parse_aware(data["expires_at"], "expires_at")
    if verified >= expires:
        raise ContractError("BAD_WINDOW", "verified_at must be earlier than expires_at")
    if (verified - now).total_seconds() > CLOCK_SKEW_SECONDS:
        raise ContractError("BAD_WINDOW", "verified_at is in the future")
    if expires <= now:
        raise ContractError("EXPIRED", f"contract expired at {data['expires_at']}; re-verify and re-sign")

    rule, perms = data["rule"], data["permissions"]
    caps = set(perms["capabilities"])
    tools = set(agent_tools) if agent_tools is not None else set()
    return {
        "valid": True,
        "verification_id": data["verification_id"],
        "rule_id": rule["id"],
        "grade": data["grade"],
        "null_parameters_requiring_gap_bind": sorted(k for k, v in rule["parameters"].items() if v is None),
        "effective_capabilities": sorted(caps & tools),
        "max_notional": perms["max_notional"],
        "max_actions": perms["max_actions"],
        "requires_human_ack": bool(perms["irreversible"]) or "stage" in caps,
        "expires_at": data["expires_at"],
    }
