"""The one place virgil-gate talks to contract_validate.

Default provider: virgil_gate.reference_validator (bundled copy of the hardened interface).
Override: set VIRGIL_GATE_SOURCE_CHECK_SCRIPTS to a source-check scripts/ folder and its
contract_validate.validate_contract is used instead, but ONLY if it accepts the hardened
keyword arguments `key` and `now`. The old v1.0.0 validator (no signature, hidden clock)
is refused, because it cannot detect the tampering described in Consultant Brief F03.

Upstream error codes are mapped to stable gate codes:
  SCHEMA, NAIVE_TIMESTAMP -> SCHEMA_ERROR      BAD_SIGNATURE -> SIGNATURE_INVALID
  NO_KEY -> KEY_MISSING    EXPIRED -> CONTRACT_EXPIRED    BAD_WINDOW -> CONTRACT_WINDOW_INVALID
Anything else the validator raises is a refusal too (fail closed), never a pass.
"""
from __future__ import annotations

import importlib.util
import inspect
import os
import sys
from datetime import datetime
from pathlib import Path

from . import reference_validator

ENV_UPSTREAM = "VIRGIL_GATE_SOURCE_CHECK_SCRIPTS"
REQUIRED_KWARGS = ("key", "now")
AGENT_TOOLS = frozenset({"read", "compute", "stage"})
CODE_MAP = {
    "SCHEMA": "SCHEMA_ERROR",
    "NAIVE_TIMESTAMP": "SCHEMA_ERROR",
    "BAD_SIGNATURE": "SIGNATURE_INVALID",
    "NO_KEY": "KEY_MISSING",
    "EXPIRED": "CONTRACT_EXPIRED",
    "BAD_WINDOW": "CONTRACT_WINDOW_INVALID",
}


class ContractRefusal(Exception):
    def __init__(self, code: str, message: str, upstream_code: str | None = None):
        super().__init__(message)
        self.code, self.upstream_code = code, upstream_code


def _load_upstream(scripts_dir: str):
    path = Path(scripts_dir) / "contract_validate.py"
    if not path.is_file():
        raise ContractRefusal("VALIDATOR_UNAVAILABLE", f"{ENV_UPSTREAM} is set but {path} was not found")
    spec = importlib.util.spec_from_file_location("source_check_contract_validate", path)
    module = importlib.util.module_from_spec(spec)
    old, sys.dont_write_bytecode = sys.dont_write_bytecode, True  # don't litter the other repo
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise ContractRefusal("VALIDATOR_UNAVAILABLE", f"could not import {path}: {type(exc).__name__}") from None
    finally:
        sys.dont_write_bytecode = old
    fn = getattr(module, "validate_contract", None)
    if not callable(fn):
        raise ContractRefusal("VALIDATOR_UNAVAILABLE", f"{path} has no validate_contract()")
    params = inspect.signature(fn).parameters
    missing = [k for k in REQUIRED_KWARGS if k not in params]
    if missing:
        raise ContractRefusal("VALIDATOR_NOT_HARDENED",
                              f"upstream validate_contract lacks {missing}; it cannot check signatures or --as-of")
    return fn


def get_validator():
    scripts_dir = os.environ.get(ENV_UPSTREAM)
    return _load_upstream(scripts_dir) if scripts_dir else reference_validator.validate_contract


def _map(exc: Exception) -> ContractRefusal:
    upstream = getattr(exc, "code", None)
    if upstream in CODE_MAP:
        return ContractRefusal(CODE_MAP[upstream], str(exc), upstream)
    msg = str(exc).lower()
    if "expired" in msg:
        code = "CONTRACT_EXPIRED"
    elif "signature" in msg or "hmac" in msg or "hash" in msg:
        code = "SIGNATURE_INVALID"
    else:
        code = "SCHEMA_ERROR"
    return ContractRefusal(code, f"{type(exc).__name__}: {exc}", upstream)


def check_contract(contract, *, as_of: datetime, hmac_key: bytes | None, validator=None) -> dict:
    """Run contract_validate FIRST. Returns its report dict or raises ContractRefusal."""
    if not hmac_key:  # never let an upstream fall back to some key file on disk
        raise ContractRefusal("KEY_MISSING", "no HMAC key provided (set VIRGIL_GATE_HMAC_KEY)")
    fn = validator or get_validator()
    try:
        report = fn(contract, set(AGENT_TOOLS), key=hmac_key, now=as_of)
    except Exception as exc:
        raise _map(exc) from None
    if not isinstance(report, dict) or report.get("valid") is not True:
        raise ContractRefusal("SCHEMA_ERROR", "validator did not return valid: true")
    for k in ("verification_id", "rule_id", "grade", "effective_capabilities"):
        if k not in report:
            raise ContractRefusal("SCHEMA_ERROR", f"validator report is missing {k!r}")
    return report
