"""The gate: contract first, then gaps, then limits, then STAGE (never execute)."""
from __future__ import annotations

import hashlib
import math
from datetime import datetime, timezone
from decimal import Decimal

from . import DISCLAIMER, __version__
from .canonical import InputError, canonical_bytes, iso_z, parse_aware_utc
from .contract_adapter import ContractRefusal, check_contract

REQUEST_VERSION = "action_gate.request/1"
ACTION_REQUIRED_FIELDS = ("type", "target", "amount", "currency")
ACTION_ALLOWED_FIELDS = set(ACTION_REQUIRED_FIELDS) | {"note"}
DEPENDENCY_ALLOWED_FIELDS = {"id", "claim", "verified", "source_id", "checked_at"}
REQUEST_ALLOWED_FIELDS = {"request", "verification_id", "bindings", "dependencies", "actions"}

STAGED, GAP_REQUIRED, REFUSED = "STAGED", "GAP_REQUIRED", "REFUSED"


class RequestInvalid(Exception):
    pass


def _result(status, *, as_of, code=None, reason=None, gaps=None, report=None, actions=None, total=None):
    actions = actions or []
    out = {
        "gate": f"action-gate/{__version__}",
        "status": status,
        "code": code,
        "reason": reason,
        "as_of": iso_z(as_of),
        "contract": (
            {"verification_id": report["verification_id"], "rule_id": report["rule_id"], "grade": report["grade"]}
            if report
            else None
        ),
        "gaps": gaps or [],
        "staged_actions": actions,
        "staged_count": len(actions),
        "total_notional": str(total) if total is not None else "0",
        "requires_human_ack": True,
        "executed": False,
        "disclaimer": DISCLAIMER,
    }
    if status == STAGED:
        plan = {k: out[k] for k in ("contract", "staged_actions", "total_notional", "as_of")}
        out["plan_sha256"] = hashlib.sha256(canonical_bytes(plan)).hexdigest()
        out["next_step"] = "A human reviews this plan and acknowledges plan_sha256 outside this tool. Nothing was executed."
    return out


def _check_request_shape(request) -> None:
    if not isinstance(request, dict):
        raise RequestInvalid("request root must be a JSON object")
    extra = sorted(set(request) - REQUEST_ALLOWED_FIELDS)
    if extra:
        raise RequestInvalid(f"unexpected request keys {extra}")
    if request.get("request") != REQUEST_VERSION:
        raise RequestInvalid(f"request must declare \"request\": \"{REQUEST_VERSION}\"")
    if not isinstance(request.get("verification_id"), str):
        raise RequestInvalid("verification_id must be a string")
    if not isinstance(request.get("bindings", {}), dict):
        raise RequestInvalid("bindings must be an object")
    deps = request.get("dependencies", [])
    if not isinstance(deps, list) or not all(isinstance(d, dict) for d in deps):
        raise RequestInvalid("dependencies must be a list of objects")
    for i, d in enumerate(deps):
        extra = sorted(set(d) - DEPENDENCY_ALLOWED_FIELDS)
        if extra:
            raise RequestInvalid(f"dependencies[{i}] has unexpected keys {extra}")
    actions = request.get("actions")
    if not isinstance(actions, list) or not actions or not all(isinstance(a, dict) for a in actions):
        raise RequestInvalid("actions must be a non-empty list of objects")
    for i, a in enumerate(actions):
        extra = sorted(set(a) - ACTION_ALLOWED_FIELDS)
        if extra:
            raise RequestInvalid(f"actions[{i}] has unexpected keys {extra}")


def _find_gaps(contract: dict, request: dict) -> list[dict]:
    gaps: list[dict] = []
    params = dict(contract["rule"]["parameters"])
    for key, value in request.get("bindings", {}).items():
        if key not in params:
            raise RequestInvalid(f"binding {key!r} is not a parameter of rule {contract['rule']['id']!r}")
        if params[key] is not None and value != params[key]:
            raise RequestInvalid(f"binding {key!r} tries to override a value fixed by the signed contract")
        params[key] = value
    for key in sorted(params):
        if params[key] is None:
            gaps.append({"kind": "NULL_PARAMETER", "field": f"rule.parameters.{key}",
                         "ask": f"Provide a verified value for {key}; the gate will not guess."})

    for i, action in enumerate(request["actions"]):
        for field in ACTION_REQUIRED_FIELDS:
            if action.get(field) is None:
                gaps.append({"kind": "NULL_PARAMETER", "field": f"actions[{i}].{field}",
                             "ask": f"Provide {field} for action {i}."})

    deps = request.get("dependencies", [])
    for i, dep in enumerate(deps):
        if dep.get("verified") is not True:
            gaps.append({"kind": "UNVERIFIED_DEPENDENCY", "field": f"dependencies[{i}]",
                         "id": dep.get("id"), "claim": dep.get("claim"),
                         "ask": "Verify this against a primary source and record source_id and checked_at."})
        elif not dep.get("source_id") or not dep.get("checked_at"):
            gaps.append({"kind": "UNVERIFIED_DEPENDENCY", "field": f"dependencies[{i}]",
                         "id": dep.get("id"), "claim": dep.get("claim"),
                         "ask": "verified=true needs a source_id and a checked_at timestamp."})
        else:
            try:
                parse_aware_utc(dep["checked_at"], f"dependencies[{i}].checked_at")
            except InputError as exc:
                gaps.append({"kind": "UNVERIFIED_DEPENDENCY", "field": f"dependencies[{i}].checked_at",
                             "id": dep.get("id"), "claim": dep.get("claim"), "ask": str(exc)})

    verified_claims = {d.get("claim") for d in deps if d.get("verified") is True}
    for item in contract["assumptions"]["unconfirmed"]:
        if item.get("must_revalidate") and item["claim"] not in verified_claims:
            gaps.append({"kind": "UNVERIFIED_DEPENDENCY", "field": "assumptions.unconfirmed",
                         "claim": item["claim"],
                         "ask": "This contract assumption must be re-verified; add a verified dependency with this exact claim."})
    return gaps


def _amount(value, i) -> Decimal:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise RequestInvalid(f"actions[{i}].amount must be a finite number")
    if value <= 0:
        raise RequestInvalid(f"actions[{i}].amount must be greater than 0")
    return Decimal(str(value))


def stage(contract, request, *, as_of: datetime | None = None, hmac_key: bytes | None = None,
          validator=None) -> dict:
    """Evaluate one request against one contract. Returns a result dict; never executes."""
    if as_of is None:
        as_of = datetime.now(timezone.utc)
    if as_of.tzinfo is None or as_of.utcoffset() is None:
        raise InputError("NAIVE_TIMESTAMP", "as_of must be timezone-aware")
    as_of = as_of.astimezone(timezone.utc)

    # 1. contract_validate FIRST. Nothing else is looked at if this fails.
    try:
        report = check_contract(contract, as_of=as_of, hmac_key=hmac_key, validator=validator)
    except ContractRefusal as exc:
        res = _result(REFUSED, as_of=as_of, code=exc.code, reason=str(exc))
        res["upstream_code"] = exc.upstream_code
        return res

    try:
        _check_request_shape(request)
        if request["verification_id"] != report["verification_id"]:
            return _result(REFUSED, as_of=as_of, report=report, code="CONTRACT_MISMATCH",
                           reason="request.verification_id does not match the contract")
        # 2. Gaps: any null required param or unverified dependency -> zero staged actions.
        gaps = _find_gaps(contract, request)
        if gaps:
            return _result(GAP_REQUIRED, as_of=as_of, report=report, code="GAP_REQUIRED",
                           reason=f"{len(gaps)} gap(s) must be resolved by a human or a verified source", gaps=gaps)
        # 3. Capability: the contract must grant 'stage' to this tool.
        if "stage" not in report["effective_capabilities"]:
            return _result(REFUSED, as_of=as_of, report=report, code="CAPABILITY_MISSING",
                           reason="contract does not grant the 'stage' capability")
        # 4. Limits, enforced here in Python (not only in the schema).
        perms = contract["permissions"]
        actions = request["actions"]
        if len(actions) > perms["max_actions"]:
            return _result(REFUSED, as_of=as_of, report=report, code="OVER_MAX_ACTIONS",
                           reason=f"{len(actions)} actions requested; contract max_actions is {perms['max_actions']}")
        currencies = {a["currency"] for a in actions}
        if len(currencies) != 1:
            raise RequestInvalid(f"all actions must use one currency; got {sorted(currencies)}")
        total = sum((_amount(a["amount"], i) for i, a in enumerate(actions)), Decimal("0"))
        limit = Decimal(str(perms["max_notional"]))
        if total > limit:
            return _result(REFUSED, as_of=as_of, report=report, code="OVER_MAX_NOTIONAL", total=total,
                           reason=f"total {total} exceeds contract max_notional {limit}")
    except RequestInvalid as exc:
        return _result(REFUSED, as_of=as_of, report=report, code="INVALID_REQUEST", reason=str(exc))

    # 5. Stage only. Nothing is executed, sent, paid or posted.
    staged = [
        {"seq": i + 1, "type": a["type"], "target": a["target"], "amount": str(_amount(a["amount"], i)),
         "currency": a["currency"], "note": a.get("note"), "state": "STAGED_AWAITING_HUMAN_ACK"}
        for i, a in enumerate(actions)
    ]
    return _result(STAGED, as_of=as_of, report=report, actions=staged, total=total,
                   reason="all checks passed; staged for human review")
