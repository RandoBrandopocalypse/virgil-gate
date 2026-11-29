"""Everyday reference fixture: approving a contractor's fence quote.

All names, IDs and amounts are made up. The HMAC key below is a TEST-ONLY DUMMY KEY,
published on purpose so anyone can reproduce the fixtures. Never use it for anything real;
real keys come from an environment variable (see README).
"""
from __future__ import annotations

import copy
from datetime import timedelta

from .canonical import iso_z, parse_aware_utc
from .reference_validator import sign_contract

TEST_ONLY_DUMMY_HMAC_KEY = b"TEST-ONLY-DUMMY-KEY-not-a-secret-virgil-gate-fixtures"
FIXTURE_NOW = "2026-11-28T18:00:00Z"   # when the fixture contract was "verified"
FIXTURE_AS_OF = "2026-11-29T00:00:00Z"  # the --as-of the tests and examples use

UNCONFIRMED = [
    "Vendor contractor license is active with the issuing authority",
    "Deposit terms in the request match the written quote",
]


def contract_body(now: str = FIXTURE_NOW, ttl: timedelta = timedelta(days=7)) -> dict:
    verified = parse_aware_utc(now, "now")
    return {
        "contract": "source-check.handoff/1",
        "verification_id": "00000000-0000-4000-8000-000000001042",
        "verified_at": iso_z(verified),
        "expires_at": iso_z(verified + ttl),
        "grade": "CONDITIONAL",
        "rule": {
            "id": "purchase.approve_contractor_quote",
            "parameters": {
                "quote_id": None,
                "vendor_id": None,
                "quote_amount": None,
                "currency": "USD",
                "require_written_quote": True,
            },
            "preconditions": [
                "a written quote is on file and matches quote_id",
                "vendor license verified with the issuing authority",
                "quote is not older than 30 days",
            ],
            "halt_on": [
                "any required parameter is null at bind time",
                "any external dependency is unverified",
                "total staged amount exceeds permissions.max_notional",
                "contract expires_at <= as_of",
            ],
        },
        "assumptions": {
            "confirmed": [
                {
                    "claim": "Example Fence Co. written quote EX-1042 lists 3250.00 USD for 40 ft of cedar fence",
                    "source_id": "QUOTE-EX-1042",
                    "tier": "S1",
                }
            ],
            "unconfirmed": [{"claim": c, "must_revalidate": True} for c in UNCONFIRMED],
        },
        "permissions": {
            "capabilities": ["read", "compute", "stage"],
            "max_notional": 4000.0,
            "max_actions": 2,
            "irreversible": True,
        },
        "provenance": {"source_ids": ["QUOTE-EX-1042"]},
        "advisory_rationale": "Reference fixture: approve a made-up fence quote. Human must acknowledge.",
    }


def sign(contract: dict, key: bytes = TEST_ONLY_DUMMY_HMAC_KEY) -> dict:
    return sign_contract(contract, key, key_id="TEST-ONLY-DUMMY")


def request_body() -> dict:
    return {
        "request": "virgil_gate.request/1",
        "verification_id": "00000000-0000-4000-8000-000000001042",
        "bindings": {"quote_id": "EX-1042", "vendor_id": "VENDOR-EXAMPLE-001", "quote_amount": 3250.00},
        "dependencies": [
            {"id": "license-check", "claim": UNCONFIRMED[0], "verified": True,
             "source_id": "EXAMPLE-LICENSE-LOOKUP-0001", "checked_at": "2026-11-28T17:30:00Z"},
            {"id": "deposit-terms", "claim": UNCONFIRMED[1], "verified": True,
             "source_id": "QUOTE-EX-1042", "checked_at": "2026-11-28T17:35:00Z"},
        ],
        "actions": [
            {"type": "pay_deposit", "target": "EX-1042", "amount": 650.00, "currency": "USD",
             "note": "20% deposit per written quote"},
            {"type": "pay_balance_on_completion", "target": "EX-1042", "amount": 2600.00, "currency": "USD",
             "note": "balance after final walk-through"},
        ],
    }


def all_fixtures() -> dict[str, dict]:
    """Every named variant. Each one changes exactly one thing from the valid pair."""
    valid = sign(contract_body())

    expired = sign(contract_body(now="2026-11-20T18:00:00Z"))  # expires 2026-11-27T18:00Z

    bad_sig = copy.deepcopy(valid)
    bad_sig["permissions"]["max_notional"] = 1_000_000.0  # edited after signing

    schema_err = contract_body()
    schema_err["permissions"]["max_actions"] = "unlimited"  # wrong type, re-signed so only schema fails
    schema_err = sign(schema_err)

    null_param = request_body()
    null_param["bindings"]["quote_amount"] = None

    unverified = request_body()
    unverified["dependencies"][0]["verified"] = False

    over_notional = request_body()
    over_notional["actions"][1]["amount"] = 3600.00  # 650 + 3600 = 4250 > 4000

    over_actions = request_body()
    over_actions["actions"] = [
        {"type": "pay_deposit", "target": "EX-1042", "amount": 650.00, "currency": "USD"},
        {"type": "pay_progress", "target": "EX-1042", "amount": 1300.00, "currency": "USD"},
        {"type": "pay_balance_on_completion", "target": "EX-1042", "amount": 1300.00, "currency": "USD"},
    ]  # 3 actions > max_actions 2, total 3250 is under the limit

    return {
        "contract.valid.json": valid,
        "contract.expired.json": expired,
        "contract.bad-signature.json": bad_sig,
        "contract.schema-error.json": schema_err,
        "request.valid.json": request_body(),
        "request.null-param.json": null_param,
        "request.unverified-dependency.json": unverified,
        "request.over-notional.json": over_notional,
        "request.over-actions.json": over_actions,
    }
