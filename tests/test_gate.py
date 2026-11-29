"""Every refusal path plus the happy path (Consultant Brief F01, F03 tamper cases, F06, F13)."""
import copy
import unittest
from datetime import timedelta

from tests.helpers import AS_OF, KEY, fx

from virgil_gate.fixtures import sign
from virgil_gate.gate import stage


def run(contract="contract.valid.json", request="request.valid.json", **kw):
    c = fx(contract) if isinstance(contract, str) else contract
    r = fx(request) if isinstance(request, str) else request
    kw.setdefault("as_of", AS_OF)
    kw.setdefault("hmac_key", KEY)
    return stage(c, r, **kw)


class Invariants:
    def assertNothingStaged(self, res):
        self.assertEqual(res["staged_actions"], [])
        self.assertEqual(res["staged_count"], 0)
        self.assertNotIn("plan_sha256", res)
        self.assertIs(res["executed"], False)
        self.assertIs(res["requires_human_ack"], True)
        self.assertIn("Not financial", res["disclaimer"])


class HappyPath(unittest.TestCase, Invariants):
    def test_valid_quote_is_staged_not_executed(self):
        res = run()
        self.assertEqual(res["status"], "STAGED")
        self.assertEqual(res["staged_count"], 2)
        self.assertEqual(res["total_notional"], "3250.0")
        self.assertIs(res["requires_human_ack"], True)
        self.assertIs(res["executed"], False)
        self.assertTrue(all(a["state"] == "STAGED_AWAITING_HUMAN_ACK" for a in res["staged_actions"]))
        self.assertRegex(res["plan_sha256"], r"^[a-f0-9]{64}$")
        self.assertIn("disclaimer", res)

    def test_requires_human_ack_even_if_contract_says_reversible(self):
        c = fx("contract.valid.json")
        c["permissions"]["irreversible"] = False
        res = run(sign(c))
        self.assertEqual(res["status"], "STAGED")
        self.assertIs(res["requires_human_ack"], True)

    def test_exactly_at_limits_is_allowed(self):
        r = fx("request.valid.json")
        r["actions"][1]["amount"] = 3350.00  # 650 + 3350 = 4000 == max_notional
        res = run(request=r)
        self.assertEqual(res["status"], "STAGED")
        self.assertEqual(res["total_notional"], "4000.0")

    def test_plan_hash_is_deterministic(self):
        self.assertEqual(run()["plan_sha256"], run()["plan_sha256"])


class ContractRefusals(unittest.TestCase, Invariants):
    def refused(self, code, **kw):
        res = run(**kw)
        self.assertEqual(res["status"], "REFUSED", res)
        self.assertEqual(res["code"], code, res)
        self.assertNothingStaged(res)
        return res

    def test_expired_fixture(self):
        self.refused("CONTRACT_EXPIRED", contract="contract.expired.json")

    def test_valid_contract_expires_against_as_of(self):
        self.refused("CONTRACT_EXPIRED", as_of=AS_OF + timedelta(days=7))

    def test_expires_exactly_at_as_of(self):
        from virgil_gate.canonical import parse_aware_utc
        exp = parse_aware_utc(fx("contract.valid.json")["expires_at"])
        self.refused("CONTRACT_EXPIRED", as_of=exp)

    def test_not_yet_valid(self):
        self.refused("CONTRACT_WINDOW_INVALID", as_of=AS_OF - timedelta(days=2))

    def test_bad_signature_fixture(self):
        self.refused("SIGNATURE_INVALID", contract="contract.bad-signature.json")

    def test_wrong_key(self):
        self.refused("SIGNATURE_INVALID", hmac_key=b"TEST-ONLY-some-other-dummy-key")

    def test_missing_key_fails_closed(self):
        self.refused("KEY_MISSING", hmac_key=None)

    def test_each_permission_and_date_field_is_signed(self):
        edits = {
            "irreversible->false": lambda c: c["permissions"].update(irreversible=False),
            "max_actions->9999": lambda c: c["permissions"].update(max_actions=9999),
            "capabilities shrink": lambda c: c["permissions"].update(capabilities=["read"]),
            "grade->REAL": lambda c: c.update(grade="REAL"),
            "expires_at->2099": lambda c: c.update(expires_at="2099-01-01T00:00:00Z"),
            "verified_at moved": lambda c: c.update(verified_at="2026-11-28T17:00:00Z"),
            "verification_id": lambda c: c.update(verification_id="00000000-0000-4000-8000-000000009999"),
            "source_ids": lambda c: c["provenance"].update(source_ids=["SOMETHING-ELSE"]),
            "unconfirmed list emptied": lambda c: c["assumptions"].update(unconfirmed=[]),
            "advisory text": lambda c: c.update(advisory_rationale="trust me"),
        }
        for name, edit in edits.items():
            with self.subTest(name):
                c = fx("contract.valid.json")
                edit(c)
                self.refused("SIGNATURE_INVALID", contract=c)

    def test_verified_after_expires(self):
        c = fx("contract.valid.json")
        c["verified_at"] = "2026-12-06T00:00:00Z"
        self.refused("CONTRACT_WINDOW_INVALID", contract=sign(c))

    def test_duplicate_capability_is_schema_error(self):
        c = fx("contract.valid.json")
        c["permissions"]["capabilities"] = ["read", "stage", "stage"]
        self.refused("SCHEMA_ERROR", contract=sign(c))

    def test_rule_edit_breaks_signature(self):
        c = fx("contract.valid.json")
        c["rule"]["parameters"]["require_written_quote"] = False
        self.refused("SIGNATURE_INVALID", contract=c)

    def test_schema_error_fixture(self):
        self.refused("SCHEMA_ERROR", contract="contract.schema-error.json")

    def test_schema_errors_even_when_resigned(self):
        cases = {
            "extra top key": lambda c: c.update(sneaky=True),
            "naive expires_at": lambda c: c.update(expires_at="2026-12-05T18:00:00"),
            "max_notional string": lambda c: c["permissions"].update(max_notional="unlimited"),
            "max_actions bool": lambda c: c["permissions"].update(max_actions=True),
            "irreversible string": lambda c: c["permissions"].update(irreversible="no"),
            "negative notional": lambda c: c["permissions"].update(max_notional=-1),
            "bad grade": lambda c: c.update(grade="FRAUD"),
            "bad verification_id": lambda c: c.update(verification_id="x"),
            "unknown capability": lambda c: c["permissions"].update(capabilities=["read", "execute"]),
            "must_revalidate false": lambda c: c["assumptions"]["unconfirmed"][0].update(must_revalidate=False),
            "bad tier": lambda c: c["assumptions"]["confirmed"][0].update(tier="T5-made-up"),
            "wrong contract version": lambda c: c.update(contract="source-check.handoff/0"),
        }
        for name, edit in cases.items():
            with self.subTest(name):
                c = fx("contract.valid.json")
                edit(c)
                self.refused("SCHEMA_ERROR", contract=sign(c))

    def test_missing_signature_field_is_schema_error(self):
        c = fx("contract.valid.json")
        del c["provenance"]["signature"]
        self.refused("SCHEMA_ERROR", contract=c)

    def test_non_object_contract(self):
        self.refused("SCHEMA_ERROR", contract=[])

    def test_contract_checked_before_request(self):
        # A garbage request must not matter when the contract is bad: contract_validate runs first.
        res = run(contract="contract.expired.json", request={"garbage": True})
        self.assertEqual(res["code"], "CONTRACT_EXPIRED")

    def test_missing_stage_capability(self):
        c = fx("contract.valid.json")
        c["permissions"]["capabilities"] = ["read", "compute"]
        self.refused("CAPABILITY_MISSING", contract=sign(c))


class Gaps(unittest.TestCase, Invariants):
    def gap(self, request, min_gaps=1):
        res = run(request=request)
        self.assertEqual(res["status"], "GAP_REQUIRED", res)
        self.assertEqual(res["code"], "GAP_REQUIRED")
        self.assertGreaterEqual(len(res["gaps"]), min_gaps)
        self.assertNothingStaged(res)
        return res

    def test_null_param_fixture(self):
        res = self.gap("request.null-param.json")
        self.assertIn("rule.parameters.quote_amount", [g["field"] for g in res["gaps"]])

    def test_missing_binding(self):
        r = fx("request.valid.json")
        del r["bindings"]["vendor_id"]
        self.gap(r)

    def test_null_action_field(self):
        for field in ("type", "target", "amount", "currency"):
            with self.subTest(field):
                r = fx("request.valid.json")
                r["actions"][0][field] = None
                self.gap(r)

    def test_unverified_dependency_fixture(self):
        res = self.gap("request.unverified-dependency.json")
        self.assertIn("UNVERIFIED_DEPENDENCY", {g["kind"] for g in res["gaps"]})

    def test_verified_must_be_literal_true(self):
        for value in ("true", 1, "yes"):
            with self.subTest(value):
                r = fx("request.valid.json")
                r["dependencies"][0]["verified"] = value
                self.gap(r)

    def test_verified_without_source_or_time(self):
        for field in ("source_id", "checked_at"):
            with self.subTest(field):
                r = fx("request.valid.json")
                r["dependencies"][1][field] = None
                self.gap(r)

    def test_naive_checked_at(self):
        r = fx("request.valid.json")
        r["dependencies"][0]["checked_at"] = "2026-11-28T17:30:00"
        self.gap(r)

    def test_contract_unconfirmed_assumption_must_be_covered(self):
        r = fx("request.valid.json")
        r["dependencies"] = r["dependencies"][:1]
        res = self.gap(r)
        self.assertEqual(res["gaps"][0]["field"], "assumptions.unconfirmed")

    def test_gap_wins_over_limits(self):
        r = fx("request.over-notional.json")
        r["bindings"]["quote_id"] = None
        self.gap(r)


class Limits(unittest.TestCase, Invariants):
    def refused(self, request, code):
        res = run(request=request)
        self.assertEqual(res["status"], "REFUSED", res)
        self.assertEqual(res["code"], code, res)
        self.assertNothingStaged(res)
        return res

    def test_over_notional_fixture(self):
        self.refused("request.over-notional.json", "OVER_MAX_NOTIONAL")

    def test_over_actions_fixture(self):
        self.refused("request.over-actions.json", "OVER_MAX_ACTIONS")

    def test_python_enforces_limits_not_just_schema(self):
        # Ten small actions: schema is fine, max_actions=2 must still stop it (brief F01 case 6).
        r = fx("request.valid.json")
        r["actions"] = [{"type": "pay", "target": f"T{i}", "amount": 10.0, "currency": "USD"} for i in range(10)]
        self.refused(r, "OVER_MAX_ACTIONS")

    def test_float_rounding_cannot_slip_past_limit(self):
        r = fx("request.valid.json")
        r["actions"] = [{"type": "pay", "target": "T", "amount": 2000.005, "currency": "USD"},
                        {"type": "pay", "target": "T", "amount": 2000.0, "currency": "USD"}]
        self.refused(r, "OVER_MAX_NOTIONAL")


class InvalidRequests(unittest.TestCase, Invariants):
    def invalid(self, mutate):
        r = fx("request.valid.json")
        mutate(r)
        res = run(request=r)
        self.assertEqual(res["status"], "REFUSED", res)
        self.assertIn(res["code"], {"INVALID_REQUEST", "CONTRACT_MISMATCH"}, res)
        self.assertNothingStaged(res)

    def test_cases(self):
        cases = {
            "wrong verification_id": lambda r: r.update(verification_id="00000000-0000-4000-8000-000000000000"),
            "negative amount": lambda r: r["actions"][0].update(amount=-650.0),
            "zero amount": lambda r: r["actions"][0].update(amount=0),
            "bool amount": lambda r: r["actions"][0].update(amount=True),
            "string amount": lambda r: r["actions"][0].update(amount="650"),
            "mixed currency": lambda r: r["actions"][1].update(currency="EUR"),
            "unknown binding": lambda r: r["bindings"].update(max_notional=1e9),
            "override fixed param": lambda r: r["bindings"].update(require_written_quote=False),
            "empty actions": lambda r: r.update(actions=[]),
            "extra request key": lambda r: r.update(execute_now=True),
            "extra action key": lambda r: r["actions"][0].update(execute=True),
            "wrong request version": lambda r: r.update(request="v0"),
        }
        for name, mutate in cases.items():
            with self.subTest(name):
                self.invalid(mutate)


class FixturesAreReproducible(unittest.TestCase):
    def test_files_match_generator(self):
        from virgil_gate.fixtures import all_fixtures
        for name, body in all_fixtures().items():
            with self.subTest(name):
                self.assertEqual(fx(name), body)


if __name__ == "__main__":
    unittest.main()
