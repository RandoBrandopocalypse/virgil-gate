"""contract_adapter: swap in an upstream validator; refuse one that is not hardened."""
import os
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import AS_OF, KEY, fx

from virgil_gate import contract_adapter
from virgil_gate.gate import stage

OLD_STYLE = '''
def validate_contract(data, agent_tools=None):
    return {"valid": True, "verification_id": data["verification_id"], "rule_id": "x", "grade": "REAL",
            "null_parameters_requiring_gap_bind": [], "effective_capabilities": ["read", "compute", "stage"],
            "requires_human_ack": False}
'''

HARDENED_DELEGATE = '''
from virgil_gate.reference_validator import validate_contract as _ref

def validate_contract(data, agent_tools=None, *, key=None, now=None, schema=None):
    return _ref(data, agent_tools, key=key, now=now)
'''

PLAIN_VALUEERROR = '''
def validate_contract(data, agent_tools=None, *, key=None, now=None):
    raise ValueError("Contract expired at 2026-01-01T00:00:00Z. Re-verification required.")
'''

CRASHING = '''
def validate_contract(data, agent_tools=None, *, key=None, now=None):
    return data["no_such_key"]
'''


class Upstream(unittest.TestCase):
    def with_upstream(self, source):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        Path(d.name, "contract_validate.py").write_text(textwrap.dedent(source))
        patcher = mock.patch.dict(os.environ, {contract_adapter.ENV_UPSTREAM: d.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        return stage(fx("contract.valid.json"), fx("request.valid.json"), as_of=AS_OF, hmac_key=KEY)

    def test_default_is_reference(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(contract_adapter.ENV_UPSTREAM, None)
            self.assertIs(contract_adapter.get_validator(), contract_adapter.reference_validator.validate_contract)

    def test_old_unhardened_validator_is_refused(self):
        res = self.with_upstream(OLD_STYLE)
        self.assertEqual(res["code"], "VALIDATOR_NOT_HARDENED")
        self.assertEqual(res["staged_actions"], [])

    def test_hardened_upstream_is_used(self):
        self.assertEqual(self.with_upstream(HARDENED_DELEGATE)["status"], "STAGED")

    def test_plain_valueerror_is_mapped(self):
        self.assertEqual(self.with_upstream(PLAIN_VALUEERROR)["code"], "CONTRACT_EXPIRED")

    def test_upstream_crash_fails_closed(self):
        res = self.with_upstream(CRASHING)
        self.assertEqual(res["status"], "REFUSED")
        self.assertEqual(res["code"], "SCHEMA_ERROR")

    def test_upstream_codes_are_mapped(self):
        src = """
class ContractError(ValueError):
    def __init__(self, code, detail):
        super().__init__(code + ": " + detail); self.code, self.detail = code, detail
def validate_contract(data, agent_tools=None, *, key=None, now=None):
    raise ContractError(%r, "x")
"""
        want = {"SCHEMA": "SCHEMA_ERROR", "NAIVE_TIMESTAMP": "SCHEMA_ERROR", "BAD_SIGNATURE": "SIGNATURE_INVALID",
                "NO_KEY": "KEY_MISSING", "EXPIRED": "CONTRACT_EXPIRED", "BAD_WINDOW": "CONTRACT_WINDOW_INVALID"}
        for upstream, gate_code in want.items():
            with self.subTest(upstream):
                res = self.with_upstream(src % upstream)
                self.assertEqual(res["code"], gate_code)
                self.assertEqual(res["upstream_code"], upstream)

    def test_no_key_never_reaches_upstream(self):
        # Upstream might fall back to a key file on disk; the adapter refuses first.
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        Path(d.name, "contract_validate.py").write_text(textwrap.dedent(HARDENED_DELEGATE))
        with mock.patch.dict(os.environ, {contract_adapter.ENV_UPSTREAM: d.name}):
            res = stage(fx("contract.valid.json"), fx("request.valid.json"), as_of=AS_OF, hmac_key=None)
        self.assertEqual(res["code"], "KEY_MISSING")

    def test_missing_upstream_file(self):
        with mock.patch.dict(os.environ, {contract_adapter.ENV_UPSTREAM: "/nonexistent-source-check"}):
            res = stage(fx("contract.valid.json"), fx("request.valid.json"), as_of=AS_OF, hmac_key=KEY)
        self.assertEqual(res["code"], "VALIDATOR_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
