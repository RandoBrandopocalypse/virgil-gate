"""Cross-check against the sibling no-bullshit-goggles checkout, if one is next to this repo.

Skipped when ../no-bullshit-goggles/scripts/contract_validate.py is absent or not hardened,
so this repo's own CI stays green on its own. In the Option A staging folder it runs for real.
"""
import importlib.util
import inspect
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import AS_OF, KEY, ROOT, fx

from action_gate import contract_adapter
from action_gate.gate import stage

SIBLING = Path(os.environ.get("ACTION_GATE_SIBLING_NBG", ROOT.parent / "no-bullshit-goggles")) / "scripts"


def _sibling_is_hardened() -> bool:
    path = SIBLING / "contract_validate.py"
    if not path.is_file():
        return False
    spec = importlib.util.spec_from_file_location("sibling_cv_probe", path)
    mod = importlib.util.module_from_spec(spec)
    old, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(mod)
    except Exception:
        return False
    finally:
        sys.dont_write_bytecode = old
    fn = getattr(mod, "validate_contract", None)
    return callable(fn) and all(k in inspect.signature(fn).parameters for k in ("key", "now"))


@unittest.skipUnless(_sibling_is_hardened(), "no hardened sibling no-bullshit-goggles checkout")
class SiblingUpstream(unittest.TestCase):
    def run_with_sibling(self, contract, request="request.valid.json", **kw):
        with mock.patch.dict(os.environ, {contract_adapter.ENV_UPSTREAM: str(SIBLING)}):
            return stage(fx(contract), fx(request), as_of=kw.get("as_of", AS_OF), hmac_key=kw.get("key", KEY))

    def test_same_verdicts_as_reference(self):
        cases = [
            ("contract.valid.json", "STAGED", None),
            ("contract.expired.json", "REFUSED", "CONTRACT_EXPIRED"),
            ("contract.bad-signature.json", "REFUSED", "SIGNATURE_INVALID"),
            ("contract.schema-error.json", "REFUSED", "SCHEMA_ERROR"),
        ]
        for contract, status, code in cases:
            with self.subTest(contract):
                res = self.run_with_sibling(contract)
                self.assertEqual((res["status"], res["code"]), (status, code), res["reason"])

    def test_gaps_and_limits_with_sibling(self):
        for request, status in [("request.null-param.json", "GAP_REQUIRED"),
                                ("request.unverified-dependency.json", "GAP_REQUIRED"),
                                ("request.over-notional.json", "REFUSED"),
                                ("request.over-actions.json", "REFUSED")]:
            with self.subTest(request):
                res = self.run_with_sibling("contract.valid.json", request)
                self.assertEqual(res["status"], status)
                self.assertEqual(res["staged_actions"], [])


if __name__ == "__main__":
    unittest.main()
