"""CLI: exit codes, one-line JSON errors, --as-of default is the real current UTC time."""
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from tests.helpers import FIXTURE_AS_OF, FIXTURE_DIR, KEY, ROOT

from virgil_gate import cli

ENV = {"VIRGIL_GATE_HMAC_KEY": KEY.decode()}  # TEST-ONLY dummy key


def call(*args, env=None):
    merged = dict(os.environ)
    merged.update(ENV if env is None else env)
    proc = subprocess.run(
        [sys.executable, "-m", "virgil_gate", *args],
        cwd=ROOT,
        env=merged,
        capture_output=True,
        text=True,
    )
    return proc.returncode, proc.stdout


def stage_args(contract="contract.valid.json", request="request.valid.json", *extra):
    return ["stage", "--contract", str(FIXTURE_DIR / contract), "--request", str(FIXTURE_DIR / request), *extra]


class ExitCodes(unittest.TestCase):
    def test_codes(self):
        cases = [
            ("contract.valid.json", "request.valid.json", 0, "STAGED"),
            ("contract.valid.json", "request.null-param.json", 2, "GAP_REQUIRED"),
            ("contract.valid.json", "request.unverified-dependency.json", 2, "GAP_REQUIRED"),
            ("contract.expired.json", "request.valid.json", 3, "REFUSED"),
            ("contract.bad-signature.json", "request.valid.json", 3, "REFUSED"),
            ("contract.schema-error.json", "request.valid.json", 3, "REFUSED"),
            ("contract.valid.json", "request.over-notional.json", 3, "REFUSED"),
            ("contract.valid.json", "request.over-actions.json", 3, "REFUSED"),
        ]
        for c, r, want, status in cases:
            with self.subTest(c=c, r=r):
                code, out = call(*stage_args(c, r, "--as-of", FIXTURE_AS_OF))
                self.assertEqual(code, want)
                self.assertEqual(json.loads(out)["status"], status)

    def test_no_key_env_refuses(self):
        code, out = call(*stage_args("contract.valid.json", "request.valid.json", "--as-of", FIXTURE_AS_OF,
                                     "--key-env", "VIRGIL_GATE_TEST_UNSET_KEY_VAR"))
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out)["code"], "KEY_MISSING")


class AsOf(unittest.TestCase):
    def test_default_is_current_utc_not_frozen(self):
        # An already-expired contract is refused by the real clock, not a frozen fixture time.
        code, out = call(*stage_args("contract.expired.json", "request.valid.json"))
        self.assertEqual(code, 3)
        res = json.loads(out)
        self.assertEqual(res["code"], "CONTRACT_EXPIRED")
        self.assertNotEqual(res["as_of"], "2026-11-29T03:00:00Z")

    def test_default_reads_real_clock(self):
        with tempfile.TemporaryDirectory() as d:
            contract = Path(d) / "c.json"
            subprocess.run([sys.executable, str(ROOT / "scripts" / "make_sample_contract.py"),
                            "--ttl", "1h", "--use-test-key", "--out", str(contract)],
                           check=True, capture_output=True)
            before = datetime.now(timezone.utc).replace(microsecond=0)
            code, out = call("stage", "--contract", str(contract),
                             "--request", str(FIXTURE_DIR / "request.valid.json"))
        self.assertEqual(code, 0, out)
        as_of = datetime.fromisoformat(json.loads(out)["as_of"].replace("Z", "+00:00"))
        self.assertLess(abs(as_of - before), timedelta(seconds=60))

    def test_offset_as_of_is_converted_to_utc(self):
        code, out = call(*stage_args("contract.valid.json", "request.valid.json", "--as-of", "2026-11-28T18:00:00-06:00"))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["as_of"], "2026-11-29T00:00:00Z")

    def test_naive_as_of_is_one_line_json_error(self):
        code, out = call(*stage_args("contract.valid.json", "request.valid.json", "--as-of", "2026-11-29T00:00:00"))
        self.assertEqual(code, 4)
        self.assertEqual(out.count("\n"), 1)
        res = json.loads(out)
        self.assertEqual(res["code"], "NAIVE_TIMESTAMP")
        self.assertEqual(res["staged_actions"], [])

    def test_garbage_as_of(self):
        code, out = call(*stage_args("contract.valid.json", "request.valid.json", "--as-of", "tomorrow"))
        self.assertEqual(code, 4)
        self.assertEqual(json.loads(out)["code"], "INVALID_TIMESTAMP")


class InputErrors(unittest.TestCase):
    def write(self, d, text):
        p = Path(d) / "x.json"
        p.write_text(text, encoding="utf-8")
        return str(p)

    def test_bad_inputs(self):
        with tempfile.TemporaryDirectory() as d:
            cases = {
                "INVALID_JSON": self.write(d, "{not json"),
            }
            for code_name, path in cases.items():
                code, out = call("stage", "--contract", path, "--request", str(FIXTURE_DIR / "request.valid.json"),
                                 "--as-of", FIXTURE_AS_OF)
                self.assertEqual(code, 4)
                self.assertEqual(json.loads(out)["code"], code_name)

    def test_duplicate_keys_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.write(d, '{"a": 1, "a": 2}')
            code, out = call("stage", "--contract", str(FIXTURE_DIR / "contract.valid.json"), "--request", p,
                             "--as-of", FIXTURE_AS_OF)
        self.assertEqual(code, 4)
        self.assertEqual(json.loads(out)["code"], "DUPLICATE_KEY")

    def test_nan_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = self.write(d, '{"a": NaN}')
            code, out = call("stage", "--contract", str(FIXTURE_DIR / "contract.valid.json"), "--request", p,
                             "--as-of", FIXTURE_AS_OF)
        self.assertEqual(code, 4)
        self.assertEqual(json.loads(out)["code"], "NON_FINITE_NUMBER")

    def test_missing_file(self):
        code, out = call("stage", "--contract", "/nonexistent/c.json", "--request", "/nonexistent/r.json")
        self.assertEqual(code, 4)
        self.assertEqual(json.loads(out)["code"], "FILE_UNREADABLE")

    def test_bad_arguments_are_json_exit_4(self):
        code, out = call("stage", "--contract")
        self.assertEqual(code, 4)
        self.assertEqual(json.loads(out)["code"], "BAD_ARGUMENTS")

    def test_module_entrypoint(self):
        env = dict(os.environ, **ENV)
        p = subprocess.run([sys.executable, "-m", "virgil_gate", *stage_args("contract.valid.json",
                            "request.valid.json", "--as-of", FIXTURE_AS_OF, "--compact")],
                           cwd=ROOT, env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["status"], "STAGED")


class SampleContractScript(unittest.TestCase):
    def test_ttl_and_now(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "c.json"
            p = subprocess.run([sys.executable, str(ROOT / "scripts" / "make_sample_contract.py"), "--ttl", "7d",
                                "--now", "2026-11-28T18:00:00Z", "--use-test-key", "--out", str(out)],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            c = json.loads(out.read_text())
        self.assertEqual(c["expires_at"], "2026-12-05T18:00:00Z")

    def test_requires_key_or_explicit_test_key(self):
        env = {k: v for k, v in os.environ.items() if k != "VIRGIL_GATE_HMAC_KEY"}
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run([sys.executable, str(ROOT / "scripts" / "make_sample_contract.py"),
                                "--out", str(Path(d) / "c.json")], env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 4)
        self.assertEqual(json.loads(p.stdout)["code"], "KEY_MISSING")


if __name__ == "__main__":
    unittest.main()
