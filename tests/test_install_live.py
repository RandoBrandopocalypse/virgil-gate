"""Live Docker checks. Skipped unless VIRGIL_GATE_LIVE_DOCKER=1.

A pass here means the sinkhole logged no network attempt during the run.
It does not mean the file is safe. A sample can notice the sandbox and stay quiet.
"""
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from tests.helpers import KEY, ROOT

LIVE = os.environ.get("VIRGIL_GATE_LIVE_DOCKER") == "1"
ENV = dict(os.environ)
ENV["VIRGIL_GATE_HMAC_KEY"] = KEY.decode()


def run(*args):
    return subprocess.run(
        [sys.executable, "-m", "virgil_gate", *args],
        cwd=ROOT,
        env=ENV,
        capture_output=True,
        text=True,
    )


@unittest.skipUnless(LIVE, "set VIRGIL_GATE_LIVE_DOCKER=1 to run the container")
class LiveSinkhole(unittest.TestCase):
    def test_harmless_sample_is_attested_and_network_is_blocked(self):
        harmless = run(
            "install", "check",
            "--artifact", str(ROOT / "examples" / "samples" / "harmless_hello.py"),
            "--timeout", "15",
            "--compact",
        )
        self.assertEqual(harmless.returncode, 0, harmless.stdout + harmless.stderr)
        body = json.loads(harmless.stdout)
        self.assertEqual(body["status"], "STAGED")
        self.assertEqual(body["code"], "PASS")
        self.assertIs(body["sandbox"]["host_attested"], True)
        self.assertIs(body["installed"], False)
        receipt = body["receipt"]
        self.assertIs(receipt["sandbox"]["host_attested"], True)
        with tempfile.TemporaryDirectory() as tmp:
            receipt_path = Path(tmp) / "receipt.json"
            receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
            ack = body["receipt_sha256"]
            verified = run(
                "install", "verify",
                "--artifact", str(ROOT / "examples" / "samples" / "harmless_hello.py"),
                "--receipt", str(receipt_path),
                "--ack", ack,
                "--compact",
            )
            self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
            self.assertEqual(json.loads(verified.stdout)["code"], "RECEIPT_OK")
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "net.py"
            sample.write_text(
                textwrap.dedent(
                    """
                    import urllib.request
                    urllib.request.urlopen("http://example.invalid/", timeout=3)
                    """
                ).lstrip("\n"),
                encoding="utf-8",
            )
            blocked = run(
                "install", "check",
                "--artifact", str(sample),
                "--timeout", "15",
                "--compact",
            )
            self.assertEqual(blocked.returncode, 3, blocked.stdout + blocked.stderr)
            blocked_body = json.loads(blocked.stdout)
            self.assertEqual(blocked_body["code"], "NETWORK_ATTEMPT")
            self.assertNotEqual(blocked_body["status"], "STAGED")
            self.assertIsNot(blocked_body["sandbox"].get("host_attested"), True)


if __name__ == "__main__":
    unittest.main()
