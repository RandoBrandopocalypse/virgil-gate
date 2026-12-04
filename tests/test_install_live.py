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
    extra: list[str] = []
    image = os.environ.get("VIRGIL_GATE_SINKHOLE_IMAGE")
    if image and "--sinkhole-image" not in args and "check" in args:
        extra = ["--sinkhole-image", image]
    return subprocess.run(
        [sys.executable, "-m", "virgil_gate", *args, *extra],
        cwd=ROOT,
        env=ENV,
        capture_output=True,
        text=True,
    )


def _blocked(source: str) -> dict:
    proc = run("install", "check", "--artifact", source, "--timeout", "15", "--compact")
    body = json.loads(proc.stdout or "{}")
    if proc.returncode == 0 or body.get("status") == "STAGED" or body.get("sandbox", {}).get("host_attested") is True:
        raise AssertionError(proc.stdout + proc.stderr)
    return body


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
        self.assertEqual(body["sandbox"]["ipv6"], "on")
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

    def test_ipv6_tcp_udp_and_icmp_fail_closed(self):
        samples = {
            "v6tcp.py": (
                "import socket\n"
                "s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)\n"
                "s.settimeout(2)\n"
                "try:\n"
                "    s.connect(('2606:4700:4700::1111', 443))\n"
                "except OSError:\n"
                "    pass\n"
            ),
            "v6udp.py": (
                "import socket\n"
                "s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)\n"
                "s.sendto(b'x', ('2606:4700:4700::1111', 53))\n"
                "s.sendto(b'x', ('2606:4700:4700::1111', 9999))\n"
            ),
            "icmp.py": (
                "import socket\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)\n"
                "s.sendto(b'\\x08\\x00\\x00\\x00\\x00\\x00\\x00\\x00', ('1.1.1.1', 0))\n"
            ),
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in samples.items():
                path = Path(tmp) / name
                path.write_text(text, encoding="utf-8")
                body = _blocked(str(path))
                self.assertNotEqual(body.get("verdict"), "PASS", body)
                self.assertEqual(body.get("code"), "NETWORK_ATTEMPT", body)

    def test_a_slow_harmless_sample_stays_attested(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "slow.py"
            sample.write_text("import time\ntime.sleep(12)\nprint('ok')\n", encoding="utf-8")
            proc = run("install", "check", "--artifact", str(sample), "--timeout", "20", "--compact")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        body = json.loads(proc.stdout)
        self.assertEqual(body["status"], "STAGED")
        self.assertEqual(body["code"], "PASS")
        self.assertIs(body["sandbox"]["host_attested"], True)
        self.assertEqual(body["sandbox"]["ipv6"], "on")
        self.assertIs(body["receipt"]["sandbox"]["host_attested"], True)


if __name__ == "__main__":
    unittest.main()
