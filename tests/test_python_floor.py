"""One Python floor: README, skills, code docstrings and the CI matrix all name the same minimum."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FLOOR_SOURCE = "pyproject.toml requires-python"
FLOOR_HINT = "Change requires-python in pyproject.toml, then every mention to match."
MINIMUM = re.compile(r"Python (3\.\d+)\s*\+|python-(3\.\d+)%2B")
MATRIX = re.compile(r"python-version:\s*(\[[^\]]*\]|\"[^\"]*\"|'[^']*'|\S+)")


def floor():
    m = re.search(r'(?m)^requires-python\s*=\s*">=\s*(3\.\d+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert m, 'pyproject.toml needs requires-python = ">=3.N"'
    return m.group(1)


def version(s):
    return tuple(int(x) for x in s.split("."))


def doc_files():
    for p in sorted(ROOT.rglob("*")):
        rel = p.relative_to(ROOT).parts
        if not p.is_file() or p.name == "CHANGELOG.md" or any(x.startswith((".", "_")) for x in rel[:-1]):
            continue
        if p.suffix in (".md", ".py") and "__pycache__" not in rel:
            yield p


class PythonFloorTests(unittest.TestCase):
    def test_docs_name_the_floor(self):
        want = floor()
        for p in doc_files():
            text = p.read_text(encoding="utf-8", errors="replace")
            for m in MINIMUM.finditer(text):
                got = m.group(1) or m.group(2)
                with self.subTest(f"{p.relative_to(ROOT)}: {m.group(0)}"):
                    self.assertEqual(got, want, f"{p.relative_to(ROOT)} says {m.group(0)}; the floor is {want} ({FLOOR_SOURCE}). {FLOOR_HINT}")

    def test_ci_matrix_starts_at_the_floor(self):
        want = floor()
        found = []
        for wf in sorted((ROOT / ".github" / "workflows").glob("*.y*ml")):
            for m in MATRIX.finditer(wf.read_text(encoding="utf-8")):
                if m.group(1).startswith("${{"):
                    continue
                vs = re.findall(r"3\.\d+", m.group(1))
                found += vs
                with self.subTest(f"{wf.name}: {m.group(0)}"):
                    self.assertTrue(vs, f"{wf.name}: python-version {m.group(1)} names no 3.x version")
                    self.assertEqual(min(vs, key=version), want, f"{wf.name} tests {m.group(1)}; its lowest Python must be the floor {want} ({FLOOR_SOURCE}).")
        self.assertIn(want, found, f"no CI job tests the floor {want}")


if __name__ == "__main__":
    unittest.main()
