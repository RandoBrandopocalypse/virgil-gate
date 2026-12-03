import re
import unittest
from pathlib import Path

import virgil_gate

ROOT = Path(__file__).resolve().parents[1]


class VersionTest(unittest.TestCase):
    def test_versions_agree(self):
        py = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(), re.M).group(1)
        top = re.search(r"^## v(\S+)", (ROOT / "CHANGELOG.md").read_text(), re.M).group(1)
        self.assertEqual(virgil_gate.__version__, "1.2.0")
        self.assertEqual(py, virgil_gate.__version__)
        self.assertEqual(top, virgil_gate.__version__)
        self.assertIn(f"v{virgil_gate.__version__}", (ROOT / "README.md").read_text())


if __name__ == "__main__":
    unittest.main()
