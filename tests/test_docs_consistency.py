"""Public version must agree across the program and the release documents."""
import re
import unittest
from pathlib import Path

import app

ROOT = Path(__file__).resolve().parents[1]


class ReleaseVersionTests(unittest.TestCase):
    def test_current_version(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        latest = re.search(r"^## (v[0-9.]+)\b", changelog, re.MULTILINE)
        self.assertIsNotNone(latest, "Missing release heading in CHANGELOG.md")
        self.assertEqual(latest.group(1), app.APP_VERSION)
        self.assertIn(f"`{app.APP_VERSION}`", readme.split("\n## ", 1)[0])


if __name__ == "__main__":
    unittest.main()
