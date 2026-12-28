"""Sandbox isolation checks: no network, no secrets, deterministic seed."""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "environment"))


class IsolationTests(unittest.TestCase):
    def test_no_network_imports_in_app(self):
        banned = ("urllib", "requests", "socket", "http.client")
        for path in (ROOT / "environment" / "app").glob("*.py"):
            text = path.read_text()
            for name in banned:
                self.assertNotIn(f"import {name}", text, path.name)

    def test_no_secret_patterns(self):
        pattern = re.compile(
            r"cph_[A-Za-z0-9_\-]{8,}|gh[pousr]_[A-Za-z0-9_]{10,}"
            r"|github_pat_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{16}")
        for path in ROOT.rglob("*"):
            if path.is_file() and ".git" not in path.parts \
                    and "audit" not in path.parts \
                    and path.name not in ("test_anti_cheat.py",
                                          "test_isolation.py") \
                    and path.suffix in (".py", ".md", ".yaml", ".toml",
                                        ".sql", ".sh", ".txt", ".json"):
                self.assertIsNone(pattern.search(
                    path.read_text(errors="ignore")), str(path))

    def test_seed_deterministic(self):
        from seed_lectures import repro_hash
        self.assertEqual(repro_hash(), repro_hash())

    def test_tests_not_imported_by_app(self):
        for path in (ROOT / "environment" / "app").glob("*.py"):
            self.assertNotIn("test_outputs", path.read_text())


if __name__ == "__main__":
    unittest.main()
