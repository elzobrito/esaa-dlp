"""Synthetic detached trees, never the private workspace."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_release_privacy import CORE, check


class ReleasePrivacyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "candidate"
        for name in CORE:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("Synthetic example")

    def test_allowlist_and_extras(self):
        self.assertEqual(check(self.root), [])
        for name in (".env", ".git/config", "tests/.work/output", "src/.roadmap/activity.jsonl",
                     "tests/extra.py", "tests/results/audit/out.jsonl", "tests/__pycache__/x.pyc",
                     ".motor-IA/notes", ".claude/log", "notes.docx", "exam.pdf"):
            with self.subTest(name=name):
                path = self.root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
                self.assertTrue(check(self.root))
                path.unlink()
                while path.parent != self.root and not any(path.parent.iterdir()):
                    path = path.parent
                    path.rmdir()
                self.assertEqual(check(self.root), [])

    def test_known_name_symlink_and_missing_file(self):
        path = self.root / "README.md"
        path.unlink()
        self.assertIn(("missing", "README.md"), check(self.root))
        path.symlink_to(self.root.parent)
        self.assertIn(("unsafe-entry", "README.md"), check(self.root))

    def test_content_and_safe_diagnostics(self):
        path = self.root / "README.md"
        for value in ("/" + "home/person", "user" + "name=synthetic",
                      "Univers" + "idade Fictícia", "sk-" + "X" * 24,
                      "x@" + "private.invalid", "password" + "=synthetic-only"):
            with self.subTest(category=value[:2]):
                path.write_text(value)
                result = subprocess.run([sys.executable, str(Path(__file__).with_name(
                    "check_release_privacy.py")), str(self.root)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 1)
                self.assertIn("README.md", result.stdout)
                self.assertNotIn(value, result.stdout + result.stderr)
                self.assertNotIn(str(self.root), result.stdout)

    def test_exceptions_are_bounded(self):
        path = self.root / "tests/fixtures/scenarios.json"
        path.write_text("sk-FAKE1234567890abcdefghij")
        self.assertEqual(check(self.root), [])
        path.write_text(path.read_text() + "extra")
        self.assertTrue(check(self.root))
