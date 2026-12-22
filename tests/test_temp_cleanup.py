"""Lifecycle of generated PDFs and disposable audit traces."""
from contextlib import redirect_stdout, redirect_stderr
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import run_suite as suite


class TempCleanup(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()
        (self.scratch / "keep").write_text("untouched")
        self.out = self.root / "requested"
        self.enterContext(patch.object(suite, "OUT", self.out))
        self.enterContext(patch.object(tempfile, "tempdir", str(self.scratch)))
        self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(redirect_stderr(io.StringIO()))

    def check_scratch(self):
        self.assertEqual(list(self.scratch.iterdir()), [self.scratch / "keep"])
        self.assertEqual((self.scratch / "keep").read_text(), "untouched")

    def test_two_successful_runs(self):
        for _ in range(2):
            self.assertIn(suite.main(), (0, 2))
            self.check_scratch()
            self.assertTrue(list(self.out.rglob("results.json")))
            for file in self.out.rglob("*"):
                if file.is_file():
                    for token in (str(self.root), str(Path.home()), "/" + "workspace" + "/"):
                        self.assertNotIn(token, file.read_text())

    def test_extraction_failure(self):
        with patch("esaa_dlp.pdf_guard.extract_pdf_text", side_effect=RuntimeError), \
                self.assertRaises(RuntimeError):
            suite.main()
        self.check_scratch()

    def test_evaluation_failure(self):
        def fail(scenario, audit_dir):
            (audit_dir / "unfinished.jsonl").touch()
            raise RuntimeError
        with patch.object(suite, "evaluate", fail), self.assertRaises(RuntimeError):
            suite.main()
        self.check_scratch()
