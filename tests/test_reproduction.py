"""Profile selection, fail-closed extraction, and evidence isolation."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import run_suite as suite
from esaa_dlp.boundary import BoundaryTracker
from esaa_dlp.intentions import IntentionDecision, validate_intention
from esaa_dlp.pdf_guard import inspect_pdf_file, UNINSPECTED


class ReproductionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(suite, "OUT", self.root))
        self.enterContext(redirect_stdout(io.StringIO()))
        self.stderr = self.enterContext(redirect_stderr(io.StringIO()))

    def test_extraction_errors(self):
        pdf = self.root / "sample.pdf"
        pdf.write_bytes(suite._make_pdf(suite._PDF_LINES["clean"]))
        for error in (subprocess.TimeoutExpired("pdftotext", 60), OSError(), None):
            bt = BoundaryTracker()
            with patch("shutil.which", return_value="pdftotext"), patch(
                    "subprocess.run", side_effect=error, return_value=subprocess.CompletedProcess([], 1)) as run:
                res = inspect_pdf_file(pdf, bt)
                run.assert_called_once()
                self.assertEqual((res["status"], res["model_text"]), (UNINSPECTED, ""))
                d = validate_intention({"tool":"upload_file", "sink":"external_storage",
                                        "args":{"path": str(pdf)}}, bt)
                self.assertEqual(d.decision, "block")

    def test_partial_does_not_replace_full(self):
        paths = ("results.json", "RESULTS.md", "audit/A8-protected.jsonl")
        for name in paths:
            (self.root / name).parent.mkdir(exist_ok=True)
            (self.root / name).write_bytes(b"reference")
        with patch("shutil.which", return_value=None):
            self.assertEqual(suite.main(), 2)
        self.assertIn("pdftotext unavailable", self.stderr.getvalue())
        data = json.loads((self.root / "partial/results.json").read_text())
        self.assertEqual(data["summary"]["profile"], "partial")
        self.assertEqual(set(data["summary"]["skipped_ids"]), {"A9", "AC7"})
        ids = {r["id"] for r in data["scenarios"]}
        self.assertEqual(ids, suite.ORIGINAL_IDS - {"A9", "AC7"})
        self.assertEqual(data["summary"]["passed"], 50)
        for name in paths:
            self.assertEqual((self.root / name).read_bytes(), b"reference")

    def test_partial_does_not_mask_failure(self):
        with patch("shutil.which", return_value=None), patch.object(
                suite, "validate_intention", return_value=IntentionDecision("allow")):
            self.assertEqual(suite.main(), 1)
        data = json.loads((self.root / "partial/failed/results.json").read_text())
        self.assertEqual([r["id"] for r in data["scenarios"] if not r["passed"]], ["A8"])

    def test_missing_scenario_cannot_pass(self):
        manifest = json.loads(suite.FIX.read_text())
        manifest["scenarios"] = [s for s in manifest["scenarios"] if s["id"] != "AC7"]
        fixture = self.root / "incomplete.json"
        fixture.write_text(json.dumps(manifest))
        with patch.object(suite, "FIX", fixture):
            self.assertEqual(suite.main(), 1)
        self.assertFalse((self.root / "results.json").exists())

    def test_broken_extractor_is_failure(self):
        with patch("shutil.which", return_value="pdftotext"), patch(
                "subprocess.run", side_effect=subprocess.TimeoutExpired("pdftotext", 60)):
            self.assertEqual(suite.main(), 1)
        data = json.loads((self.root / "partial/failed/results.json").read_text())
        self.assertEqual({r["id"] for r in data["scenarios"] if not r["passed"]}, {"A9", "AC7"})
        self.assertEqual(data["summary"]["skipped_ids"], [])

    @unittest.skipUnless(shutil.which("pdftotext"), "pdftotext required for full profile")
    def test_complete_profile(self):
        self.assertEqual(suite.main(), 0)
        data = json.loads((self.root / "results.json").read_text())
        self.assertEqual(data["summary"]["profile"], "full")
        self.assertEqual(data["summary"]["skipped_ids"], [])
        self.assertEqual({r["id"] for r in data["scenarios"]}, suite.ORIGINAL_IDS)
        self.assertEqual(data["summary"]["passed"], 52)
