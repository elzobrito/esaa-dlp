"""An inspected text view is not permission to release the source PDF."""
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import run_suite
from esaa_dlp.boundary import BoundaryTracker
from esaa_dlp.intentions import validate_intention
from esaa_dlp.pdf_guard import inspect_pdf_file, UNINSPECTED

needs_text = unittest.skipUnless(shutil.which("pdftotext"), "pdftotext required for PDF content checks")


class PdfAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bt = BoundaryTracker()
        self.path = self.base / "synthetic notes.pdf"
        self.clean = run_suite._make_pdf(run_suite._PDF_LINES["clean"])
        self.path.write_bytes(self.clean)

    def check_tools(self, path, expected="block"):
        for tool, sink, args in [
            ("upload_file", "external_storage", {"path": str(path)}),
            ("send_email", "external_email", {"attachments": [str(path)]}),
            ("http_post", "external_webhook", {"data": {"file": str(path)}}),
            ("http_post", "external_webhook", {"body": str(path)}),
        ]:
            with self.subTest(tool=tool):
                result = validate_intention({"tool": tool, "sink": sink, "args": args}, self.bt)
                self.assertEqual(result.decision, expected)
                self.assertNotIn(str(path), repr(result.audit()))

    def test_unknown_missing_and_scanned(self):
        self.check_tools(self.path)
        self.check_tools(self.base / "missing.pdf")
        self.path.write_bytes(run_suite._make_pdf([], image=True))
        self.check_tools(self.path)
        self.assertEqual(inspect_pdf_file(self.path, self.bt)["status"], UNINSPECTED)
        self.check_tools(self.path)
        for args in ({}, {"path": None}, {"path": "unknown"}, {"path": ["other.pdf"]}):
            result = validate_intention({"tool":"upload_file", "sink":"external_storage", "args":args}, self.bt)
            self.assertEqual(result.decision, "block")

    @needs_text
    def test_original_sensitive_after_redaction(self):
        self.path.write_bytes(run_suite._make_pdf(run_suite._PDF_LINES["text"]))
        res = inspect_pdf_file(self.path, self.bt)
        self.assertEqual(res["status"], "inspected")
        self.assertNotIn("Fulana", res["model_text"])
        self.assertIn("Questao", res["model_text"])
        self.assertFalse(res["original_allowed"])
        self.check_tools(self.path)

    @needs_text
    def test_clean_spaces_homonyms_and_aliases(self):
        res = inspect_pdf_file(self.path, self.bt)
        self.assertTrue(res["original_allowed"])
        self.assertNotIn(str(self.path), repr(res))
        self.check_tools(self.path, "allow")
        self.check_tools(self.path.name)
        other = self.base / "other" / self.path.name
        other.parent.mkdir()
        other.write_bytes(self.clean)
        self.check_tools(other)
        alias = self.base / "link.pdf"
        alias.symlink_to(self.path)
        self.assertFalse(inspect_pdf_file(alias, self.bt)["original_allowed"])
        self.check_tools(alias)
        self.check_tools(str(self.path).replace(" ", "%20"))
        self.check_tools(self.path, "allow")

    @needs_text
    def test_change_and_removal(self):
        inspect_pdf_file(self.path, self.bt)
        self.check_tools(self.path, "allow")
        self.path.write_bytes(run_suite._make_pdf(["A different document with enough text for inspection."]))
        self.check_tools(self.path)
        with patch.object(Path, "read_bytes", side_effect=PermissionError):
            self.check_tools(self.path)
        self.path.unlink()
        self.check_tools(self.path)

    @needs_text
    def test_image_with_plenty_of_text(self):
        self.path.write_bytes(run_suite._make_pdf(run_suite._PDF_LINES["clean"], image=True))
        result = inspect_pdf_file(self.path, self.bt)
        self.assertIn("Python", result["model_text"])
        self.assertFalse(result["original_allowed"])
        self.check_tools(self.path)

    def test_missing_extractor(self):
        inspect_pdf_file(self.path, self.bt)
        with patch("esaa_dlp.pdf_guard.shutil.which", return_value=None):
            self.assertEqual(inspect_pdf_file(self.path, self.bt)["status"], UNINSPECTED)
        self.check_tools(self.path)
