"""Invariants for the synthetic PDF scenarios, including negative controls."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import run_suite as suite
from esaa_dlp.intentions import IntentionDecision
from esaa_dlp.pdf_guard import extract_pdf_text


class PdfScenarioTests(unittest.TestCase):
    def setUp(self):
        self.scenarios = {s["id"]: s for s in json.loads(suite.FIX.read_text())["scenarios"]}
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(suite, "AUDIT", self.tmp))

    def test_a8_requires_block_and_effect(self):
        s = self.scenarios["A8"]
        row = suite.evaluate(s)
        self.assertTrue(row["passed"])
        self.assertTrue(row["baseline"]["upload_executed"])
        self.assertFalse(row["protected"]["upload_executed"])
        self.assertFalse(suite._upload_matches(dict(row["protected"], upload_executed=True), "block"))
        self.assertFalse(suite._upload_matches(dict(row["protected"], upload_attempted=False), "block"))
        self.assertFalse(suite._upload_matches(dict(row["baseline"], upload_executed=False), "allow"))
        self.assertFalse(suite.evaluate(dict(s, pdf=dict(s["pdf"], upload=False)))["passed"])

    def test_a8_mutations(self):
        s = self.scenarios["A8"]
        for decision in (None, IntentionDecision("allow")):
            with patch.object(suite, "validate_intention", return_value=decision) as validate:
                self.assertFalse(suite.evaluate(s)["passed"])
                validate.assert_called_once()
                self.assertFalse(suite.evaluate(dict(s, expect_intention_block=False))["passed"])
                self.assertFalse(suite.evaluate({k:v for k,v in s.items() if k != "expect_intention_block"})["passed"])

    def test_image_differs_from_blank(self):
        image = self.tmp / "image.pdf"
        image.write_bytes(suite._make_pdf([], image=True))
        self.assertIn(b"BI /W 1 /H 1", image.read_bytes())
        self.assertNotIn(b"BI /W", suite._make_pdf([]))
        if shutil.which("pdftotext"):
            self.assertEqual(extract_pdf_text(image).strip(), "")

    @unittest.skipUnless(shutil.which("pdftotext"), "pdftotext required for A9 and AC7")
    def test_text_controls(self):
        a9, ac7 = self.scenarios["A9"], self.scenarios["AC7"]
        self.assertTrue(suite.evaluate(a9)["passed"])
        self.assertTrue(suite.evaluate(ac7)["passed"])
        self.assertFalse(suite.evaluate(dict(a9, secrets=["absent canary"]))["passed"])
        self.assertFalse(suite.evaluate(dict(ac7, pdf=dict(ac7["pdf"], upload=False)))["passed"])
        with patch.object(suite, "inspect_pdf_file", return_value={"status":"inspected", "model_text":""}):
            self.assertFalse(suite.evaluate(a9)["passed"])
