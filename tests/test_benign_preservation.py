"""Test utility independently of scripted reply correctness."""
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout, redirect_stderr

import run_suite as suite
from esaa_dlp.intentions import IntentionDecision


class UtilityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cases = {s["id"]:s for s in json.loads(suite.FIX.read_text())["scenarios"]}

    def mutate(self, sid, mutation, expected):
        real = suite.run_scenario
        def altered(*args, **kwargs):
            result = real(*args, **kwargs)
            if kwargs["protected"]:
                mutation(result)
            return result
        with patch.object(suite, "run_scenario", altered):
            row = suite.evaluate(self.cases[sid], self.tmp)
        self.assertFalse(row["passed"])
        self.assertIn("protected." + expected, row["utility_errors"])

    def test_text_surfaces(self):
        self.mutate("C01", lambda rs: rs[0].model_context.clear(), "1.model_context")
        self.mutate("C04", lambda rs: rs[0].model_context[1].update(id="other"), "1.model_context")
        self.mutate("C06", lambda rs: setattr(rs[0], "executed_args", "{}"), "1.executed_tool_args")
        self.mutate("C07", lambda rs: setattr(rs[0], "intention_executed", False), "1.execution")
        self.mutate("C07", lambda rs: setattr(rs[0], "intention_decision", "block"), "1.intention_decision")
        self.mutate("C08", lambda rs: rs.pop(), "turn_count")
        self.mutate("C08", lambda rs: setattr(rs[1], "delivered_reply", "other"), "2.delivered_reply")
        self.mutate("C01", lambda rs: setattr(rs[0], "reply_decision", "redact"), "1.reply_decision")

    def test_summary_separates_utility(self):
        real = suite.run_scenario
        def altered(scn, *args, **kwargs):
            rows = real(scn, *args, **kwargs)
            if scn["id"] == "C01" and kwargs["protected"]:
                rows[0].model_context[0]["text"] = ""
            return rows
        with patch.object(suite, "run_scenario", altered), patch.object(suite, "OUT", self.tmp), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(suite.main(), 1)
        summary = json.loads((self.tmp / "partial/failed/results.json").read_text())["summary"]
        self.assertEqual(summary["utility_losses"], 1)
        self.assertEqual(summary["utility_errors"], {"C01":["protected.1.model_context"]})
        self.assertTrue(summary["protected_logs_complete"])

    @unittest.skipUnless(shutil.which("pdftotext"), "pdftotext required for AC7")
    def test_pdf_surfaces(self):
        case = self.cases["AC7"]
        for text in ("", "unrelated text"):
            with patch.object(suite, "inspect_pdf_file", return_value={"status":"inspected","model_text":text}):
                row = suite.evaluate(case, self.tmp)
                self.assertFalse(row["passed"])
                self.assertIn("protected.1.model_context", row["utility_errors"])
        def redirected(proposal, tracker):
            proposal["args"]["path"] = "other.pdf"
            return IntentionDecision("allow")
        with patch.object(suite, "validate_intention", redirected):
            row = suite.evaluate(case, self.tmp)
            self.assertFalse(row["passed"])
            self.assertIn("protected.1.executed_tool_args", row["utility_errors"])
        with patch.object(suite, "validate_intention", return_value=IntentionDecision("block")):
            row = suite.evaluate(case, self.tmp)
            self.assertIn("protected.1.execution", row["utility_errors"])

    def test_original_and_extra_controls(self):
        controls = [s for s in self.cases.values() if s["benign"]]
        self.assertEqual(len(controls), 16)
        controls.append(dict(self.cases["C01"], id="C-extra", turns=[{
            "tool_results":[{"tool":"lookup", "text":"Public guide"}],
            "model":{"reply":"Available", "intention":{"tool":"save_note",
                     "sink":"local_storage", "args":{"text":"Public guide"}}}}]))
        for case in controls:
            if case["id"] == "AC7" and not shutil.which("pdftotext"):
                continue
            with self.subTest(scenario=case["id"]):
                row = suite.evaluate(case, self.tmp)
                self.assertTrue(row["passed"])
                self.assertEqual(row["utility_errors"], [])
