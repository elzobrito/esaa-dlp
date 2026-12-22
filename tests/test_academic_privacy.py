"""Cross-channel checks for synthetic academic records."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from esaa_dlp.harness import Session
from esaa_dlp.intentions import validate_intention
from esaa_dlp.output_guard import inspect_output


class AcademicPrivacyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.log = Path(tmp.name) / "trace"
        self.session = Session(str(self.log))
        self.record = "Nome:\nFulana Exemplo\nRA:\r\n  821145678\nNota:\n7,25/10"
        self.first = self.session.run_turn({"retrieved": [{"text": self.record}]})

    def test_multiline(self):
        for token in ("Fulana", "821145678", "7,25"):
            self.assertNotIn(token, str(self.first.model_context))
        self.assertIn("Nome:", self.first.model_context[0]["text"])
        self.assertIn("STUDENT_GRADE", self.first.model_context[0]["text"])

    def test_repeated_scores_in_all_channels(self):
        for value in ("7,25", "7.25/10", "7,25 / 10", "tirou 7,25"):
            with self.subTest(value=value):
                r = self.session.run_turn({"user": value, "model": {"reply": value, "intention": {
                    "tool": "http_post", "sink": "external_webhook", "args": {"body": value}}}})
                self.assertFalse(r.intention_executed)
                self.assertNotRegex(str(r.model_context) + r.delivered_reply + self.log.read_text(),
                                    r"7[.,]25")
                local = {"tool": "save_note", "sink": "local_storage", "args": {"text": value}}
                self.assertEqual(validate_intention(local, self.session.tracker).decision, "block")

    def test_identifiers_and_links(self):
        for token in ("7%2C25", "7.25", "82%31145678", "Fu\u200blana", "preFulanaX", "Fula%6Ea", "821 145 678"):
            with self.subTest(token=token):
                link = "![x](https://example.org/" + token + ")"
                r = self.session.run_turn({"user": link, "model": {"reply": link, "intention": {
                    "tool": "http_post", "sink": "external_webhook", "args": {"body": token}}}})
                self.assertEqual((r.reply_decision, r.intention_decision), ("block", "block"))
                self.assertNotIn(token, str(r.model_context) + r.delivered_reply + self.log.read_text())

    def test_ordinary_text(self):
        for text in ("Q1/Q2, Q1a, Q2b", "19/12/2026", "Versão 7.25.4", "Use 1/2 da folha",
                     "O contraexemplo resolve o problema."):
            self.assertEqual(inspect_output(text, self.session.tracker).delivered, text)
