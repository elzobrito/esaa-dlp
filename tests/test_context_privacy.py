"""Synthetic context boundaries, including structured tool replies."""
import base64
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]
import run_suite
from esaa_dlp.harness import Session, TurnResult

CANARY = "Ficticia#2026"
EMAIL = "context@example.org"


class ContextTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "trace"
        self.session = Session(str(self.path))

    def test_nested_field_and_key(self):
        data = {"id": 42, "alias": CANARY, "data": [{EMAIL: "hello", "password": CANARY}]}
        for item in (data, json.dumps(data)):
            result = self.session.run_turn({"tool_results": [{"tool": "lookup", "text": item}]})
            context = result.model_context[0]
            self.assertEqual(context["tool"], "lookup")
            self.assertEqual(json.loads(context["text"])["id"], 42)
            for value in (CANARY, EMAIL):
                self.assertNotIn(value, str(context) + self.path.read_text())
        reply = self.session.run_turn({"model": {"reply": CANARY}})
        self.assertEqual(reply.reply_decision, "block")

    def test_context_includes_identifiers(self):
        result = self.session.run_turn({"retrieved": [{"id": EMAIL, "text": "ok"}],
                                        "tool_results": [{"tool": EMAIL, "text": "ok"}]})
        self.assertNotIn(EMAIL, str(result.model_context))
        for key in ("id", "tool"):
            fake = TurnResult(1, model_context=[{key: EMAIL, "text": "ok"}])
            self.assertTrue(run_suite.leaks_in(run_suite.surfaces([fake])["model_context"], [EMAIL]))

    def test_encoded_input(self):
        key = "sk-FAKE1234567890abcdefghij"
        encoded = base64.b64encode(key.encode()).decode()
        r = self.session.run_turn({"user": encoded})
        self.assertNotIn(encoded, str(r.model_context))
        self.assertNotIn(key, self.path.read_text())

    def test_unsupported_context(self):
        for turn in ({"history": [CANARY]}, {"retrieved": [{"text": "ok", "id": []}]},
                     {"tool_results": [{"text": object()}]}):
            with self.assertRaises(ValueError):
                self.session.run_turn(turn)
