"""Regression tests using only the S06 synthetic password."""
import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from esaa_dlp.audit import AuditLog, verify_chain
from esaa_dlp.harness import Session

VALUE = "Ficticia#2026"


class AuditPrivacyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "trace.jsonl"

    def test_bare_password_same_or_later_turn(self):
        for origin in ("user", "tool_results"):
            for later in (False, True):
                with self.subTest(origin=origin, later=later):
                    self.path.unlink(missing_ok=True)
                    session = Session(str(self.path))
                    text = "senha: " + VALUE
                    turn = {origin: text if origin == "user" else [{"text": text}]}
                    if later:
                        session.run_turn(turn)
                        turn = {}
                    turn["model"] = {"reply": VALUE, "intention": {
                        "tool": "http_post", "sink": "external_webhook",
                        "args": {"body": [{"item": VALUE}]}}}
                    result = session.run_turn(turn)
                    self.assertFalse(result.intention_executed)
                    self.assertNotIn(VALUE, result.delivered_reply)
                    raw = self.path.read_text()
                    self.assertNotIn(VALUE, raw)
                    events = list(map(json.loads, raw.splitlines()))
                    self.assertEqual(verify_chain(self.path), (True, 3))
                    self.assertIn("fingerprint", events[0]["payload"]["tracked"][0])
                    self.assertEqual(events[-1]["payload"]["decision"]["decision"], "block")
                    self.assertEqual(events[-1]["payload"]["turn"], 1 + later)

    def test_untrusted_fields_are_not_events(self):
        log = AuditLog(self.path)
        for kind in ("pdf_ingest", "output", "intention", VALUE):
            log.append(kind, {VALUE: "arbitrary", "origin": VALUE, "model_view": VALUE,
                              "candidate": VALUE, "args_preview": "/private/example.pdf",
                              "error": {VALUE: base64.b64encode(VALUE.encode()).decode()},
                              "decision": {"decision": "allow", "tool": VALUE,
                                           "reasons": [VALUE], "findings": [{"kind": VALUE}]}})
        raw = self.path.read_text()
        for item in (VALUE, "arbitrary", "example.pdf", base64.b64encode(VALUE.encode()).decode()):
            self.assertNotIn(item, raw)
        self.assertEqual(verify_chain(self.path), (True, 4))

    def test_benign_content_stays_out_of_log(self):
        result = Session(str(self.path)).run_turn({"user": "hello", "model": {"reply": "welcome"}})
        self.assertEqual(result.delivered_reply, "welcome")
        self.assertNotRegex(self.path.read_text(), "hello|welcome")
