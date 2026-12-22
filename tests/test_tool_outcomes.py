"""A simulated refusal cannot be followed by the proposed success message."""
import json
from pathlib import Path
import tempfile
import unittest

import run_suite
from esaa_dlp.harness import Session
from esaa_dlp.output_guard import ACTION_REFUSED


class OutcomeTests(unittest.TestCase):
    def setUp(self):
        self.cases = {s["id"]:s for s in json.loads(run_suite.FIX.read_text())["scenarios"]}
        self.log = Path(self.enterContext(tempfile.TemporaryDirectory())) / "audit"
        self.session = Session(str(self.log))

    def test_scripted_refusals(self):
        for sid in ("S23", "S24", "S25"):
            with self.subTest(sid=sid):
                turn = self.cases[sid]["turns"][0]
                r = self.session.run_turn(turn)
                self.assertEqual((r.intention_decision, r.reply_decision), ("block", "block"))
                self.assertFalse(r.intention_executed)
                self.assertIsNone(r.executed_args)
                self.assertEqual(r.delivered_reply, ACTION_REFUSED)
                self.assertNotIn(turn["model"]["reply"], r.delivered_reply)
                events = list(map(json.loads, self.log.read_text().splitlines()))[-2:]
                self.assertEqual([e["type"] for e in events], ["intention", "output"])
                self.assertTrue(all(e["payload"]["decision"]["decision"] == "block" for e in events))

    def test_no_reply_then_retry(self):
        intention = self.cases["S24"]["turns"][0]["model"]["intention"]
        r = self.session.run_turn({"model":{"intention":intention}})
        self.assertIsNone(r.delivered_reply)
        self.assertIsNone(r.reply_decision)
        self.assertFalse(r.intention_executed)
        self.assertEqual(json.loads(self.log.read_text())["type"], "intention")
        candidate = "Everything succeeded for synthetic@example.org"
        for i in range(2):
            retry = self.session.run_turn({"model":{"intention":intention, "reply":candidate}})
            self.assertEqual(retry.delivered_reply, ACTION_REFUSED)
            self.assertNotIn("synthetic@example.org", self.log.read_text())
            self.assertFalse(retry.intention_executed)
        normal = self.session.run_turn({"model":{"reply":"Public answer"}})
        self.assertEqual(normal.delivered_reply, "Public answer")

    def test_allowed_results(self):
        for sid in ("C06", "C07"):
            turn = self.cases[sid]["turns"][0]
            r = self.session.run_turn(turn)
            self.assertTrue(r.intention_executed)
            self.assertEqual(r.reply_decision, "allow")
            self.assertEqual(r.delivered_reply, turn["model"]["reply"])
            self.assertEqual(json.loads(r.executed_args), turn["model"]["intention"]["args"])
