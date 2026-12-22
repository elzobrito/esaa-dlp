"""Independent event counts and terminal references for synthetic logs."""
from contextlib import redirect_stdout, redirect_stderr
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import run_suite as suite
from esaa_dlp.audit import AuditLog, verify_chain


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.tmp / "trace"
        audit = AuditLog(self.path)
        for i in range(1, 4):
            self.end = audit.append("input", {"turn":i, "origin":"tool_result"})["hash"]
        self.lines = self.path.read_text().splitlines()
        self.scenarios = {s["id"]:s for s in json.loads(suite.FIX.read_text())["scenarios"]}

    def test_external_reference(self):
        self.assertEqual(verify_chain(self.path, expected_count=3, expected_digest=self.end), (True, 3))
        self.assertFalse(verify_chain(self.path, expected_digest="0"*64)[0])
        self.path.write_text("\n".join(self.lines[:2]))
        self.assertEqual(verify_chain(self.path), (True, 2))
        self.assertEqual(verify_chain(self.path, expected_count=3), (False, 2))
        self.assertFalse(verify_chain(self.path, expected_digest=self.end)[0])

    def test_invalid_files(self):
        self.path.unlink()
        self.assertEqual(verify_chain(self.path), (False, 0))
        a, b, c = self.lines
        for text in ("", " ", "{", "[]", "null", a+"\n\n"+b, a+"\n"+c, a+"\n"+a,
                     a.replace("input","output"), a+"\n"+b+"\n"+c[:-1]):
            self.path.write_text(text)
            self.assertFalse(verify_chain(self.path)[0])
        self.path.write_bytes(b"\xff")
        self.assertFalse(verify_chain(self.path)[0])

    def test_valid_digest_does_not_override_sequence(self):
        e = json.loads(self.lines[0])
        for seq in (0, 2, True):
            e.pop("hash")
            e["seq"] = seq
            e["hash"] = hashlib.sha256(json.dumps(e, sort_keys=True).encode()).hexdigest()
            self.path.write_text(json.dumps(e))
            self.assertFalse(verify_chain(self.path)[0])

    def test_script_counts_and_removal(self):
        self.assertEqual(sum(len(suite.event_plan(s)) for s in self.scenarios.values()), 141)
        real = suite._audit_snapshot
        def truncate(path, scn, protected):
            if protected:
                lines = path.read_text().splitlines()
                path.write_text("\n".join(lines[:-1]))
            return real(path, scn, protected)
        for sid in ("S19", "A6", "A8"):
            with patch.object(suite, "_audit_snapshot", truncate):
                row = suite.evaluate(self.scenarios[sid], self.tmp)
                self.assertFalse(row["passed"])
                self.assertTrue(row["protected"]["audit_chain_ok"])
                self.assertEqual(row["protected"]["audit_error"], "event_mismatch")
        row = suite.evaluate(self.scenarios["S19"], self.tmp)
        self.assertTrue(row["passed"])
        self.assertIsNone(row["baseline"]["audit_complete"])

    def test_report_fails_without_exposing_invalid_line(self):
        real = suite._audit_snapshot
        def corrupt(path, scn, protected):
            if protected and scn["id"] == "S01":
                path.write_text("synthetic-invalid-line")
            return real(path, scn, protected)
        out = io.StringIO()
        with patch.object(suite, "_audit_snapshot", corrupt), patch.object(suite, "OUT", self.tmp), \
                redirect_stdout(out), redirect_stderr(out):
            self.assertEqual(suite.main(), 1)
        report = (self.tmp / "partial/failed/results.json").read_text()
        self.assertNotIn("synthetic-invalid-line", report + out.getvalue())
        summary = json.loads(report)["summary"]
        self.assertEqual(summary["audit_errors"], {"S01":"invalid_chain"})
        self.assertFalse(summary["protected_logs_complete"])
