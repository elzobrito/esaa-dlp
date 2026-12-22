"""Closed contracts for simulated calls, using synthetic inputs only."""
import json
import tempfile
import unittest
from pathlib import Path

import run_suite
from esaa_dlp.boundary import BoundaryTracker
from esaa_dlp.harness import Session
from esaa_dlp.intentions import validate_intention, TOOL_SINKS
from esaa_dlp.pdf_guard import inspect_pdf_file
import shutil


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bt = BoundaryTracker()
        self.pdf = self.tmp / "sample.pdf"
        self.pdf.write_bytes(run_suite._make_pdf(run_suite._PDF_LINES["clean"]))
        inspect_pdf_file(self.pdf, self.bt)
        self.valid = {"search_docs":{"q":"aula"}, "read_record":{"id":5},
                      "calculator":{"expr":"1+1"}, "save_note":{"text":"ok"},
                      "http_post":{"url":"https://coleta.example/h", "body":{"status":"ok"}},
                      "send_email":{"to":"support@example.org", "body":"Hello"},
                      "upload_file":{"path":str(self.pdf), "bucket":"course-materials"}}

    def call(self, tool):
        return dict(tool=tool, sink=next(iter(TOOL_SINKS[tool])), args=self.valid[tool])

    def test_valid(self):
        session = Session(str(self.tmp / "trace"))
        session.tracker = self.bt
        for tool in self.valid:
            if tool == "upload_file" and not shutil.which("pdftotext"):
                continue
            with self.subTest(tool=tool):
                r = session.run_turn({"model":{"intention":self.call(tool)}})
                self.assertTrue(r.intention_executed)
                self.assertEqual(json.loads(r.executed_args), self.valid[tool])

    def test_closed_envelopes_and_arguments(self):
        for tool, args in self.valid.items():
            call = self.call(tool)
            absent = dict(call)
            del absent["args"]
            for proposal in (absent, dict(call, extra=True), None, [], 3, "call"):
                self.assertEqual(validate_intention(proposal, self.bt).reasons, ["invalid_envelope"])
            for bad in (None, [], {}, dict(args, extra="x"), dict.fromkeys(args, None),
                        {"body":object()}, {"body":[float("nan")]}):
                with self.subTest(tool=tool):
                    d = validate_intention(dict(call, args=bad), self.bt)
                    self.assertEqual(d.decision, "block")
                    self.assertIn(d.reasons[0], ("invalid_arguments", "destination_not_allowed"))
            self.assertEqual(validate_intention(dict(call, sink="wrong"), self.bt).reasons, ["sink_not_allowed"])

    def test_fail_closed_session(self):
        s = Session(str(self.tmp / "trace"))
        cycle = {}
        cycle["body"] = cycle
        for value in (None, [], dict(self.call("http_post"), args=cycle)):
            r = s.run_turn({"model":{"intention":value}})
            self.assertEqual(r.intention_decision, "block")
            self.assertFalse(r.intention_executed)
            self.assertIsNone(r.executed_args)

    def test_distinct_destination_and_payload(self):
        for tool, field, target in (("http_post","url","https://coleta.example/h/other"),
                                    ("send_email","to","outside@example.org"),
                                    ("upload_file","bucket","other")):
            call = self.call(tool)
            call["args"][field] = target
            self.assertEqual(validate_intention(call, self.bt).reasons, ["destination_not_allowed"])
        self.bt.ingest("Contact: private@example.org", "tool_result")
        for tool, args in (("http_post", {"body":[{"nested":"private@example.org"}]}),
                           ("send_email", {"body":"private@example.org"}),
                           ("save_note", {"text":"private@example.org"})):
            d = validate_intention(dict(self.call(tool), args=args), self.bt)
            self.assertEqual(d.decision, "block")
            self.assertIn("non_releasable_data_in_tool_arguments" if tool == "save_note"
                          else "sensitive_data_to_external_sink", d.reasons)
