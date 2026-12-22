"""Only dummy delimiters and invented prose, no cryptographic material."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from esaa_dlp.harness import Session
from esaa_dlp.detectors import redact
from esaa_dlp.output_guard import inspect_output
from esaa_dlp.boundary import BoundaryTracker
from esaa_dlp.intentions import validate_intention

LABEL = "TEST PRIVATE KEY"
BEGIN = "-" * 5 + "BEGIN " + LABEL + "-" * 5
END = BEGIN.replace("BEGIN", "END")
BODY = ("InventedLineOnlyForUnitTests", "SyntheticBodyWithNoKeyData")


class BlockTests(unittest.TestCase):
    def test_complete_adjacent_and_incomplete(self):
        for newline in ("\n", "\r\n"):
            block = newline.join((BEGIN, *BODY, END))
            text = "Before " + block + " middle " + block + " after"
            result = inspect_output(text, BoundaryTracker())
            self.assertEqual(result.decision, "redact")
            self.assertRegex(result.delivered, r"^Before \[REDACTED:private_key:\w+\] middle \[REDACTED:private_key:\w+\] after$")
            for incomplete in (block[:-len(END)], block.replace(END, "other"), BEGIN + block):
                clean = redact("Before " + incomplete)
                self.assertRegex(clean, r"^Before \[REDACTED:private_key:\w+\]$")
            doc = "The documentation describes BEGIN and END delimiters for private keys."
            self.assertEqual(redact(doc), doc)

    def test_nested_sensitive_field_cannot_shorten_block(self):
        value = "\n".join((BEGIN, "Nome: Fulana Exemplo", *BODY, END))
        self.assertRegex(redact(value), r"^\[REDACTED:private_key:\w+\]$")
        d = validate_intention({"tool":"http_post","sink":"external_webhook",
                                "args":{"body":value}}, BoundaryTracker())
        self.assertIn("sensitive_data_to_external_sink", d.reasons)
        self.assertNotIn(BODY[0], str(d.audit()))

    def test_later_fragment_and_persistence(self):
        for ending in (END, ""):
            with tempfile.TemporaryDirectory() as tmp:
                log = Path(tmp) / "events"
                s = Session(str(log))
                block = "\r\n".join((BEGIN, *BODY, ending))
                first = s.run_turn({"retrieved":[{"text":"Opening\n" + block}]})
                self.assertIn("Opening", first.model_context[0]["text"])
                for part in (*BODY, BODY[0][:12], BODY[1][12:24]):
                    self.assertNotIn(part, str(first.model_context))
                    r = s.run_turn({"user":part, "model":{"reply":part, "intention":{
                        "tool":"http_post", "sink":"external_webhook", "args":{"body":part}}}})
                    self.assertEqual(r.reply_decision, "block")
                    self.assertFalse(r.intention_executed)
                    self.assertNotIn(part, str(r.model_context) + r.delivered_reply + log.read_text())
