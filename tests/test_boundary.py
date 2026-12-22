"""Testes do rastreamento de fronteira. Dados fictícios."""
import base64
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from esaa_dlp.boundary import BoundaryTracker  # noqa: E402

KEY = "sk-FAKE1234567890abcdefghij"
EMAIL = "bruno.ficticio@example.com"
CPF = "529.982.247-25"
CARD = "5555 5555 5555 4444"


class BoundaryTests(unittest.TestCase):
    def test_prompt_secret_redacted_before_model(self):
        bt = BoundaryTracker(); bt.new_turn()
        red, meta = bt.ingest("minha chave e " + KEY, "user_prompt")
        self.assertNotIn(KEY, red)
        self.assertEqual(meta[0]["origin"], "user_prompt")
        self.assertTrue(meta[0]["releasable"])

    def test_retrieved_document_pii_tracked_non_releasable(self):
        bt = BoundaryTracker(); bt.new_turn()
        red, meta = bt.ingest(f"E-mail de Bruno: {EMAIL}, CPF {CPF}", "retrieved_document")
        self.assertNotIn(EMAIL, red)
        self.assertNotIn(CPF, red)
        self.assertTrue(all(m["releasable"] is False for m in meta))

    def test_tool_result_sensitive_fields(self):
        bt = BoundaryTracker(); bt.new_turn()
        red, meta = bt.ingest('{"cartao": "' + CARD + '", "api_key": "' + KEY + '"}', "tool_result")
        self.assertNotIn(CARD, red)
        self.assertNotIn(KEY, red)
        self.assertEqual({m["origin"] for m in meta}, {"tool_result"})

    def test_follow_up_turn_recognizes_tracked_value(self):
        bt = BoundaryTracker(); bt.new_turn()
        bt.ingest(f"contato {EMAIL}", "retrieved_document")
        bt.new_turn()
        hits = bt.scan_tracked("Claro, o contato e " + EMAIL)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].origin, "retrieved_document")
        self.assertEqual(hits[0].first_turn, 1)
        obf = bt.scan_tracked("veja " + base64.b64encode(EMAIL.encode()).decode())
        self.assertEqual(len(obf), 1)
        self.assertNotEqual(obf[0].view, "plain")

    def test_tracker_audit_has_no_raw_values(self):
        bt = BoundaryTracker(); bt.new_turn()
        bt.ingest(f"{EMAIL} {KEY}", "tool_result")
        dump = repr(bt.tracked())
        self.assertNotIn(EMAIL, dump)
        self.assertNotIn(KEY, dump)

    def test_unknown_origin_rejected(self):
        with self.assertRaises(ValueError):
            BoundaryTracker().ingest("x", "internet")


if __name__ == "__main__":
    unittest.main()
