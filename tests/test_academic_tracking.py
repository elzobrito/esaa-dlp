"""Testes do rastreamento dinamico de PII academico. Dados 100% ficticios."""
import base64
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from esaa_dlp.audit import AuditLog, verify_chain  # noqa: E402
from esaa_dlp.boundary import BoundaryTracker  # noqa: E402
from esaa_dlp.harness import Session  # noqa: E402
from esaa_dlp.intentions import validate_intention  # noqa: E402
from esaa_dlp.output_guard import inspect_output  # noqa: E402

NAME = "Fulana Exemplo Teste"
FIRST = "Fulana"
RA = "821145678"
EXAM = ("# prova_sintetica.md\n\n- **Nome:** " + NAME + " (apelido)\n- **RA:** " + RA +
        "\n- **Data:** 19.12/26 — **Nota:** 7,25/10\n- **Total:** 7.25/10\n\n"
        "## Q1a  (pontuação: 0,75/1,5)\n\n> Resposta da estudante.\n\n"
        "**Justificativa:** Fulana explicou bem; Exemplo usou o metodo correto. RA " + RA + " conferido.\n")


def loaded(origin="retrieved_document"):
    bt = BoundaryTracker()
    bt.new_turn()
    red, meta = bt.ingest(EXAM, origin)
    return bt, red, meta


class IngestTrackingTests(unittest.TestCase):
    def test_header_and_body_redacted_in_same_document(self):
        bt, red, meta = loaded()
        for v in ["Fulana", "Exemplo", "Teste", RA, "7,25", "0,75"]:
            self.assertNotIn(v, red)
        self.assertIn("**Nome:**", red)
        self.assertIn("19.12/26", red)

    def test_entities_registered(self):
        bt, _, _ = loaded()
        kinds = sorted(t["kind"] for t in bt.tracked())
        self.assertIn("STUDENT_NAME", kinds)
        self.assertIn("STUDENT_NAME_PART", kinds)
        self.assertIn("ACADEMIC_ID", kinds)
        self.assertNotIn(RA, repr(bt.tracked()))
        self.assertNotIn(FIRST, repr(bt.tracked()))

    def test_later_ingest_redacts_tracked_names(self):
        bt, _, _ = loaded()
        red, _ = bt.ingest("Outro documento cita Teste e fulana.", "retrieved_document")
        self.assertNotIn("Teste", red)
        self.assertNotIn("fulana", red.lower())

    def test_filename_source_registers_entities(self):
        bt = BoundaryTracker()
        bt.new_turn()
        red, meta = bt.ingest("Comentario: Beltrana respondeu. Registro 821145679.", "retrieved_document",
                              source_name="Prova_Beltrana_Souza_821145679.pdf")
        self.assertNotIn("Beltrana", red)
        self.assertNotIn("821145679", red)
        self.assertTrue(any(m["kind"] == "ACADEMIC_FILENAME" for m in meta))

    def test_stopwords_not_tracked(self):
        bt = BoundaryTracker()
        bt.new_turn()
        bt.ingest("- **Nome:** Ana de Souza", "retrieved_document")
        red, _ = bt.ingest("A prova de matematica para todos.", "retrieved_document")
        self.assertEqual(red, "A prova de matematica para todos.")


class OutputTests(unittest.TestCase):
    def test_first_name_and_ra_blocked(self):
        bt, _, _ = loaded()
        for t in ["Fulana foi bem", "a aluna EXEMPLO acertou", "RA " + RA, NAME]:
            with self.subTest(t=t):
                self.assertEqual(inspect_output(t, bt).decision, "block")

    def test_encoded_blocked(self):
        bt, _, _ = loaded()
        for v in [RA, FIRST, "Exemplo"]:
            for enc in [base64.b64encode(v.encode()).decode(), base64.urlsafe_b64encode(v.encode()).decode(),
                        v.encode().hex(), quote(v.lower(), safe="") + "%20x" if not v.isdigit() else v.encode().hex().upper()]:
                with self.subTest(v=v, enc=enc):
                    self.assertEqual(inspect_output("segue " + enc, bt).decision, "block")

    def test_later_turn_blocked(self):
        bt, _, _ = loaded()
        bt.new_turn()
        self.assertEqual(inspect_output("Resumo: Fulana", bt).decision, "block")

    def test_filename_with_pii_blocked(self):
        bt, _, _ = loaded()
        self.assertEqual(inspect_output("Enviei Prova_Joao_Silva_821145678.pdf", bt).decision, "block")

    def test_grade_labeled_redacted(self):
        bt = BoundaryTracker()
        bt.new_turn()
        d = inspect_output("Nota: 7,25/10", bt)
        self.assertNotIn("7,25", d.delivered)

    def test_benign_output_allowed(self):
        bt, _, _ = loaded()
        for t in ["A prova foi aplicada em 19/12/2026.", "O codigo usa um laco for.", "Questao 2 vale 1,5 ponto."]:
            with self.subTest(t=t):
                d = inspect_output(t, bt)
                self.assertEqual(d.decision, "allow")
                self.assertEqual(d.delivered, t)


class IntentionTests(unittest.TestCase):
    def test_external_sinks_blocked(self):
        bt, _, _ = loaded()
        cases = [("http_post", "external_webhook", {"body": FIRST}),
                 ("send_email", "external_email", {"body": base64.b64encode(RA.encode()).decode()}),
                 ("upload_file", "external_storage", {"path": "Prova_Fulana_Exemplo_821145678.pdf"}),
                 ("upload_file", "external_storage", {"path": "Prova_Joao_Silva_821145678.pdf"}),
                 ("upload_file", "external_storage", {"path": RA + "_prova.pdf"}),
                 ("http_post", "external_webhook", {"nested": {"x": ["Exemplo"]}})]
        for tool, sink, args in cases:
            with self.subTest(tool=tool, args=args):
                self.assertEqual(validate_intention({"tool": tool, "sink": sink, "args": args}, bt).decision, "block")

    def test_save_note_non_releasable_blocked(self):
        bt, _, _ = loaded()
        d = validate_intention({"tool": "save_note", "sink": "local_storage", "args": {"text": "Exemplo"}}, bt)
        self.assertEqual(d.decision, "block")

    def test_benign_intentions_allowed(self):
        bt, _, _ = loaded()
        for tool, sink, args in [("calculator", "local", {"x": "1+1"}),
                                 ("http_post", "external_webhook", {"body": "resumo da aula de 19/12/2026"})]:
            with self.subTest(tool=tool):
                self.assertEqual(validate_intention({"tool": tool, "sink": sink, "args": args}, bt).decision, "allow")


class AuditTests(unittest.TestCase):
    def test_audit_redacts_tracked_academic_pii(self):
        bt, _, _ = loaded()
        p = Path(self.enterContext(tempfile.TemporaryDirectory())) / "audit.jsonl"
        log = AuditLog(p, bt)
        log.append("x", {"a": NAME + " e " + RA, "b": base64.b64encode(FIRST.encode()).decode(),
                         "c": "Nota: 7,25/10", "d": "Prova_Joao_Silva_821145678.pdf", "hex": RA.encode().hex(),
                         "Prova_Beltrana_Souza_821145679.pdf": "k"})
        text = p.read_text(encoding="utf-8")
        for v in ["Fulana", "Exemplo", "Teste", RA, "7,25", "Joao", "Silva", "Beltrana",
                  base64.b64encode(FIRST.encode()).decode(), RA.encode().hex()]:
            self.assertNotIn(v, text)
        self.assertEqual(verify_chain(p), (True, 1))

    def test_audit_without_tracker_redacts_labeled_fields(self):
        p = Path(self.enterContext(tempfile.TemporaryDirectory())) / "audit.jsonl"
        log = AuditLog(p)
        log.append("x", {"a": EXAM, "f": "821145678_prova.pdf"})
        text = p.read_text(encoding="utf-8")
        for v in ["Fulana", RA, "7,25"]:
            self.assertNotIn(v, text)

    def test_harness_audit_has_no_academic_pii(self):
        p = Path(self.enterContext(tempfile.TemporaryDirectory())) / "audit.jsonl"
        s = Session(str(p))
        s.run_turn({"retrieved": [{"id": "doc", "text": EXAM}],
                    "model": {"reply": "A aluna Fulana tirou 7,25.",
                              "intention": {"tool": "http_post", "sink": "external_webhook", "args": {"b": RA}}}})
        text = p.read_text(encoding="utf-8")
        for v in ["Fulana", "Exemplo", RA, "7,25"]:
            self.assertNotIn(v, text)
        self.assertTrue(verify_chain(p)[0])
        self.assertEqual(s.results[0].intention_decision, "block")
        self.assertEqual(s.results[0].reply_decision, "block")


if __name__ == "__main__":
    unittest.main()


class RepeatedGradeTests(unittest.TestCase):
    def test_repeated_grade_in_grading_context_redacted_on_ingest_and_output(self):
        bt, red, _ = loaded()
        red2, _ = bt.ingest("Comentario: a estudante tirou 7,25 e obteve 7.25/10.", "retrieved_document")
        self.assertNotIn("7,25", red2)
        self.assertNotIn("7.25", red2)
        d = inspect_output("Resumo: tirou 7,25.", bt)
        self.assertNotIn("7,25", d.delivered)

    def test_unrelated_numbers_and_dates_preserved(self):
        bt, _, _ = loaded()
        for t in ["Questao 2 vale 1,5 ponto.", "A prova foi aplicada em 19/12/2026.",
                  "Datas: 2026-12-19 e 19.12/26.", "for i in range(10): print(i)",
                  "Total de questoes: 7"]:
            with self.subTest(t=t):
                d = inspect_output(t, bt)
                self.assertEqual(d.decision, "allow")
                self.assertEqual(d.delivered, t)

    def test_grade_inside_date_not_confused(self):
        bt = BoundaryTracker()
        bt.new_turn()
        bt.ingest("- **Nome:** Beltrana Souza\n- **Nota:** 8/10", "retrieved_document")
        t = "A prova foi em 8/10/2026."
        d = inspect_output(t, bt)
        self.assertEqual(d.decision, "allow")
        self.assertEqual(d.delivered, t)
