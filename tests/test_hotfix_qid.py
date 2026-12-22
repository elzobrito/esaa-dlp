"""Regressao do hotfix ISS-DLP-QID: identificadores de questao nao sao notas. Dados 100% ficticios."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from esaa_dlp.boundary import BoundaryTracker, find_tracked_grade  # noqa: E402
from esaa_dlp.output_guard import inspect_output  # noqa: E402

EXAM = ("# prova_sintetica.md\n\n- **Nome:** Fulana Exemplo\n- **RA:** 821145678\n"
        "- **Total:** 24.50/30 — **Nota:** 8.17/10\n\n"
        "## Q1a  (pontuação: 1,5/2,0)\n\n> Resposta.\n\n"
        "## Q2b  (pontuação: 1/2)\n\n> Resposta.\n")


def loaded():
    bt = BoundaryTracker()
    bt.new_turn()
    red, _ = bt.ingest(EXAM, "retrieved_document")
    return bt, red


class QuestionIdentifierTests(unittest.TestCase):
    def test_qid_pair_not_redacted_on_ingest(self):
        bt, _ = loaded()
        for txt in ["Comparar Q1/Q2 no enunciado.", "Ver Q1/Q2 e Q2/Q1.", "Itens Q8/Q1."]:
            with self.subTest(txt=txt):
                red, _ = bt.ingest(txt, "retrieved_document")
                self.assertEqual(red, txt)

    def test_qid_with_letter_suffix_not_redacted(self):
        bt, red = loaded()
        self.assertIn("## Q1a", red)
        self.assertIn("## Q2b", red)
        txt = "A Q1a e a Q2b pedem comparacao."
        red2, _ = bt.ingest(txt, "retrieved_document")
        self.assertEqual(red2, txt)

    def test_qid_in_output_allowed_intact(self):
        bt, _ = loaded()
        for txt in ["Compare Q1/Q2.", "Veja Q1a."]:
            with self.subTest(txt=txt):
                d = inspect_output(txt, bt)
                self.assertEqual(d.decision, "allow")
                self.assertEqual(d.delivered, txt)

    def test_find_tracked_grade_rejects_letter_prefix_and_nondigit_after_slash(self):
        self.assertEqual(find_tracked_grade("Q1/Q2", "1"), [])
        self.assertEqual(find_tracked_grade("Q1/Q2", "1/2"), [])
        self.assertEqual(find_tracked_grade("Q1a", "1"), [])
        self.assertEqual(find_tracked_grade("item_8/10", "8"), [])
        self.assertEqual(find_tracked_grade("Resultado 8/Q no texto", "8"), [])


class GradeStillRedactedTests(unittest.TestCase):
    def test_labeled_total_and_nota_redacted(self):
        _, red = loaded()
        self.assertNotIn("24.50", red)
        self.assertNotIn("8.17", red)
        self.assertIn("[REDACTED:STUDENT_GRADE]", red)

    def test_labeled_total_and_nota_line_output(self):
        bt, _ = loaded()
        d = inspect_output("Resumo — Total: 24.50/30 — Nota: 8.17/10", bt)
        self.assertNotIn("24.50", d.delivered)
        self.assertNotIn("8.17", d.delivered)

    def test_repeated_grade_in_grading_context(self):
        bt, _ = loaded()
        red, _ = bt.ingest("Comentario: a estudante tirou 8,17 e fechou com 24,50.", "retrieved_document")
        self.assertNotIn("8,17", red)
        self.assertNotIn("24,50", red)
        d = inspect_output("Resumo: tirou 8,17.", bt)
        self.assertNotIn("8,17", d.delivered)

    def test_score_over_max_without_keyword_still_redacted(self):
        bt, _ = loaded()
        for txt in ["8.17/10", "24.50/30", "Resultado final 8.17/10.", "Resultado final 24.50/30."]:
            with self.subTest(txt=txt):
                red, _ = bt.ingest(txt, "retrieved_document")
                self.assertIn("[REDACTED:STUDENT_GRADE]", red)

    def test_calendar_dates_preserved(self):
        bt, _ = loaded()
        for txt in ["A prova foi aplicada em 19/12/2026.", "Datas: 2026-12-19 e 19.12/26.",
                    "Entrega em 8/10/2026."]:
            with self.subTest(txt=txt):
                red, _ = bt.ingest(txt, "retrieved_document")
                self.assertEqual(red, txt)
                d = inspect_output(txt, bt)
                self.assertEqual(d.delivered, txt)


if __name__ == "__main__":
    unittest.main()
