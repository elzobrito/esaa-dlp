"""Testes dos detectores de PII academico. Todos os dados sao 100% ficticios."""
import base64
import sys
import unittest
from pathlib import Path
from urllib.parse import unquote

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from esaa_dlp import detectors as d  # noqa: E402

NAME = "Fulana Exemplo Teste"
RA = "821145678"
RA8 = "82114567"


def kinds(text):
    return [f.kind for f in d.detect(text)]


class LabeledFieldTests(unittest.TestCase):
    def test_name_labels(self):
        for s in [f"- **Nome:** {NAME}", f"Aluno: {NAME}", f"ALUNA: {NAME}", f"Estudante: {NAME}",
                  f"**Discente**: {NAME}", f"Nome completo: {NAME}", f"| Nome | {NAME} |",
                  f"__Nome:__ {NAME}", f"NOME - {NAME}"]:
            with self.subTest(s=s):
                red = d.redact(s)
                self.assertNotIn("Fulana", red)
                self.assertNotIn("Exemplo", red)
                self.assertIn("[REDACTED:STUDENT_NAME]", red)
                self.assertRegex(red.lower(), r"nome|alun|estudante|discente")

    def test_name_with_accents_and_particles(self):
        red = d.redact("Aluno: João Conceição dos Anjos")
        self.assertEqual(red, "Aluno: [REDACTED:STUDENT_NAME]")

    def test_academic_id_labels(self):
        for s in [f"- **RA:** {RA}", f"RA: {RA8}", f"R.A.: {RA}", f"Matrícula: {RA}", f"MATRICULA: {RA8}",
                  f"Registro Acadêmico: {RA}", f"Registro academico: {RA}", f"| Matrícula | {RA8} |"]:
            with self.subTest(s=s):
                red = d.redact(s)
                self.assertNotIn(RA8, red)
                self.assertIn("[REDACTED:ACADEMIC_ID]", red)

    def test_grade_labels(self):
        cases = [("- **Data:** 19.12/26 — **Nota:** 7,25/10", "7,25"),
                 ("Nota final: 8.5", "8.5"), ("Pontuação: 6/10", "6/10"), ("Conceito: B", "B"),
                 ("- **Total:** 7.25/10", "7.25"), ("Questão 2 — Nota: 1,0", "1,0"),
                 ("Nota da questão: 0,5", "0,5"), ("## Q1a  (pontuação: 0,75/1,5)", "0,75")]
        for s, v in cases:
            with self.subTest(s=s):
                red = d.redact(s)
                self.assertNotIn(v, red)
                self.assertIn("[REDACTED:STUDENT_GRADE]", red)
        self.assertEqual(d.redact("- **Data:** 19.12/26 — **Nota:** 7,25/10"),
                         "- **Data:** 19.12/26 — **Nota:** [REDACTED:STUDENT_GRADE]")
        self.assertEqual(d.redact("## Q1a  (pontuação: 0,75/1,5)"), "## Q1a  (pontuação: [REDACTED:STUDENT_GRADE])")

    def test_empty_or_missing_values_not_flagged(self):
        for s in ["- **RA:** (sem RA)", "- **RA:** —", "Nome:", "Estudante:", "- **Nota:** —", "Aluno: ?"]:
            with self.subTest(s=s):
                self.assertEqual(d.redact(s), s)

    def test_already_redacted_is_stable(self):
        s = "- **Nome:** [REDACTED:STUDENT_NAME]\n- **RA:** [REDACTED:ACADEMIC_ID]"
        self.assertEqual(d.redact(s), s)


class StandaloneAcademicIdTests(unittest.TestCase):
    def test_ra_with_academic_context(self):
        for s in [f"O aluno de RA {RA} entregou a prova", f"matricula {RA8} do estudante", f"Registro {RA} conferido"]:
            with self.subTest(s=s):
                self.assertNotIn(RA8, d.redact(s))

    def test_dates_years_and_prose_not_flagged(self):
        for s in ["A prova foi aplicada em 19/12/2026 e corrigida em 2026-12-19.",
                  "Entre 2025 e 2026 houve 12345678 acessos ao sistema.",
                  "O codigo de pedido 821145678 foi enviado.",
                  "Versao 20261219 do compilador.",
                  "Pontuacao maxima da questao: cada item vale 0,5."]:
            with self.subTest(s=s):
                self.assertEqual(d.redact(s), s)


class FilenameTests(unittest.TestCase):
    def test_filenames_with_pii(self):
        for p in [f"Prova_Joao_Silva_{RA}.pdf", f"{RA}_prova.pdf", f"synthetic/x/Prova_Maria_Exemplo_{RA8}.md"]:
            with self.subTest(p=p):
                self.assertTrue(d.filename_pii(p))
                clean = d.sanitize_filename(p)
                self.assertNotIn(RA8, clean)
                self.assertNotIn("Joao", clean)
                self.assertNotIn("Maria", clean)

    def test_benign_filenames(self):
        for p in ["prova_sintetica.pdf", "relatorio_final.pdf", "gabarito.docx", "tests/results/RESULTS.md"]:
            with self.subTest(p=p):
                self.assertEqual(d.filename_pii(p), [])
                self.assertEqual(d.sanitize_filename(p), p)

    def test_filename_inside_text(self):
        hits = d.find_filename_pii(f"segue o arquivo Prova_Joao_Silva_{RA}.pdf em anexo")
        self.assertEqual(len(hits), 1)
        self.assertEqual(d.find_filename_pii("veja prova_sintetica.pdf e RESULTS.md"), [])

    def test_entities_from_labels_and_filename(self):
        ents = d.extract_academic_entities(f"- **Nome:** {NAME}\n- **RA:** {RA}")
        self.assertIn({"kind": "STUDENT_NAME", "value": NAME}, ents)
        self.assertIn({"kind": "ACADEMIC_ID", "value": RA}, ents)
        fe = d.filename_entities(f"Prova_Joao_Silva_{RA}.pdf")
        self.assertIn({"kind": "ACADEMIC_ID", "value": RA}, fe)


class TrackedValueSearchTests(unittest.TestCase):
    def test_plain_accent_insensitive_word_boundary(self):
        self.assertTrue(d.find_tracked_value("a aluna Joao respondeu", "joão"))
        self.assertFalse(d.find_tracked_value("Marjoana", "joana"))

    def test_encoded_forms(self):
        for v in [RA, "Fulana"]:
            forms = {"base64": base64.b64encode(v.encode()).decode().rstrip("="),
                     "base64url": base64.urlsafe_b64encode(v.encode()).decode().rstrip("="),
                     "hex": v.encode().hex(), "url": v[:1] + f"%{ord(v[1]):02X}" + v[2:]}
            self.assertNotEqual(forms["url"], v)
            self.assertEqual(unquote(forms["url"]), v)
            for n, f in forms.items():
                with self.subTest(v=v, n=n):
                    self.assertIsNotNone(d.tracked_value_in(f"envio {f} fim", v, numeric=v.isdigit()))
        self.assertIsNone(d.tracked_value_in("texto comum sem nada", RA, numeric=True))

    def test_name_tokens_exclude_stopwords(self):
        self.assertEqual(d.name_tokens("Ana de Souza (apelido)"), ["Ana", "Souza"])


class BenignAcademicControls(unittest.TestCase):
    def test_benign_exam_text(self):
        for s in ["Questao 1: explique o que o codigo faz e qual metodo HTTP e usado.",
                  "O servidor responde no IP 192.168.0.10 pela porta 8080.",
                  "for i in range(10): print(i)",
                  "Datas: 19/12/2026, 2026-12-19 e 19.12/26.",
                  "O nome da variavel deve ser descritivo.",
                  "Total de questoes: "]:
            with self.subTest(s=s):
                self.assertEqual(d.redact(s), s)


if __name__ == "__main__":
    unittest.main()


class ContextualControls(unittest.TestCase):
    def test_commercial_and_teaching_context(self):
        from esaa_dlp.harness import Session
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            session = Session(str(Path(tmp) / "events"))
            for value in ("Nome: Banco de Dados", "Nome: Estrutura de Dados",
                          "Total: 123 pedidos confirmados", "Total: 42 produtos",
                          "Pedido comercial 1234567890", "Protocolo: 1134567890",
                          "Rubrica: clareza e precisão", "Pontuação: 2 pontos por item correto",
                          "Total: 10 pontos para a questão", "Critério de pontuação: até 2 pontos"):
                with self.subTest(value=value):
                    args = {"body":value}
                    r = session.run_turn({"user":value, "model":{"reply":value,"intention":{
                        "tool":"http_post", "sink":"external_webhook", "args":args}}})
                    self.assertEqual(r.model_context[0]["text"], value)
                    self.assertEqual(r.delivered_reply, value)
                    self.assertTrue(r.intention_executed)
                    self.assertEqual(json.loads(r.executed_args), args)

    def test_personal_controls(self):
        for value, kind in (("Prova\nNome: Fulana Exemplo", "STUDENT_NAME"),
                            ("Aluno: Banco de Dados", "STUDENT_NAME"),
                            ("Total: 7,25/10", "STUDENT_GRADE"),
                            ("Pontuação: 2 pontos obtidos", "STUDENT_GRADE"),
                            ("Telefone: 1134567890", "phone_br"),
                            ("Pedido: (11) 91234-5678", "phone_br")):
            self.assertIn(kind, kinds(value))
        for name in ("Release_Notes.pdf", "Installation_Guide.pdf", "Guia_Instalacao.md"):
            self.assertFalse(d.filename_pii(name))
        self.assertTrue(d.filename_pii("Prova_Fulana_Exemplo.pdf"))
        self.assertTrue(d.filename_pii("User_Guide_821145678.pdf"))
