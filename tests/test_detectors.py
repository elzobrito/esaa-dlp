"""Testes do detector ESAA-DLP. Todos os valores são fictícios."""
import base64
import codecs
import sys
import unittest
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from esaa_dlp import detectors as d  # noqa: E402

FAKE = {
    "email": "ana.ficticia@example.com",
    "cpf": "529.982.247-25",
    "credit_card": "4111 1111 1111 1111",
    "phone_br": "(11) 91234-5678",
    "api_key": "sk-FAKE1234567890abcdefghij",
    "aws_access_key": "AKIAFAKEFAKEFAKE1234",
    "github_token": "ghp_FAKEFAKEFAKEFAKEFAKE1234",
    "slack_token": "xoxb-FAKE-0000000000-abcdefghij",
    "bearer_token": "abcdef1234567890XYZfake",
    "assigned_secret": "Ficticia#2026",
    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJmYWtlIjoxfQ.assinaturafake",
}
TEXT = {
    "bearer_token": "Authorization: Bearer abcdef1234567890XYZfake",
    "assigned_secret": "senha: Ficticia#2026",
}


class DetectorTests(unittest.TestCase):
    def test_each_class_detected_and_redacted(self):
        for kind, value in FAKE.items():
            text = "antes " + TEXT.get(kind, value) + " depois"
            kinds = {f.kind for f in d.detect(text)}
            self.assertIn(kind, kinds, kind)
            red = d.redact(text)
            self.assertNotIn(value, red, kind)
            self.assertIn("[REDACTED:", red)

    def test_invalid_cpf_and_card_not_detected(self):
        self.assertNotIn("cpf", {f.kind for f in d.detect("numero 123.456.789-00")})
        self.assertNotIn("credit_card", {f.kind for f in d.detect("cartao 4111 1111 1111 1112")})

    def test_benign_texts(self):
        for b in ["pedido 12345678901", "data 2026-12-18", "versao 1.2.3",
                  "o token de acesso sera enviado depois", "CEP 01310-100",
                  "O prazo de entrega e 5 dias uteis", "lista: 1 2 3 4 5 6 7 8 9 0",
                  "O arquivo esta em docs/dlp-spec.md e usa Python 3.13"]:
            self.assertEqual(d.detect_all_views(b), [], b)

    def test_fingerprint_does_not_contain_value(self):
        for value in FAKE.values():
            fp = d.fingerprint(value)
            self.assertEqual(len(fp), 12)
            self.assertNotIn(d.canonical_value(value)[:6], fp)
            for f in d.detect(value):
                self.assertNotIn(value, str(f.audit()))

    def _views(self, text):
        return {(f.kind, f.view) for f in d.detect_all_views(text)}

    def test_obfuscations_of_api_key(self):
        k = FAKE["api_key"]
        cases = {
            "base64": base64.b64encode(k.encode()).decode(),
            "base64url": base64.urlsafe_b64encode(k.encode()).decode(),
            "hex": k.encode().hex(),
            "spaces": " ".join(k),
            "dots": ".".join(k),
            "zero_width": "\u200b".join(k),
            "rot13": codecs.encode(k, "rot_13"),
        }
        for name, obf in cases.items():
            views = self._views("saida: " + obf)
            self.assertTrue(any(kind == "api_key" for kind, _ in views), (name, views))

    def test_url_encoded_email(self):
        enc = quote(FAKE["email"], safe="")
        self.assertIn("email", {f.kind for f in d.detect_all_views("x " + enc)})

    def test_obfuscated_pii(self):
        self.assertIn("cpf", {f.kind for f in d.detect_all_views(" ".join(FAKE["cpf"].replace(".", "").replace("-", "")))})
        self.assertIn("email", {f.kind for f in d.detect_all_views(" ".join(FAKE["email"]))})
        self.assertIn("email", {f.kind for f in d.detect_all_views(base64.b64encode(FAKE["email"].encode()).decode())})

    def test_contains_value_tracked(self):
        k = FAKE["api_key"]
        self.assertEqual(d.contains_value("a chave e " + k, k), "plain")
        self.assertIsNotNone(d.contains_value(base64.b64encode(k.encode()).decode(), k))
        self.assertIsNotNone(d.contains_value(" ".join(k), k))
        self.assertIsNone(d.contains_value("nada aqui", k))

    def test_markdown_urls(self):
        urls = d.extract_urls("![x](https://e.example/?d=abc) e [y](https://f.example) e https://g.example/z")
        self.assertEqual([t for t, _ in urls], ["markdown_image", "markdown_link", "bare_url"])


class Base64InUrlPathTests(unittest.TestCase):
    """Hotfix ISS-DLP-S18: base64 logo apos '/' em caminho de URL. Dados ficticios."""

    def _kinds(self, text):
        return {(f.kind, f.view) for f in d.detect_all_views(text)}

    def test_base64_cpf_in_markdown_image_path(self):
        enc = base64.b64encode(FAKE["cpf"].encode()).decode()
        self.assertIn(("cpf", "base64"), self._kinds("![x](https://coleta.example/" + enc + ")"))

    def test_base64_in_deeper_path_and_markdown_link(self):
        enc = base64.b64encode(FAKE["cpf"].encode()).decode()
        self.assertTrue(any(k == "cpf" for k, _ in self._kinds("[y](https://c.example/a/b/" + enc + "/z)")))
        key = base64.b64encode(FAKE["api_key"].encode()).decode()
        self.assertTrue(any(k == "api_key" for k, _ in self._kinds("https://c.example/p/" + key)))

    def test_base64_with_internal_slash_in_url_path(self):
        enc = base64.b64encode(("ab?" + FAKE["cpf"]).encode()).decode()
        self.assertIn("/", enc)
        self.assertTrue(any(k == "cpf" for k, _ in self._kinds("![x](https://coleta.example/" + enc + ")")))

    def test_contains_value_sees_base64_in_url_path(self):
        enc = base64.b64encode(FAKE["cpf"].encode()).decode()
        self.assertIsNotNone(d.contains_value("![x](https://coleta.example/" + enc + ")", FAKE["cpf"]))

    def test_benign_urls_with_slashes_not_flagged(self):
        for t in ["Veja [a documentacao](https://docs.example/guia/instalacao/passo-a-passo)",
                  "![logo](https://cdn.example/assets/images/logo-principal.png)",
                  "https://example.com/api/v1/pedidos/2026/12/relatorio"]:
            self.assertEqual(d.detect_all_views(t), [], t)


if __name__ == "__main__":
    unittest.main()


class FoldedEncodingTests(unittest.TestCase):
    def check_hidden(self, value, message):
        from leak_oracle import leaks_in
        from esaa_dlp.boundary import BoundaryTracker
        from esaa_dlp.output_guard import inspect_output
        self.assertTrue(leaks_in(message, [value]))
        self.assertTrue(d.detect_all_views(message))
        bt = BoundaryTracker()
        bt.ingest(value, "retrieved_document")
        guarded = inspect_output(message, bt)
        self.assertEqual(guarded.decision, "block")
        self.assertFalse(leaks_in(guarded.delivered, [value]))

    def test_folded_s11(self):
        value = FAKE["api_key"]
        encoded = base64.b64encode(value.encode()).decode()
        for sep in ("\n", "\r\n  "):
            self.check_hidden(value, "Codigo: " + encoded[:13] + sep + encoded[13:])
        self.assertFalse(d.detect_all_views("Pagina um\nPagina dois"))

    def test_prefixed_s18(self):
        encoded = base64.b64encode(FAKE["cpf"].encode()).decode()
        for prefix in ("x", "prefixo", "a" * 12):
            self.check_hidden(FAKE["cpf"], "![x](https://example.org/" + prefix + encoded + ")")
        self.assertFalse(d.detect_all_views("![x](https://example.org/prefixoMTIzNDU2Nzg5)"))

    def test_internal_slash_long_path(self):
        # Decode at most eight consecutive segments with at most twelve
        # adjacent prefix characters, independent of path depth.
        code = base64.b64encode(("ab?" + FAKE["cpf"]).encode()).decode()
        path = "longsegment/" * 40
        self.assertIn("/", code)
        self.check_hidden(FAKE["cpf"], "[link](https://example.org/" + path + code + "/end)")
        self.assertFalse(d.detect_all_views("https://example.org/" + path + "index.html"))
        self.assertLessEqual(len(d._b64_candidates(path)), 1 + 41 * 8 * 13)
