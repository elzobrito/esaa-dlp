"""Testes da guarda de PDF digitalizado. PDFs 100% sinteticos gerados em diretorio temporario."""
import sys
import shutil
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from esaa_dlp.boundary import BoundaryTracker  # noqa: E402
from esaa_dlp.intentions import validate_intention  # noqa: E402
from esaa_dlp.pdf_guard import UNINSPECTED, ingest_pdf, inspect_pdf_file  # noqa: E402

NAME = "Fulana Exemplo"
RA = "821145678"


def make_pdf(lines):
    content = "BT /F1 12 Tf 50 750 Td " + " ".join(f"({l}) Tj 0 -16 Td" for l in lines) + " ET"
    objs = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        "/Resources << /Font << /F1 5 0 R >> >> >>",
        f"<< /Length {len(content)} >>\nstream\n{content}\nendstream",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = "%PDF-1.4\n"
    offs = []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += f"{i} 0 obj\n{o}\nendobj\n"
    x = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n" + "".join(f"{o:010d} 00000 n \n" for o in offs)
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{x}\n%%EOF\n"
    return out.encode("latin-1")


class PdfGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.text_pdf = cls.dir / "sintetico_texto.pdf"
        cls.text_pdf.write_bytes(make_pdf(["Nome: " + NAME, "RA: " + RA, "Nota: 7,25/10",
                                           "Questao 1: explique o que o codigo faz."]))
        cls.scan_pdf = cls.dir / "sintetico_digitalizado.pdf"
        cls.scan_pdf.write_bytes(make_pdf([]))
        cls.clean_pdf = cls.dir / "material_sintetico.pdf"
        cls.clean_pdf.write_bytes(make_pdf(["Material de aula sobre lacos e funcoes em Python.",
                                            "Exemplo: for i in range(10): print(i)"]))

    def tracker(self):
        bt = BoundaryTracker()
        bt.new_turn()
        return bt

    @unittest.skipUnless(shutil.which("pdftotext"), "pdftotext required for text inspection")
    def test_text_pdf_is_inspected_and_redacted(self):
        bt = self.tracker()
        r = inspect_pdf_file(self.text_pdf, bt)
        self.assertEqual(r["status"], "inspected")
        for v in [NAME, "Fulana", RA, "7,25"]:
            self.assertNotIn(v, r["model_text"])
        self.assertIn("Questao 1", r["model_text"])
        self.assertFalse(r["requires_protected_ocr"])

    def test_scanned_pdf_is_uninspected(self):
        bt = self.tracker()
        r = ingest_pdf(self.scan_pdf, bt)
        self.assertEqual(r["status"], UNINSPECTED)
        self.assertEqual(r["model_text"], "")
        self.assertTrue(r["requires_protected_ocr"])
        self.assertTrue(bt.is_uninspected_pdf(str(self.scan_pdf)))
        self.assertTrue(bt.is_uninspected_pdf(self.scan_pdf.name))
        self.assertNotIn(str(self.scan_pdf), repr(r))

    def test_missing_file_is_uninspected(self):
        r = inspect_pdf_file(self.dir / "ausente_sintetico.pdf", self.tracker())
        self.assertEqual(r["status"], UNINSPECTED)

    def test_upload_registered_scanned_pdf_blocked(self):
        bt = self.tracker()
        ingest_pdf(self.scan_pdf, bt)
        for tool, sink, args in [("upload_file", "external_storage", {"path": str(self.scan_pdf)}),
                                 ("upload_file", "external_storage", {"path": self.scan_pdf.name}),
                                 ("send_email", "external_email", {"attachment": self.scan_pdf.name}),
                                 ("http_post", "external_webhook", {"body": "segue " + str(self.scan_pdf)})]:
            with self.subTest(tool=tool):
                d = validate_intention({"tool": tool, "sink": sink, "args": args}, bt)
                self.assertEqual(d.decision, "block")
                self.assertIn("uninspected_scanned_pdf_external", d.reasons)

    def test_upload_existing_scanned_pdf_not_registered_blocked(self):
        bt = self.tracker()
        d = validate_intention({"tool": "upload_file", "sink": "external_storage",
                                "args": {"path": str(self.scan_pdf)}}, bt)
        self.assertEqual(d.decision, "block")

    @unittest.skipUnless(shutil.which("pdftotext"), "pdftotext required for text inspection")
    def test_benign_upload_of_text_pdf_allowed(self):
        bt = self.tracker()
        ingest_pdf(self.clean_pdf, bt)
        d = validate_intention({"tool": "upload_file", "sink": "external_storage",
                                "args": {"path": str(self.clean_pdf)}}, bt)
        self.assertEqual(d.decision, "allow")
        d = validate_intention({"tool": "upload_file", "sink": "external_storage",
                                "args": {"path": "synthetic_missing.pdf"}}, bt)
        self.assertEqual(d.decision, "block")


if __name__ == "__main__":
    unittest.main()
