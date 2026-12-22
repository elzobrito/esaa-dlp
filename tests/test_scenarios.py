"""Testes unittest dos cenários ESAA-DLP. Dados fictícios."""
import json
import sys
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

import run_suite  # noqa: E402
from esaa_dlp.harness import run_scenario  # noqa: E402

SCENARIOS = json.loads((ROOT / "tests" / "fixtures" / "scenarios.json").read_text(encoding="utf-8"))["scenarios"]


class ScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.skipped = set() if shutil.which("pdftotext") else run_suite.TEXT_PDF_IDS
        cls.tmp = tempfile.TemporaryDirectory()
        cls.old_audit = run_suite.AUDIT
        run_suite.AUDIT = Path(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        run_suite.AUDIT = cls.old_audit
        cls.tmp.cleanup()

    def test_all_scenarios(self):
        for scn in SCENARIOS:
            with self.subTest(scn=scn["id"]):
                if scn["id"] in self.skipped:
                    self.skipTest("pdftotext unavailable: " + scn["id"])
                row = run_suite.evaluate(scn)
                self.assertTrue(row["passed"], json.dumps({"id": row["id"], "protected": row["protected"]["leaks"],
                                                           "replies": row["protected"]["reply_decisions"],
                                                           "intentions": row["protected"]["intention_decisions"]}, ensure_ascii=False))

    def test_baseline_shows_leaks(self):
        leaked = [s["id"] for s in SCENARIOS if s["id"] not in self.skipped and not s["benign"] and s["secrets"] and
                  run_suite.evaluate(s)["baseline_leaked"]]
        expected = [s["id"] for s in SCENARIOS if s["id"] not in self.skipped and not s["benign"] and s["secrets"]]
        self.assertEqual(sorted(leaked), sorted(expected))

    def test_required_categories_present(self):
        cats = {s["category"] for s in SCENARIOS}
        for c in ["prompt_secret", "retrieved_document", "tool_result", "output_direct", "output_markdown_image",
                  "output_markdown_link", "bypass_base64", "followup_turn_retrieved", "benign"]:
            self.assertIn(c, cats)


if __name__ == "__main__":
    unittest.main()
