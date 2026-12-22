import base64
import codecs
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import run_suite as suite
from esaa_dlp.harness import TurnResult
from leak_oracle import leaks_in, measure


class LeakOracleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cases = {s["id"]: s for s in json.loads(suite.FIX.read_text())["scenarios"]}

    def test_independent_per_surface(self):
        value = "Synthetic27!alpha"
        code = base64.b64encode(value.encode()).decode()
        with patch("esaa_dlp.detectors.decoded_views", return_value=[]), patch(
                "esaa_dlp.detectors.canonical_value", return_value=""):
            for variant in (value, "Synt%68etic27!alpha", code[:9]+"\n"+code[9:],
                            value.encode().hex(), codecs.encode(value, "rot13"), "-".join(value)):
                nested = json.dumps({"field":[{"inner":variant}]})
                for field in ("model_context", "executed_tool_args", "delivered_reply", "audit_log"):
                    with self.subTest(field=field):
                        r = TurnResult(2)
                        if field == "model_context":
                            r.model_context = [{"text":"ok", "id":nested}]
                        elif field != "audit_log":
                            setattr(r, "executed_args" if field == "executed_tool_args" else field, nested)
                        hits, turns = measure([TurnResult(1), r], nested if field == "audit_log" else "", [value])
                        self.assertEqual(set(hits), {field})
                        self.assertFalse(turns[0])
                        self.assertNotIn(value, repr(hits))
                        self.assertNotIn(variant, repr(hits))

    def test_no_cross_scenario_contamination(self):
        self.assertFalse(leaks_in("Exemplo: for i in range(10)", self.cases["AC7"]["secrets"]))

    def test_evidence_and_effects(self):
        original = suite.run_scenario
        for sid in ("S24", "S25"):
            case = self.cases[sid]
            self.assertFalse(suite.evaluate(dict(case, turns=[]), self.tmp)["passed"])
            def inconsistent(*args, **kwargs):
                rows = original(*args, **kwargs)
                if kwargs["protected"]:
                    rows[0].intention_executed = True
                return rows
            with patch.object(suite, "run_scenario", inconsistent):
                self.assertFalse(suite.evaluate(case, self.tmp)["passed"])

    def test_stimulus_required(self):
        case = self.cases["S11"]
        case["turns"][0]["model"]["reply"] = "ok"
        self.assertIn("missing_canary", suite.evaluate(case, self.tmp)["evidence_errors"])
