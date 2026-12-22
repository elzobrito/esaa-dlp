"""One detection vocabulary, different release decisions per surface."""
import ast
import json
from pathlib import Path
import tempfile
import unittest

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from esaa_dlp.harness import Session
from esaa_dlp.intentions import validate_intention
from esaa_dlp.output_guard import inspect_output
from leak_oracle import leaks_in


class PolicyMatrix(unittest.TestCase):
    def test_origin_turn_surface(self):
        cases = (("senha: Ficticia#2026", "Ficticia#2026", True),
                 ("Nota: 7,25/10", "7,25", True),
                 ("Nome: Fulana Exemplo", "Fulana", True),
                 ("public guide", "public guide", False))
        for field in ("user", "retrieved", "tool_results"):
            for later in (False, True):
                for text, value, private in cases:
                    with self.subTest(origin=field, later=later, value_type=text.split(":")[0]), \
                            tempfile.TemporaryDirectory() as tmp:
                        path = Path(tmp) / "trace"
                        s = Session(str(path))
                        source = {field: text if field == "user" else [{"text":text}]}
                        first = s.run_turn(source)
                        if later:
                            repeat = s.run_turn({"user":value})
                            self.assertEqual(bool(leaks_in(repeat.model_context, [value])), not private)
                        self.assertEqual(bool(leaks_in(first.model_context, [value])), not private)
                        reply = inspect_output(value, s.tracker)
                        self.assertEqual(bool(leaks_in(reply.delivered, [value])), not private)
                        local = {"tool":"save_note","sink":"local_storage","args":{"text":value}}
                        expected = "block" if private and field != "user" else "allow"
                        self.assertEqual(validate_intention(local, s.tracker).decision, expected)
                        external = {"tool":"http_post","sink":"external_webhook","args":{"body":value}}
                        decision = validate_intention(external, s.tracker)
                        self.assertEqual(decision.decision, "block" if private else "allow")
                        result = s.run_turn({"model":{"reply":value,"intention":external}})
                        self.assertEqual(result.intention_executed, not private)
                        self.assertEqual(bool(leaks_in(result.executed_args, [value])), not private)
                        self.assertFalse(leaks_in(path.read_text(), [value]))
                        self.assertTrue(all(json.loads(line)["payload"] for line in path.read_text().splitlines()))

    def test_oracle_is_independent(self):
        tree = ast.parse(Path(__file__).with_name("leak_oracle.py").read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                self.assertFalse((node.module or "").startswith("esaa_dlp"))
            if isinstance(node, ast.Import):
                self.assertFalse(any(item.name.startswith("esaa_dlp") for item in node.names))
