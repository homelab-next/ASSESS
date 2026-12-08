"""describe: what ASSESS emits, read by a program that has never seen it. It reads no data folder."""
import json
import re
import unittest

from attackassess import describe, model

from .support import run


class Document(unittest.TestCase):
    def setUp(self):
        self.said = describe.document()

    def test_the_schema_and_the_contract(self):
        self.assertEqual((self.said["schema"], self.said["contract"], self.said["library"]), ("library-describe/1", 1, "assess"))
        from attackassess import __version__
        self.assertEqual(self.said["version"], __version__)

    def test_every_command_names_a_declared_schema_and_has_an_example_and_an_unknown(self):
        for command in self.said["commands"]:
            with self.subTest(command=command["name"]):
                self.assertIn(command["emits"], self.said["schemas"])
                self.assertTrue(command["example"] and command["unknown"])
                self.assertIn(command["name"], command["example"])

    def test_the_vocabulary(self):
        vocab = self.said["vocab"]
        self.assertEqual([(s["word"], s["tier"]) for s in vocab["status"]],
                         [("skeleton", "none"), ("rejected", "none"), ("drafted", "draft"), ("reviewed", "checked"),
                          ("tested", "proven")])
        self.assertEqual([s["word"] for s in vocab["status"]], list(model.STATUSES))
        self.assertEqual(vocab["status_scope"], "platform")
        self.assertEqual([k["word"] for k in vocab["kinds"]], list(model.KINDS))
        self.assertEqual([s["name"] for s in vocab["sections"]], list(model.SECTIONS))
        self.assertEqual(vocab["action_effect"], list(model.EFFECTS))
        self.assertEqual(vocab["reversible"], list(model.REVERSIBLE))
        self.assertEqual(vocab["gates"], list(model.GATES))
        self.assertEqual(vocab["roles"], list(model.ROLES))
        self.assertEqual(vocab["phases"], list(model.PHASES))
        self.assertEqual([e["word"] for e in vocab["evidence"]], list(model.EVIDENCE))
        self.assertEqual([r["word"] for r in vocab["results"]], list(model.RESULTS))
        self.assertEqual([s["word"] for s in vocab["standings"]], list(model.STANDINGS))
        self.assertEqual([p["word"] for p in vocab["proves"]], list(model.PROVES))
        self.assertEqual([w["word"] for w in vocab["why"]], list(model.WHY))
        for key in ("evidence", "results", "standings", "proves", "why", "kinds", "status"):
            self.assertTrue(all(row.get("means") for row in vocab[key]), key)

    def test_the_evidence_words_are_the_designs_block(self):
        from .support import design_block
        block = dict(re.split(r"\s{2,}", line.strip(), maxsplit=1) for line in design_block("evidence"))
        self.assertEqual({e["word"]: e["means"] for e in self.said["vocab"]["evidence"]}, block)

    def test_private_inputs_context_exit_and_limits(self):
        for key in ("private_inputs", "context", "exit", "limits"):
            self.assertIn(key, self.said)
        self.assertEqual(self.said["exit"].keys(), {"0", "1", "2", "3"})
        self.assertEqual(self.said["limits"]["list"], 200)
        self.assertEqual(self.said["context"]["folder"], "assess")
        self.assertIs(self.said["context"]["built"], True)

    def test_the_schemas_and_commands_of_a_later_stage_are_listed_only_when_their_code_exists(self):
        from pathlib import Path
        package = Path(describe.__file__).resolve().parent
        later = {"assess-plan/1": "plan.py", "assess-result/1": "results.py", "assess-handback/1": "handback.py",
                 "clear-plan/1": "intake.py", "harden-plan/1": "intake.py"}
        for schema, module in later.items():
            if not (package / module).is_file():
                self.assertNotIn(schema, self.said["schemas"])
        names = {c["name"] for c in self.said["commands"]}
        for command, module in (("plan", "plan.py"), ("lint", "lint.py"), ("fold", "standing.py"),
                                ("handback", "handback.py"), ("scenarios", "scenarios.py")):
            if not (package / module).is_file():
                self.assertNotIn(command, names)
        self.assertEqual(names, {"describe", "catalogue", "get", "list", "gaps", "hash", "check", "plan", "lint", "handover", "result", "fold", "handback",
                                 "improvement"})

    def test_it_reads_no_data_folder_and_names_nothing_private(self):
        code, out, _ = run("describe", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), self.said)
        code, again, _ = run("describe", "--json", "--data", "/nonexistent/folder")
        self.assertEqual((code, json.loads(again)), (0, self.said))

    def test_it_is_plain_text_without_a_path_or_an_address(self):
        text = json.dumps(self.said)
        self.assertNotRegex(text, r"/home/|/Users/")
        self.assertNotRegex(text, r"\d+\.\d+\.\d+\.\d+")


if __name__ == "__main__":
    unittest.main()
