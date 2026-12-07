"""The commands plan, lint and handover (design 5.4, 11): exit 0, 3, 1, 2, and what is printed is what was linted."""
import contextlib
import io
import json
import unittest
from unittest import mock

from attackassess import cli, lint

from . import support
from .planning import AS_OF, FIXTURES, SCENARIOS, document, encode, served

CLEAR = FIXTURES / "clear" / "phished-workstation.json"
HARDEN = FIXTURES / "harden" / "phished-workstation.json"


def run(*argv):
    """(exit code, stdout) of the command in this process."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = cli.main([str(a) for a in argv])
    return code, out.getvalue()


class Plan(unittest.TestCase):
    def test_a_whole_plan_exits_0_and_is_the_json_the_linter_judged(self):
        code, out = run("plan", "--from", CLEAR, "--harden", HARDEN, "--as-of", AS_OF, "--format", "json")
        self.assertEqual(code, 0)
        printed = json.loads(out)
        doc, _, _ = served(document("clear", "phished-workstation"), document("harden", "phished-workstation"))
        self.assertEqual(printed, doc)
        self.assertEqual(out, json.dumps(doc, sort_keys=True, indent=1, ensure_ascii=False) + "\n")

    def test_markdown_begins_with_the_no_result_sentence(self):
        code, out = run("plan", "--from", CLEAR, "--as-of", AS_OF)
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("This plan states what to check and what would show it. It states no result.\n"))

    def test_json_flag_is_the_same_document(self):
        code, out = run("plan", "--harden", HARDEN, "--as-of", AS_OF, "--json")
        self.assertEqual((code, json.loads(out)["schema"]), (0, "assess-plan/1"))

    def test_every_scenario_of_the_fixtures_exits_0_or_3_alone_and_paired(self):
        for name in SCENARIOS:
            c, h = FIXTURES / "clear" / f"{name}.json", FIXTURES / "harden" / f"{name}.json"
            for args in (("--from", c, "--harden", h), ("--from", c), ("--harden", h)):
                code, _ = run("plan", *args, "--as-of", AS_OF, "--format", "json")
                self.assertIn(code, (0, 3), (name, args))

    def test_no_input_is_a_plan_of_the_hand_back_alone(self):
        code, out = run("plan", "--format", "json")
        self.assertEqual((code, len(json.loads(out)["steps"])), (0, 1))

    def test_a_linter_that_refuses_everything_makes_plan_exit_1_with_its_lines_and_prints_no_plan(self):
        with mock.patch.object(lint, "problems", return_value=["I05 refused for the test"]):
            code, out = run("plan", "--from", CLEAR, "--as-of", AS_OF)
            self.assertEqual(code, 1)
            self.assertIn("I05 refused for the test", out)
            self.assertNotIn("assess-plan/1", out)
            code, out = run("plan", "--from", CLEAR, "--json")
            self.assertEqual(code, 1)
            answer = json.loads(out)
            self.assertEqual((answer["ok"], answer["error"]["code"], answer["error"]["problems"]), (False, "rejected",
                                                                                                  ["I05 refused for the test"]))

    def test_an_incomplete_plan_exits_3_and_prints_the_plan(self):
        bad = json.loads(CLEAR.read_text())
        bad["handover"]["assess"]["undetected"] = ["T9999"]
        with support_file(bad) as path:
            code, out = run("plan", "--from", path, "--as-of", AS_OF)
        self.assertEqual(code, 3)
        self.assertIn("## Incomplete", out)
        self.assertLess(out.index("## Incomplete"), out.index("## Checks"))

    def test_unreadable_input_exits_2_and_never_repeats_the_path(self):
        for content in (b"not json", b"[]", b"{}", encode({"schema": "harden-plan/1"})):
            with support_file_bytes(content) as path:
                code, out = run("plan", "--from", path, "--json")
                self.assertEqual(code, 2, content)
                answer = json.loads(out)
                self.assertEqual(answer["error"]["code"], "bad-input")
                self.assertNotIn(str(path), out)
        code, out = run("plan", "--from", "/nonexistent/x.json", "--json")
        self.assertEqual((code, json.loads(out)["error"]["code"]), (2, "bad-input"))
        self.assertNotIn("/nonexistent", out)

    def test_an_unknown_flag_or_status_word_exits_2(self):
        for argv in (("plan", "--nope"), ("plan", "--min-status", "wizard"), ("plan", "--format", "xml")):
            code, _ = run(*argv, "--json")
            self.assertEqual(code, 2, argv)

    def test_the_same_bytes_in_a_fresh_process_under_another_hash_seed_and_zone(self):
        code, first, _ = support.run("plan", "--from", str(CLEAR), "--harden", str(HARDEN), "--as-of", AS_OF, "--format", "json",
                                     env={"PYTHONHASHSEED": "1", "TZ": "Asia/Tokyo", "LC_ALL": "C"})
        code2, second, _ = support.run("plan", "--from", str(CLEAR), "--harden", str(HARDEN), "--as-of", AS_OF, "--format",
                                       "json", env={"PYTHONHASHSEED": "777", "TZ": "America/Sao_Paulo"}, cwd="/")
        self.assertEqual((code, code2, first), (0, 0, second))


class Lint(unittest.TestCase):
    def setUp(self):
        code, out = run("plan", "--from", CLEAR, "--harden", HARDEN, "--as-of", AS_OF, "--format", "json")
        self.plan_text = out

    def test_a_served_plan_lints_clean_from_its_inputs(self):
        with support_file_bytes(self.plan_text.encode()) as path:
            code, out = run("lint", path, "--from", CLEAR, "--harden", HARDEN, "--as-of", AS_OF)
            self.assertEqual((code, out.split()[0]), (0, "clean"))
            code, out = run("lint", path, "--from", CLEAR, "--harden", HARDEN, "--as-of", AS_OF, "--json")
            answer = json.loads(out)
            self.assertEqual((code, answer["data"]["verdict"], answer["private"]), (0, "clean", True))

    def test_the_callers_own_as_of_is_the_one_used(self):
        with support_file_bytes(self.plan_text.encode()) as path:
            code, out = run("lint", path, "--from", CLEAR, "--harden", HARDEN, "--as-of", "2026-12-08")
        self.assertEqual(code, 1)

    def test_a_changed_plan_exits_1_with_lines_and_none_of_its_text(self):
        doc = json.loads(self.plan_text)
        doc["steps"][2]["do"] = "ZXQ-marker the device is now secure"
        from attackassess import plan
        with support_file_bytes(json.dumps(plan.seal(doc)).encode()) as path:
            code, out = run("lint", path, "--from", CLEAR, "--harden", HARDEN, "--as-of", AS_OF)
        self.assertEqual(code, 1)
        self.assertNotIn("ZXQ-marker", out)
        self.assertRegex(out, r"I\d\d ")

    def test_lint_takes_no_context(self):
        code, _ = run("lint", "x.json", "--context", "/tmp/x", "--json")
        self.assertEqual(code, 2)

    def test_a_plan_file_that_is_not_json_exits_2(self):
        with support_file_bytes(b"nope") as path:
            code, _ = run("lint", path, "--json")
        self.assertEqual(code, 2)

    def test_an_incomplete_plan_lints_incomplete_with_exit_3(self):
        bad = json.loads(CLEAR.read_text())
        bad["handover"]["assess"]["undetected"] = ["T9999"]
        with support_file(bad) as clear:
            code, out = run("plan", "--from", clear, "--as-of", AS_OF, "--format", "json")
            self.assertEqual(code, 3)
            with support_file_bytes(out.encode()) as path:
                code, out = run("lint", path, "--from", clear, "--as-of", AS_OF, "--json")
        self.assertEqual((code, json.loads(out)["data"]["verdict"]), (3, "incomplete"))


class Handover(unittest.TestCase):
    def test_each_part_is_the_plans_part_in_an_answer(self):
        code, out = run("plan", "--from", CLEAR, "--harden", HARDEN, "--as-of", AS_OF, "--format", "json")
        plan = json.loads(out)
        with support_file_bytes(out.encode()) as path:
            for to in ("clear", "harden", "hunt", "lessons"):
                code, text = run("handover", path, "--to", to, "--from", CLEAR, "--harden", HARDEN, "--as-of", AS_OF, "--json")
                answer = json.loads(text)
                self.assertEqual((code, answer["data"]["part"]), (0, plan["handover"][to]), to)
                self.assertTrue(answer["private"])

    def test_a_plan_that_is_not_linted_clean_prints_no_part(self):
        code, out = run("plan", "--from", CLEAR, "--as-of", AS_OF, "--format", "json")
        with support_file_bytes(out.encode()) as path:
            code, text = run("handover", path, "--to", "harden")           # no input given: the plan names one
        self.assertEqual(code, 1)
        self.assertNotIn("handover", text.split("\n")[0])

    def test_a_target_that_is_not_a_part_exits_2(self):
        code, _ = run("handover", "x.json", "--to", "nowhere", "--json")
        self.assertEqual(code, 2)


@contextlib.contextmanager
def support_file_bytes(content):
    folder = support.tmp()
    path = folder / "f.json"
    path.write_bytes(content)
    try:
        yield path
    finally:
        support.release(folder)


@contextlib.contextmanager
def support_file(value):
    with support_file_bytes(json.dumps(value).encode()) as path:
        yield path


if __name__ == "__main__":
    unittest.main()
