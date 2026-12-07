"""Serving (design 5.1, 5.5): no plan without the linter's verdict, and what each verdict does."""
import copy
import unittest
from unittest import mock

from attackassess import lint, plan, serve
from attackassess.model import BadInput

from .planning import AS_OF, LIBRARY, RULES, document, encode, handover, raw, seal, served

CLEAR, HARDEN = document("clear", "phished-workstation"), document("harden", "phished-workstation")


class Verdicts(unittest.TestCase):
    def test_a_whole_plan_is_served_clean_with_no_line(self):
        doc, verdict, lines = served(CLEAR, HARDEN)
        self.assertEqual((verdict, lines), ("clean", []))
        self.assertEqual(doc["schema"], "assess-plan/1")

    def test_build_judges_the_plain_plan_against_itself_and_hands_it_the_inputs_and_the_library(self):
        with mock.patch.object(lint, "problems", wraps=lint.problems) as spy:
            served(CLEAR, HARDEN)
        self.assertEqual(spy.call_count, 1)
        args, kwargs = spy.call_args
        self.assertIsNotNone(kwargs["plain"])
        self.assertEqual(kwargs["plain"], args[0])
        self.assertEqual(kwargs["index"], serve.index_of(LIBRARY))
        self.assertEqual(kwargs["rules_sha256"], RULES.sha256)
        self.assertEqual(kwargs["authenticated"], frozenset())
        self.assertIsInstance(args[1], dict)
        self.assertIsInstance(args[2], dict)
        self.assertTrue(set(kwargs["statuses"]) == set(kwargs["items"]))
        self.assertTrue(all("sha256" in v and "effect" in v for v in kwargs["items"].values()))

    def test_a_linter_that_refuses_everything_serves_nothing_and_says_why(self):
        with mock.patch.object(lint, "problems", return_value=["I05 refused for the test"]):
            doc, verdict, lines = served(CLEAR, HARDEN)
        self.assertEqual((doc, verdict, lines), (None, "refused", ["I05 refused for the test"]))

    def test_lines_that_are_all_missing_wait_and_serve_incomplete_with_nothing_taken_out(self):
        clear = copy.deepcopy(CLEAR)
        clear["handover"]["assess"]["claims"].append(5)
        clear["handover"]["assess"]["undetected"] = ["T9999", "T1003.001"]
        doc, verdict, lines = served(clear, HARDEN)
        self.assertEqual(verdict, "incomplete")
        self.assertEqual(len(lines), 2)
        self.assertEqual(sorted(r["target"] for r in doc["incomplete"]), ["T9999", "claims[13]"])
        whole, _, _ = served(CLEAR, HARDEN)
        self.assertTrue({s["id"] for s in whole["steps"]} <= {s["id"] for s in doc["steps"]})
        self.assertTrue({(e["from"], e["to"]) for e in whole["edges"] if e["from"] != "decision:input"}
                        <= {(e["from"], e["to"]) for e in doc["edges"]})
        for r in doc["incomplete"]:
            d = next(d for d in doc["decisions"] if d["id"] == r["decision"])
            self.assertEqual(d["default"], "do not proceed")
            self.assertIn(d["id"], {x["from"] for x in doc["edges"] if x["to"] in ("decision:close", "hand-back@plan")})

    def test_a_missing_that_the_first_plan_left_out_is_added_and_judged_again(self):
        real = plan.build

        def forgetful(handover_, library, rules, **kw):
            from attackassess import intake
            found = handover_.as_dict()
            found["incomplete_rows"] = []
            return real(intake.HandOver(**found), library, rules, **kw)
        clear = copy.deepcopy(CLEAR)
        clear["handover"]["assess"]["undetected"] = ["T9999"]
        with mock.patch.object(plan, "build", side_effect=lambda *a, **k: forgetful(*a, **k)) as built_:
            # the second build is told what is missing and is the one that is served
            calls = []

            def second(handover_, library, rules, **kw):
                calls.append(handover_)
                return real(handover_, library, rules, **kw) if len(calls) > 1 else forgetful(handover_, library, rules, **kw)
            built_.side_effect = second
            doc, verdict, lines = served(clear)
        self.assertEqual(verdict, "incomplete")
        self.assertEqual(len(calls), 2)
        self.assertEqual([r["target"] for r in doc["incomplete"]], ["T9999"])

    def test_one_line_that_is_not_missing_refuses_the_whole_plan(self):
        missing = lint.Missing("I28 a hole")
        missing.target, missing.lacks, missing.waits = "x", "y", "z"
        with mock.patch.object(lint, "problems", return_value=[missing, "I05 broken"]):
            doc, verdict, lines = served(CLEAR)
        self.assertEqual((doc, verdict, lines), (None, "refused", ["I28 a hole", "I05 broken"]))

    def test_an_input_that_cannot_be_read_at_all_raises_bad_input(self):
        for bad in (b"not json", b"[]", b'{"schema":"harden-plan/1"}', b"{}"):
            with self.assertRaises(BadInput):
                serve.build(LIBRARY, bad, None, as_of=AS_OF)

    def test_the_min_status_is_never_below_drafted(self):
        for word in ("skeleton", "rejected", "nonsense", None, 5):
            doc, verdict, _ = served(CLEAR, HARDEN, min_status=word)
            self.assertEqual((verdict, doc["min_status"]), ("clean", "drafted"), word)
        self.assertEqual(served(CLEAR, HARDEN, min_status="reviewed")[0]["min_status"], "reviewed")


class LintPlan(unittest.TestCase):
    def test_a_served_plan_lints_clean_against_its_inputs(self):
        doc, _, _ = served(CLEAR, HARDEN)
        verdict, lines, notes = serve.lint_plan(doc, encode(CLEAR), encode(HARDEN), LIBRARY, as_of=AS_OF)
        self.assertEqual((verdict, lines), ("clean", []))

    def test_the_plain_plan_is_rebuilt_from_the_callers_flags_never_the_plans_own(self):
        doc, _, _ = served(CLEAR, HARDEN)
        self.assertNotEqual(serve.lint_plan(doc, encode(CLEAR), encode(HARDEN), LIBRARY, as_of="2026-12-08")[0], "clean")
        self.assertNotEqual(serve.lint_plan(doc, encode(CLEAR), encode(HARDEN), LIBRARY, as_of=None)[0], "clean")

    def test_a_plan_made_with_a_lower_min_status_is_refused_unless_the_caller_says_so(self):
        doc = plan.seal({**plan.build(handover(CLEAR, HARDEN), LIBRARY, RULES, as_of=AS_OF), "min_status": "skeleton"})
        self.assertEqual(serve.lint_plan(doc, encode(CLEAR), encode(HARDEN), LIBRARY, as_of=AS_OF)[0], "refused")
        # asked for by the caller, the word is read as drafted: still not the plan's word
        self.assertEqual(serve.lint_plan(doc, encode(CLEAR), encode(HARDEN), LIBRARY, as_of=AS_OF, min_status="skeleton")[0],
                         "refused")

    def test_a_plan_changed_in_one_place_is_refused_with_a_line_and_no_text_of_it(self):
        doc, _, _ = served(CLEAR, HARDEN)
        doc = copy.deepcopy(doc)
        doc["steps"][3]["do"] = "ZXQ-marker the device is now secure"
        verdict, lines, _ = serve.lint_plan(plan.seal(doc), encode(CLEAR), encode(HARDEN), LIBRARY, as_of=AS_OF)
        self.assertEqual(verdict, "refused")
        self.assertTrue(lines and all("ZXQ-marker" not in l for l in lines))

    def test_a_plan_that_is_no_plan_is_a_refusal_not_an_exception(self):
        for value in (None, 5, [], {}, {"steps": 5}, "x"):
            verdict, lines, _ = serve.lint_plan(value, None, None, LIBRARY, as_of=AS_OF)
            self.assertEqual(verdict, "refused")
            self.assertTrue(lines)


if __name__ == "__main__":
    unittest.main()
