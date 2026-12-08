"""Task 27: `handback.build(plan, fold)` (design 6.2): holds for the libraries that own a subject, never a release, the exit."""
import copy
import importlib
import json
import re
import unittest

from attackassess import contract, standing

from . import support
from .foldplans import CHECKS, H, OTHER, PLAN, by_id, record, write_plan, write_records

HOST = "state:verify-host@device:fs-02"
MEASURE = "state:M1032@plan"
DETECT = "detect:T1003.001@plan"
EXIT = "sustain:exit@plan/c-35bd83d55324"
WATCH = "sustain:watch@device:fs-02"
RESTORE = "restore:claim@device:fs-02/c-b5ec447c26f2"
TEMP = "sustain:temporary@isolate-host@device:fs-02"
SAYS_CLEAR = "the monitoring period is not shown to have met its exit criteria"
SAYS_HARDEN = "treat the measure as not verified: what waits for its final verification stays held; plan again where it failed"
SAYS_TEMP_FAIL = "the temporary measure is not in the state its owner decided"
SAYS_HUNT = "no deployed detection is shown for the technique"
ALONE = re.compile(r"(?<![\w-])pass(?![\w-])")


def need():
    try:
        return importlib.import_module("attackassess.handback")
    except ImportError:
        raise AssertionError("attackassess/handback.py does not exist yet") from None


def build(records, plan=PLAN):
    return need().build(plan, standing.fold(plan, records))


def keys(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from keys(v)
    elif isinstance(value, list):
        for v in value:
            yield from keys(v)


def holds_of(doc):
    return {(h["library"], h["step"]): h for h in doc["holds"]}


class Document(unittest.TestCase):
    def test_the_shape_and_the_seal(self):
        doc = build([record(HOST)])
        self.assertEqual(sorted(doc), ["close", "counts", "holds", "improvements", "library", "plan_sha256", "results",
                                       "schema", "sha256", "version"])
        self.assertEqual((doc["schema"], doc["library"], doc["plan_sha256"]), ("assess-handback/1", "assess", PLAN["sha256"]))
        body = {k: v for k, v in doc.items() if k != "sha256"}
        self.assertEqual(doc["sha256"], contract.sha256(body))
        self.assertEqual(list(doc["counts"]), ["pass-stated", "fail", "unknown", "stale", "not-run"])

    def test_the_results_name_each_deciding_record_by_hash_and_hold_no_note(self):
        one = record(HOST, note="a note that must not reach the hand-back")
        other = record(MEASURE, "fail", note="another private note")
        doc = build([one, other])
        self.assertEqual(sorted(r["step"] for r in doc["results"]), sorted([HOST, MEASURE]))
        row = {r["step"]: r for r in doc["results"]}
        self.assertEqual(row[HOST], {"step": HOST, "result_sha256": contract.sha256(one), "standing": "pass-stated"})
        self.assertNotIn("note", json.dumps(doc))
        self.assertNotIn("must not reach", json.dumps(doc))
        self.assertNotIn("private note", json.dumps(doc))

    def test_no_release_key_anywhere_and_no_word_pass_alone(self):
        for records in ([], [record(c) for c in CHECKS], [record(HOST, "fail"), record(DETECT, "unknown")]):
            doc = build(records)
            self.assertNotIn("release", {str(k).lower() for k in keys(doc)})
            self.assertNotRegex(json.dumps(doc).lower(), r"releas")
            self.assertIsNone(ALONE.search(json.dumps(doc)))

    def test_the_same_input_gives_the_same_bytes(self):
        records = [record(HOST), record(MEASURE, "fail"), record(DETECT, "unknown")]
        self.assertEqual(contract.dumps(build(records)), contract.dumps(build(copy.deepcopy(records))))

    def test_it_changes_nothing_it_is_given(self):
        plan, records = copy.deepcopy(PLAN), [record(HOST, "fail")]
        folded = standing.fold(plan, records)
        before = copy.deepcopy((plan, records, folded))
        need().build(plan, folded)
        self.assertEqual(before, (plan, records, folded))


class Holds(unittest.TestCase):
    def test_a_measure_step_that_is_not_pass_stated_holds_harden_with_the_sentence_of_design_6_2(self):
        for records, word in (([record(MEASURE, "fail")], "fail"), ([record(MEASURE, "unknown")], "unknown"),
                              ([record(MEASURE, plan_sha256=OTHER)], "stale"), ([], "not-run")):
            row = holds_of(build(records))[("harden", MEASURE)]
            self.assertEqual(row, {"library": "harden", "subject": "M1032", "step": MEASURE, "standing": word,
                                   "says": SAYS_HARDEN})

    def test_a_clear_claim_a_watch_and_an_exit_check_hold_clear(self):
        for step_id in (HOST, RESTORE, WATCH, EXIT):
            for records, word in (([record(step_id, "fail")], "fail"), ([], "not-run"), ([record(step_id, scope="part")], "unknown")):
                row = holds_of(build(records))[("clear", step_id)]
                self.assertEqual((row["standing"], row["says"]), (word, SAYS_CLEAR))
                self.assertEqual(row["subject"], step_id)

    def test_a_detect_step_holds_hunt(self):
        row = holds_of(build([record(DETECT, "fail")]))[("hunt", DETECT)]
        self.assertEqual(row, {"library": "hunt", "subject": "T1003.001", "step": DETECT, "standing": "fail", "says": SAYS_HUNT})

    def test_a_temporary_measure_that_fails_holds_harden_with_its_own_sentence(self):
        row = holds_of(build([record(TEMP, "fail")]))[("harden", TEMP)]
        self.assertEqual((row["says"], row["standing"]), (SAYS_TEMP_FAIL, "fail"))
        open_row = holds_of(build([]))[("harden", TEMP)]
        self.assertEqual(open_row["standing"], "not-run")
        self.assertTrue(open_row["says"] and open_row["says"] != SAYS_TEMP_FAIL)

    def test_pass_stated_gives_no_row_and_no_release(self):
        doc = build([record(c) for c in CHECKS])
        self.assertEqual(doc["holds"], [])
        self.assertEqual(doc["improvements"], [])
        for step_id in CHECKS:
            self.assertNotIn(step_id, json.dumps(doc["holds"]))

    def test_one_row_for_each_check_that_is_not_pass_stated_and_the_rows_are_in_the_plans_order(self):
        doc = build([record(HOST), record(MEASURE, "fail")])
        steps = [h["step"] for h in doc["holds"]]
        self.assertEqual(steps, [c for c in CHECKS if c != HOST])
        self.assertEqual(len(steps), len(set(steps)))
        self.assertEqual({h["standing"] for h in doc["holds"]}, {"fail", "not-run"})

    def test_a_standing_that_is_no_word_of_the_five_is_taken_as_unknown(self):
        doc = need().build(PLAN, {"steps": {c: {"standing": "passed", "result_sha256": None, "why": ""} for c in CHECKS},
                                  "counts": {"pass-stated": 99, "fail": 0, "unknown": 0, "stale": 0, "not-run": 0}})
        self.assertEqual(doc["counts"]["pass-stated"], 0)
        self.assertEqual(doc["counts"]["unknown"], len(CHECKS))
        self.assertEqual(len(doc["holds"]), len(CHECKS))

    def test_a_check_the_fold_does_not_hold_is_not_run(self):
        doc = need().build(PLAN, {"steps": {}, "counts": {"pass-stated": len(CHECKS), "fail": 0, "unknown": 0, "stale": 0, "not-run": 0}})
        self.assertEqual(doc["counts"]["not-run"], len(CHECKS))
        self.assertEqual(doc["counts"]["pass-stated"], 0)

    def test_the_counts_are_counted_again_from_the_standings(self):
        doc = build([record(HOST), record(MEASURE, "fail"), record(RESTORE, "unknown")])
        self.assertEqual(doc["counts"], {"pass-stated": 1, "fail": 1, "unknown": 1, "stale": 0, "not-run": len(CHECKS) - 3})


class Improvements(unittest.TestCase):
    def test_one_for_each_fail_with_the_owner_and_the_kind(self):
        doc = build([record(MEASURE, "fail"), record(DETECT, "fail"), record(HOST, "fail"), record(TEMP, "fail"),
                     record(WATCH, "unknown")])
        rows = {r["step"]: r for r in doc["improvements"]}
        self.assertEqual(sorted(rows), sorted([MEASURE, DETECT, HOST, TEMP]))
        self.assertEqual(rows[MEASURE], {"library": "harden", "kind": "control-gap", "subject": "M1032", "step": MEASURE,
                                         "phase": "assess"})
        self.assertEqual((rows[DETECT]["library"], rows[DETECT]["kind"], rows[DETECT]["subject"]), ("hunt", "detection-gap", "T1003.001"))
        self.assertEqual((rows[HOST]["library"], rows[HOST]["kind"]), ("clear", "plan-defect"))
        self.assertEqual((rows[TEMP]["library"], rows[TEMP]["kind"]), ("harden", "control-gap"))
        self.assertEqual(len(doc["improvements"]), 4)


class Close(unittest.TestCase):
    def test_open_counts_every_check_that_is_not_pass_stated(self):
        self.assertEqual(build([])["close"]["open"], len(CHECKS))
        self.assertEqual(build([record(c) for c in CHECKS])["close"]["open"], 0)
        doc = build([record(HOST), record(MEASURE, "fail"), record(RESTORE, "unknown"), record(WATCH, plan_sha256=OTHER)])
        self.assertEqual(doc["close"]["open"], len(CHECKS) - 1)
        self.assertEqual(doc["close"]["decision"], "decision:close")
        self.assertTrue(doc["close"]["says"])

    def test_the_close_says_something_different_when_nothing_is_open(self):
        shut = build([record(c) for c in CHECKS])["close"]["says"]
        self.assertNotEqual(shut, build([])["close"]["says"])
        self.assertIn("person", shut)

    def test_a_plan_with_no_check_is_not_closed_by_it(self):
        bare = {"schema": "assess-plan/1", "sha256": H, "steps": []}
        doc = need().build(bare, standing.fold(bare, []))
        self.assertEqual(doc["close"]["open"], 0)
        self.assertTrue(need().is_open(doc))


class Command(unittest.TestCase):
    def go(self, records, *extra):
        with support.scratch() as work:
            plan = write_plan(work)
            files = write_records(work, records)
            return support.run("handback", plan, *files, *extra)

    def test_exit_3_while_anything_is_open_or_failed_and_0_only_when_every_check_is_pass_stated(self):
        code, out, err = self.go([record(c) for c in CHECKS])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out)["close"]["open"], 0)
        for records in ([], [record(c) for c in CHECKS[1:]], [record(c) for c in CHECKS[:-1]] + [record(CHECKS[-1], "fail")],
                        [record(c) for c in CHECKS[:-1]] + [record(CHECKS[-1], scope="part")],
                        [record(c) for c in CHECKS[:-1]] + [record(CHECKS[-1], plan_sha256=OTHER)]):
            code, out, _ = self.go(records)
            self.assertEqual(code, 3)
            self.assertGreater(json.loads(out)["close"]["open"], 0)

    def test_the_output_is_the_document_and_is_the_same_twice_and_with_json(self):
        records = [record(HOST), record(MEASURE, "fail")]
        a, b, c = self.go(records), self.go(records), self.go(records, "--json")
        self.assertEqual(a, b)
        self.assertEqual(a, c)
        doc = json.loads(a[1])
        self.assertEqual(doc["schema"], "assess-handback/1")
        self.assertEqual(doc["sha256"], contract.sha256({k: v for k, v in doc.items() if k != "sha256"}))

    def test_a_file_that_cannot_be_read_refuses(self):
        with support.scratch() as work:
            plan = write_plan(work)
            with open(f"{work}/x.toml", "w") as handle:
                handle.write("= =")
            code, out, err = support.run("handback", plan, f"{work}/x.toml", "--json")
        self.assertEqual(code, 2)
        self.assertIs(json.loads(out)["ok"], False)
        self.assertNotIn(work, out + err)


if __name__ == "__main__":
    unittest.main()
