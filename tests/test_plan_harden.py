"""The plan of HARDEN's side (design 3, 5.5): a state check for each measure, an owner check for each temporary one."""
import copy
import json
import unittest

from attackassess import intake
from attackassess.model import STOP

from .planning import AS_OF, LIBRARY, RULES, built, document, served

CLEAR, HARDEN = document("clear", "phished-workstation"), document("harden", "phished-workstation")


def step(doc, sid):
    return next(s for s in doc["steps"] if s["id"] == sid)


class Measures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = built(CLEAR, HARDEN)
        cls.measures = {s["item"][6:]: s for s in cls.doc["steps"] if s["item"] and s["item"].startswith("state:M")}

    def test_a_state_check_for_each_of_the_13_measures_not_before_its_final_verification(self):
        self.assertEqual(len(self.measures), 13)
        for number, s in self.measures.items():
            self.assertEqual(s["id"], f"state:{number}@plan")
            self.assertEqual(s["not_before"], {"library": "harden", "step": f"verify-rollout@{number}",
                                               "plan_sha256": self.doc["input"]["harden"]["sha256"]})
            self.assertIn("prior-step", {e["id"] for e in s["evidence"] if e["required"]})

    def test_the_scope_is_the_measures_where_and_the_cadence_is_90_days(self):
        by = {m["mitigation"]: m["where"] for m in HARDEN["measures"]}
        for number, s in self.measures.items():
            # a name the screen would withhold (a `.exe`) is in its x- form (design 1.3)
            shown = sorted(w if not LIBRARY.screen.classes(w) else intake._x(w) for w in by[number])
            self.assertEqual(s["scope"], {"environment": "as-agreed", "entities": shown, "cut": 0})
            self.assertEqual(s["cadence"]["days"], 90)
            self.assertEqual(s["approver"], next(x["approver"] for x in HARDEN["steps"]
                                                  if x["id"] == f"verify-rollout@{number}"))

    def test_severity_high_halves_the_cadence_and_only_adds(self):
        clear = copy.deepcopy(CLEAR)
        clear["declaration"] = {"severity": "HIGH"}
        high = built(clear, HARDEN)
        self.assertEqual({s["cadence"]["days"] for s in high["steps"] if s["cadence"]}, {45})
        self.assertEqual(len(high["steps"]), len(self.doc["steps"]))
        self.assertEqual(high["input"]["severity"], "HIGH")
        self.assertEqual(built(None, HARDEN)["input"]["severity"], "LOW")

    def test_each_temporary_measure_has_a_check_with_the_rows_due_date_and_owner(self):
        temps = [s for s in self.doc["steps"] if s["item"] == "sustain:temporary"]
        self.assertEqual(len(temps), 6)
        rows = {f"{n['action']}@{n['target']}": n for n in HARDEN["normalize"]}
        for s in temps:
            row = rows[s["id"].split("@", 1)[1]]
            self.assertEqual((s["due"], s["approver"], s["scope"]["entities"]), (row["due"], row["owner"], [row["target"]]))
            self.assertEqual(s["subject"], f"{row['action']}@{row['target']}")

    def test_a_row_with_no_date_or_a_date_that_is_none_is_due_at_once(self):
        harden = copy.deepcopy(HARDEN)
        harden["normalize"][0]["due"] = "2026-02-30"
        harden["normalize"][1]["due"] = "9999-12-31"
        harden["normalize"][2]["owner"] = "wizard"
        doc = built(None, harden)
        temps = {s["subject"]: s for s in doc["steps"] if s["item"] == "sustain:temporary"}
        first, second, third = (harden["normalize"][i] for i in range(3))
        self.assertIsNone(temps[f"{first['action']}@{first['target']}"]["due"])
        self.assertIsNone(temps[f"{second['action']}@{second['target']}"]["due"])
        owner = temps[f"{third['action']}@{third['target']}"]
        self.assertEqual(owner["approver"], "incident-lead")
        self.assertIn("owner", owner["labels_defaulted"])

    def test_what_harden_did_not_plan_is_listed_with_its_why_and_has_no_step(self):
        rows = [r for r in self.doc["not_assessed"]]
        self.assertEqual(sorted(r["why"] for r in rows), ["only-suspected"] * 4)
        self.assertEqual(sorted(r["subject"] for r in rows), sorted(m["mitigation"] for m in HARDEN["if_confirmed"]))
        for r in rows:
            self.assertFalse([s for s in self.doc["steps"] if s["item"] == f"state:{r['subject']}"])
            claim = next(c for c in self.doc["claims"] if c["id"] == r["claim"])
            self.assertEqual((claim["steps"], claim["not_assessed"], claim["source"]), ([], r["why"], "harden:not-planned"))

    def test_a_measure_whose_scope_was_cut_says_so_and_has_a_row_with_the_count(self):
        harden = copy.deepcopy(HARDEN)
        harden["measures"][0]["where"] = [f"device:h{i:05d}" for i in range(5100)]
        number = harden["measures"][0]["mitigation"]
        doc, verdict, lines = served(None, harden)
        self.assertEqual(verdict, "incomplete", lines)
        s = step(doc, f"state:{number}@plan")
        self.assertEqual((len(s["scope"]["entities"]), s["scope"]["cut"]), (5000, 100))
        self.assertIn(RULES.sentences["scope-cut"], s["unknown"])
        row = next(r for r in doc["incomplete"] if r["target"] == number)
        self.assertEqual((row["lacks"], row["decision"]), (f"entities of {number}: 100 left out", f"decision:unhandled:{number}"))
        self.assertEqual(next(d for d in doc["decisions"] if d["id"] == row["decision"])["default"], STOP)

    def test_a_measure_only_the_assess_row_names_has_a_check_with_no_scope_and_waits(self):
        harden = copy.deepcopy(HARDEN)
        gone = harden["measures"].pop()["mitigation"]
        doc, verdict, lines = served(None, harden)
        self.assertEqual(verdict, "incomplete", lines)
        s = step(doc, f"state:{gone}@plan")
        self.assertEqual(s["scope"]["entities"], [])
        self.assertEqual(next(r for r in doc["incomplete"] if r["target"] == gone)["lacks"], "a scope for the measure")

    def test_a_measure_not_in_the_assess_rows_is_still_checked(self):
        harden = copy.deepcopy(HARDEN)
        harden["handover"]["assess"] = harden["handover"]["assess"][1:]
        doc, verdict, lines = served(None, harden)
        self.assertEqual((verdict, len([s for s in doc["steps"] if (s["item"] or "").startswith("state:M")])), ("clean", 13))

    def test_a_mitigation_the_skeleton_does_not_have_is_a_row_with_the_nearest_never_a_substitute(self):
        harden = copy.deepcopy(HARDEN)
        harden["measures"][0]["mitigation"] = "M1O32"
        doc, verdict, lines = served(None, harden)
        self.assertEqual(verdict, "incomplete", lines)
        row = next(r for r in doc["not_assessed"] if r["why"] == "unknown-id")
        self.assertEqual((row["claim"], row["subject"]), (None, "M1O32"))
        self.assertIn("M1032", row["nearest"])
        self.assertFalse([s for s in doc["steps"] if "M1O32" in s["id"]])

    def test_harden_only_has_no_period_and_every_check_precedes_the_hand_back(self):
        doc = built(None, HARDEN)
        self.assertIsNone(doc["period"])
        self.assertFalse([d for d in doc["decisions"] if d["id"] == "decision:close"])
        self.assertFalse([s for s in doc["steps"] if s["item"] == "sustain:exit"])
        hand = doc["steps"][-1]
        self.assertEqual(hand["id"], "hand-back@plan")
        self.assertTrue(hand["after"])


if __name__ == "__main__":
    unittest.main()
