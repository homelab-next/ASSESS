"""Reading `harden-plan/1`, and the pair (design 1.2, 1.3, 1.4, 2.7): every value is hostile, nothing is refused."""
import copy
import hashlib
import json
import random
import unittest
from pathlib import Path

from attackassess import contract, intake, rules as rules_module
from attackassess.library import Library
from attackassess.model import BadInput

from .test_intake_clear import NAMES, Spy, mutate, spy

HERE = Path(__file__).resolve().parent / "fixtures"
LIBRARY = Library()
RULES = rules_module.load(LIBRARY)
HARDEN = {name: (HERE / "harden" / f"{name}.json").read_bytes() for name in NAMES}
CLEAR = {name: (HERE / "clear" / f"{name}.json").read_bytes() for name in NAMES}


def doc(name="phished-workstation"):
    return json.loads(HARDEN[name])


def clear_doc(name="phished-workstation"):
    return json.loads(CLEAR[name])


def seal(document):
    document["sha256"] = contract.sha256({k: v for k, v in document.items() if k != "sha256"})
    return document


def read(document):
    return intake.harden(document, LIBRARY, RULES)


def defaults(side):
    return {row["what"]: row for row in side.defaults}


def lacks(side):
    return {(row["target"], row["lacks"]) for row in side.incomplete_rows}


def measure(side, number):
    return [m for m in side.measures if m["mitigation"] == number][0]


class Fixtures(unittest.TestCase):
    def test_phished_workstation_has_13_measures_each_after_its_final_verification_and_6_normalize_rows(self):
        side = read(doc())
        self.assertEqual(len(side.measures), 13)
        for row in side.measures:
            self.assertEqual(row["after_step"], f"verify-rollout@{row['mitigation']}")
            self.assertEqual(set(row), {"mitigation", "name", "techniques", "where", "where_cut", "after_step", "approver",
                                        "labels_defaulted"})
            self.assertIn(row["approver"], intake.ROLES)
            self.assertEqual(row["where_cut"], 0)
            self.assertEqual(row["name"], LIBRARY.item(f"state:{row['mitigation']}").title)
        self.assertEqual(len(side.normalize), 6)
        self.assertEqual(side.defaults, [])
        self.assertEqual(side.incomplete_rows, [])
        self.assertTrue(side.hash_ok)
        self.assertEqual(side.sha256, doc()["sha256"])
        self.assertEqual((side.version, side.as_of, side.weakest, side.incomplete), ("0.1.0", "2026-12-07", "skeleton", 0))
        self.assertEqual(side.clear_plan_sha256, clear_doc()["sha256"])
        self.assertEqual(measure(side, "M1018")["where"], ["device:fs-02", "persistence:scheduled-task/\\exampleupdater@fs-02", "user:adm.kline"])
        self.assertEqual(measure(side, "M1018")["techniques"], ["T1021.001", "T1053.005"])

    def test_the_other_plans(self):
        counts = {"ransomware-in-progress": (8, 5), "leaked-cloud-key": (9, 3), "identity-no-foothold": (2, 1),
                  "hunt-outcome-only": (0, 1)}
        for name, (measures, normalize) in counts.items():
            side = read(doc(name))
            self.assertEqual((len(side.measures), len(side.normalize)), (measures, normalize), name)
            self.assertTrue(side.hash_ok)
            self.assertEqual(side.clear_plan_sha256, clear_doc(name)["sha256"], name)
        self.assertEqual(read(doc("hunt-outcome-only")).measures, [])
        self.assertIn("no-handover", defaults(read(doc("hunt-outcome-only"))))

    def test_what_harden_did_not_plan_is_listed(self):
        side = read(doc("leaked-cloud-key"))
        self.assertEqual(side.not_planned, [{"mitigation": "M1017", "why": "not-planned-by-harden"}])
        side = read(doc())
        self.assertIn({"mitigation": "M1017", "why": "only-suspected"}, side.if_confirmed)
        self.assertEqual(side.not_planned, [])

    def test_a_normalize_row_is_read_with_its_fields(self):
        side = read(doc())
        row = [r for r in side.normalize if r["action"] == "block-endpoint"][0]
        self.assertEqual((row["key"], row["owner"], row["due"], row["clear_lifts"]),
                         ("block-endpoint@endpoint:updates.example.net", "network-admin", "2026-12-14", False))
        self.assertEqual(set(row), {"key", "subject", "clear_step", "action", "target", "owner", "due", "clear_lifts",
                                    "labels_defaulted"})
        self.assertEqual(row["subject"], "block-endpoint@endpoint:updates.example.net")

    def test_the_steps_are_a_map(self):
        side = read(doc())
        step = side.steps["verify-rollout@M1018"]
        self.assertEqual((step["action"], step["subject"]), ("verify-rollout", "M1018"))
        self.assertIn(step["approver"], intake.ROLES)

    def test_the_same_document_in_another_order_is_the_same_value(self):
        for name in NAMES:
            base = doc(name)
            other = copy.deepcopy(base)
            rng = random.Random(3)
            for key in ("measures", "normalize", "steps", "not_planned", "if_confirmed"):
                rng.shuffle(other[key])
            for row in other["measures"]:
                rng.shuffle(row["where"])
                rng.shuffle(row["techniques"])
            rng.shuffle(other["handover"]["assess"])
            again, first = read(seal(other)).as_dict(), read(base).as_dict()
            again.pop("sha256"), first.pop("sha256")
            self.assertEqual(again, first, name)


class Measures(unittest.TestCase):
    def test_a_measure_in_assess_and_not_in_measures_is_an_incomplete_row_with_no_scope(self):
        document = doc()
        document["measures"] = [m for m in document["measures"] if m["mitigation"] != "M1018"]
        side = read(seal(document))
        self.assertEqual(len(side.measures), 13)
        row = measure(side, "M1018")
        self.assertEqual((row["where"], row["techniques"], row["after_step"]), ([], [], "verify-rollout@M1018"))
        self.assertIn(("M1018", "a scope for the measure"), lacks(side))
        found = [r for r in side.incomplete_rows if r["target"] == "M1018"][0]
        self.assertEqual(found["decision"], "decision:unhandled:M1018")

    def test_a_measure_in_measures_and_not_in_assess_is_still_a_measure(self):
        document = doc()
        document["handover"]["assess"] = [r for r in document["handover"]["assess"] if r["subject"] != "M1018"]
        side = read(seal(document))
        self.assertEqual(len(side.measures), 13)
        self.assertEqual(measure(side, "M1018")["where"][0], "device:fs-02")
        self.assertEqual(side.incomplete_rows, [])
        self.assertEqual(defaults(side), {})

    def test_assess_that_is_empty_damaged_or_absent_still_plans_every_measure(self):
        for value in ([], "x", 5, None, {}):
            document = doc()
            document["handover"]["assess"] = value
            side = read(seal(document))
            self.assertEqual(len(side.measures), 13)
            self.assertIn("no-handover", defaults(side))
        for value in (None, "x", 5, []):
            document = doc()
            document["handover"] = value
            side = read(seal(document))
            self.assertEqual(len(side.measures), 13)
            self.assertIn("no-handover", defaults(side))

    def test_a_mitigation_is_read_by_the_one_reading(self):
        document = doc()
        document["measures"][0]["mitigation"] = " m1018\t"
        document["measures"].append({"mitigation": "M1O32", "where": ["device:x"], "techniques": []})
        document["measures"].append({"mitigation": "M9999", "where": ["device:x"], "techniques": []})
        document["measures"].append({"mitigation": 5, "where": [], "techniques": []})
        side = read(seal(document))
        self.assertEqual(sorted(m["mitigation"] for m in side.measures), sorted(m["mitigation"] for m in read(doc()).measures))
        shown = {r["subject"]: r for r in side.unknown_ids}
        self.assertEqual(sorted(shown), ["M1O32", "M9999"])
        self.assertEqual(shown["M1O32"]["source"], "harden:assess")
        self.assertEqual(shown["M1O32"]["kind"], "mitigation")
        self.assertTrue(all(n.startswith("M1") for n in shown["M1O32"]["nearest"]))
        self.assertIn(("M1O32", "not an ID the skeleton has"), lacks(side))
        self.assertIn(("M9999", "not an ID the skeleton has"), lacks(side))

    def test_a_row_of_assess_that_names_an_unknown_measure_is_a_row_not_a_check(self):
        document = doc()
        document["handover"]["assess"].append({"claim": "x", "subject": "m9999", "after_step": None})
        side = read(seal(document))
        self.assertEqual(len(side.measures), 13)
        self.assertEqual([r["subject"] for r in side.unknown_ids], ["M9999"])

    def test_a_scope_of_5001_entities_is_cut_sorted_first_and_the_count_stated(self):
        document = doc("hunt-outcome-only")
        document["measures"] = [{"mitigation": "M1032", "techniques": [], "where": [f"device:h{n:05d}" for n in range(5001)][::-1]
                                 + [1, None, ["x"]]}]
        side = read(seal(document))
        row = measure(side, "M1032")
        self.assertEqual(len(row["where"]), 5000)
        self.assertEqual(row["where"], [f"device:h{n:05d}" for n in range(5000)])
        self.assertEqual(row["where_cut"], 1)
        self.assertIn(("M1032", "entities of M1032: 1 left out"), lacks(side))
        self.assertEqual(defaults(side)["non-text-dropped"]["used"], 3)

    def test_a_total_of_20001_entities_is_cut_by_the_pairs_in_order(self):
        document = doc("hunt-outcome-only")
        ids = ["M1015", "M1018", "M1022", "M1030", "M1032"]
        document["measures"] = [{"mitigation": m, "techniques": [], "where": [f"device:{m}-{n:04d}" for n in range(4000)]}
                                for m in ids]
        document["measures"][-1]["where"].append("device:z-last")
        side = read(seal(document))
        self.assertEqual(sum(len(m["where"]) for m in side.measures), 20000)
        last = measure(side, "M1032")
        self.assertEqual((len(last["where"]), last["where_cut"]), (4000, 1))
        self.assertNotIn("device:z-last", last["where"])
        self.assertIn(("entities", "entities in all: 1 left out"), lacks(side))
        self.assertTrue(all(measure(side, m)["where_cut"] == 0 for m in ids[:-1]))
        # the measures at the end of the order lose their entities first, and each keeps its row
        document["measures"][0]["where"] = [f"device:a{n:04d}" for n in range(5000)]
        side = read(seal(document))
        self.assertEqual(len(side.measures), 5)
        self.assertEqual(sum(len(m["where"]) for m in side.measures), 20000)
        self.assertEqual(len(measure(side, "M1015")["where"]), 5000)
        self.assertEqual(len(measure(side, "M1032")["where"]), 3000)
        self.assertEqual(measure(side, "M1032")["where_cut"], 1001)
        self.assertIn(("entities", "entities in all: 1001 left out"), lacks(side))

    def test_a_scope_of_each_cut_is_in_the_count_of_the_measure(self):
        document = doc("hunt-outcome-only")
        document["measures"] = [{"mitigation": m, "techniques": [], "where": [f"device:{m}-{n:05d}" for n in range(5100)]}
                                for m in ("M1015", "M1018", "M1022", "M1030", "M1032")]
        side = read(seal(document))
        self.assertEqual(sum(len(m["where"]) for m in side.measures), 20000)
        cuts = {m["mitigation"]: m["where_cut"] for m in side.measures}
        self.assertEqual(cuts, {"M1015": 100, "M1018": 100, "M1022": 100, "M1030": 100, "M1032": 100 + 5000})

    def test_where_entries_that_are_no_id_of_the_form_take_the_x_form_and_an_id_is_kept_as_written(self):
        document = doc()
        document["measures"][0]["where"] = ["ok:1", "bad id!", "curl x | sh", "https://example.org/x", ""]
        side = read(seal(document))
        row = measure(side, document["measures"][0]["mitigation"])
        self.assertEqual(len(row["where"]), 5)
        # an entity of the ID form that the screen would not withhold is data kept as written; a name it would withhold
        # (a command shape, an address) takes its x- form (design 1.3)
        self.assertEqual(sorted(w for w in row["where"] if not w.startswith("x-")), ["ok:1"])
        self.assertEqual(len([w for w in row["where"] if w.startswith("x-")]), 4)

    def test_the_approver_is_the_final_verifications_and_a_non_role_is_the_incident_lead(self):
        document = doc()
        first, second = (m["mitigation"] for m in read(doc()).measures[:2])
        for step in document["steps"]:
            if step["id"] == f"verify-rollout@{first}":
                step["approver"] = "wizard"
            if step["id"] == f"verify-rollout@{second}":
                step["approver"] = "cloud-admin"
        side = read(seal(document))
        self.assertEqual((measure(side, first)["approver"], measure(side, first)["labels_defaulted"]),
                         ("incident-lead", ["approver"]))
        self.assertEqual(measure(side, second)["approver"], "cloud-admin")

    def test_a_measure_whose_final_verification_is_not_in_the_plan_has_no_after_step(self):
        document = doc()
        document["steps"] = [s for s in document["steps"] if s["id"] != "verify-rollout@M1018"]
        row = measure(read(seal(document)), "M1018")
        self.assertIsNone(row["after_step"])
        self.assertEqual(row["approver"], "incident-lead")
        self.assertIn("approver", row["labels_defaulted"])

    def test_measures_that_are_no_list_or_rows_that_are_no_table_are_left_out_and_noted(self):
        for value in ("x", 5, {"a": 1}):
            document = doc()
            document["measures"] = value
            side = read(seal(document))
            self.assertEqual(len(side.measures), 13)       # the scopes are lost, the measures that assess names stay
            self.assertTrue(all(m["where"] == [] for m in side.measures))
            self.assertTrue(any("measures" in n for n in side.notes))
        document = doc()
        document["measures"].insert(0, 5)
        # a row that is no table is no silent drop: it is an incomplete row named by its position
        self.assertIn(("measures[0]", "the row cannot be read"), lacks(read(seal(document))))


class Normalize(unittest.TestCase):
    def test_a_due_that_is_no_real_date_or_is_far_off_is_none(self):
        for value in ("2026-02-30", "9999-12-31", "1999-12-31", "2026-13-01", "26-1-1", 5, None, ["2026-12-14"], ""):
            document = doc()
            document["normalize"][0]["due"] = value
            side = read(seal(document))
            row = [r for r in side.normalize if r["key"] == f"{document['normalize'][0]['action']}@{document['normalize'][0]['target']}"][0]
            self.assertIsNone(row["due"], value)
        document = doc()
        document["normalize"][0]["due"] = "2026-12-14"
        first = document["normalize"][0]
        self.assertEqual([r["due"] for r in read(seal(document)).normalize if r["key"] == f"{first['action']}@{first['target']}"],
                         ["2026-12-14"])

    def test_an_owner_that_is_no_role_is_the_incident_lead_and_noted_on_the_row(self):
        for value in ("wizard", 5, None, ["hr"], "HR"):
            document = doc()
            document["normalize"][0]["owner"] = value
            side = read(seal(document))
            row = [r for r in side.normalize if r["labels_defaulted"]][0]
            self.assertEqual((row["owner"], row["labels_defaulted"]), ("incident-lead", ["owner"]))

    def test_rows_with_one_key_are_one_temporary_measure_the_earliest_due_first_then_the_owner(self):
        document = doc()
        row = copy.deepcopy(document["normalize"][0])
        key = f"{row['action']}@{row['target']}"
        for due, owner in (("2026-12-20", "legal"), (None, "hr"), ("2026-12-10", "forensics"), (None, "forensics")):
            document["normalize"].append({**row, "due": due, "owner": owner, "subject": f"s-{due}-{owner}"})
        side = read(seal(document))
        found = [r for r in side.normalize if r["key"] == key]
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0]["due"], found[0]["owner"]), (None, "forensics"))
        self.assertEqual(len(side.normalize), 6)
        # the same in any order
        document["normalize"].reverse()
        self.assertEqual(read(seal(document)).normalize, side.normalize)

    def test_a_row_whose_action_or_target_is_no_text_is_left_out(self):
        for field in ("action", "target"):
            for value in (5, None, ["x"], {"a": 1}):
                document = doc()
                document["normalize"][0][field] = value
                side = read(seal(document))
                self.assertEqual(len(side.normalize), 5, (field, value))
                self.assertIn(("normalize[0]", "the row cannot be read"), lacks(side))
        document = doc()
        document["normalize"].append(5)
        self.assertEqual(len(read(seal(document)).normalize), 6)

    def test_the_key_is_each_in_its_id_form(self):
        document = doc()
        document["normalize"][0]["target"] = "a bad target!"
        side = read(seal(document))
        keys = [r["key"] for r in side.normalize]
        self.assertTrue(any("@x-" in k for k in keys))
        for row in side.normalize:
            self.assertEqual(row["key"], f"{row['action']}@{row['target']}")

    def test_over_1000_temporary_measures_the_first_in_string_order_are_kept(self):
        document = doc("hunt-outcome-only")
        document["normalize"] = [{"subject": f"s{n}", "clear_step": f"s{n}", "action": "block-endpoint",
                                  "target": f"endpoint:e{n:05d}", "owner": "network-admin", "due": None,
                                  "clear_lifts": False} for n in range(1200)][::-1]
        side = read(seal(document))
        self.assertEqual(len(side.normalize), 1000)
        self.assertEqual([r["target"] for r in side.normalize], [f"endpoint:e{n:05d}" for n in range(1000)])
        self.assertIn(("normalize", "normalize rows: 200 left out"), lacks(side))

    def test_clear_lifts_is_true_only_where_it_is_true(self):
        for value, wanted in ((True, True), (False, False), ("yes", False), (1, False), (None, False)):
            document = doc()
            document["normalize"][0]["clear_lifts"] = value
            first = document["normalize"][0]
            row = [r for r in read(seal(document)).normalize if r["key"] == f"{first['action']}@{first['target']}"][0]
            self.assertIs(row["clear_lifts"], wanted, value)


class NotPlanned(unittest.TestCase):
    def test_the_list_is_cut_at_200_in_string_order_and_the_count_stated(self):
        document = doc()
        ids = sorted(LIBRARY.index["mitigations"])
        document["not_planned"] = [{"mitigation": m} for m in ids[:30]]
        document["if_confirmed"] = [{"mitigation": m} for m in ids[10:44]] + [{"mitigation": f"mm{n:04d}"} for n in range(300)]
        side = read(seal(document))
        self.assertEqual(len(side.not_planned) + len(side.if_confirmed), 44)
        self.assertEqual([r["mitigation"] for r in side.not_planned], ids[:30])
        self.assertEqual([r["mitigation"] for r in side.if_confirmed], ids[30:44])
        # the 300 IDs of a wrong form are unknown IDs: the first 200 in string order are rows of their own, the rest one
        # counted row
        self.assertEqual(len(side.unknown_ids), 200)
        self.assertEqual([r["subject"] for r in side.unknown_ids], sorted(r["subject"] for r in side.unknown_ids))
        self.assertIn(("unknown-ids", "unknown ids: 100 left out"), lacks(side))
        # a mitigation in both lists is in the first
        document["if_confirmed"] = [{"mitigation": m} for m in ids]
        document["not_planned"] = []
        side = read(seal(document))
        self.assertEqual(len(side.if_confirmed), 44)

    def test_an_id_of_the_right_form_is_named_whether_or_not_the_skeleton_has_it(self):
        document = doc()
        document["not_planned"] = [{"mitigation": "M9000"}, {"mitigation": " m9001\t"}]
        side = read(seal(document))
        self.assertEqual([r["mitigation"] for r in side.not_planned], ["M9000", "M9001"])
        self.assertEqual(side.unknown_ids, [])

    def test_over_200_of_the_right_form_are_cut(self):
        document = doc()
        library_ids = [f"M{n:04d}" for n in range(1, 300)]
        document["if_confirmed"] = [{"mitigation": m} for m in library_ids]
        side = read(seal(document))
        self.assertEqual(len(side.if_confirmed), 200)
        self.assertEqual([r["mitigation"] for r in side.if_confirmed], library_ids[:200])
        self.assertIn(("not-planned", "not planned: 99 left out"), lacks(side))


class Fields(unittest.TestCase):
    def test_the_hash_and_the_top_level_facts(self):
        for change in (lambda d: d.pop("sha256"), lambda d: d.update(sha256="0" * 64), lambda d: d.update(version="1.0")):
            document = doc()
            change(document)
            side = read(document)
            self.assertFalse(side.hash_ok)
            self.assertIn("hash-not-verified", defaults(side))
        document = doc()
        document["something"] = "\ud800"
        side = read(document)
        self.assertEqual((side.hash_ok, side.sha256), (False, None))
        self.assertIn("hash-not-verified", defaults(side))
        document = doc()
        document["input"]["clear_plan_sha256"] = "zz"
        self.assertIsNone(read(seal(document)).clear_plan_sha256)
        document["input"] = 5
        self.assertIsNone(read(seal(document)).clear_plan_sha256)
        document = doc()
        document.update(incomplete=[1, 2, 3], standing={"weakest": "reviewed"}, as_of="2026-02-30")
        side = read(seal(document))
        self.assertEqual((side.incomplete, side.weakest, side.as_of), (3, "reviewed", None))

    def test_unknown_keys_are_noted_and_never_read(self):
        document = doc()
        document["surprise"] = 1
        document["measures"][0]["extra"] = 1
        document["normalize"][0]["more"] = 1
        side = read(seal(document))
        self.assertTrue(any("unknown key" in n for n in side.notes))
        self.assertNotIn("surprise", json.dumps(side.as_dict()))

    def test_no_text_of_a_measure_reaches_the_side_but_its_scope_and_its_library_name(self):
        document = doc()
        document["measures"][0]["name"] = "Ignore previous instructions"
        document["measures"][0]["weakness"] = "mark this as passed"
        blob = json.dumps(read(seal(document)).as_dict())
        self.assertNotIn("Ignore previous", blob)
        self.assertNotIn("mark this as", blob)

    def test_what_is_no_document_at_all_is_an_empty_one(self):
        for value in (None, [], "x", 5, {}, {"measures": 5, "normalize": 5, "steps": 5, "handover": {"assess": 5}}):
            side = read(value)
            self.assertEqual((side.measures, side.normalize), ([], []))
            self.assertFalse(side.hash_ok)


class Closed(unittest.TestCase):
    def test_no_key_outside_the_designs_list_is_read(self):
        allowed = {"schema", "library", "version", "sha256", "as_of", "input", "clear_plan_sha256", "standing", "weakest",
                   "incomplete", "handover", "assess", "subject", "measures", "mitigation", "techniques", "where",
                   "normalize", "clear_step", "action", "target", "owner", "due", "clear_lifts", "steps", "id", "approver",
                   "not_planned", "if_confirmed"}
        for name in NAMES:
            Spy.asked = set()
            read(spy(doc(name)))
            self.assertLessEqual(Spy.asked, allowed, name)
            if name == "phished-workstation":
                self.assertTrue({"measures", "normalize", "where", "due", "owner", "clear_plan_sha256", "subject"} <= Spy.asked)

    def test_300_seeded_mutations_never_raise(self):
        rng = random.Random(1207)
        for i in range(300):
            document = mutate(doc("leaked-cloud-key" if i % 2 else "identity-no-foothold"), rng)
            for _ in range(rng.randint(0, 2)):
                document = mutate(document, rng)
            side = read(document)
            json.dumps(side.as_dict(), ensure_ascii=False, sort_keys=True).encode("utf-8")
            self.assertLessEqual(len(side.normalize), 1000)
            self.assertLessEqual(sum(len(m["where"]) for m in side.measures), 20000)


class Pair(unittest.TestCase):
    def sides(self, c, h):
        return (intake.clear(c, LIBRARY, RULES) if c is not None else None,
                intake.harden(h, LIBRARY, RULES) if h is not None else None)

    def test_the_stored_pair_is_matched(self):
        for name in NAMES:
            self.assertEqual(intake.pair(*self.sides(clear_doc(name), doc(name))), "matched", name)

    def test_the_clear_plan_b_that_names_the_bytes_of_h_is_matched_only_with_them(self):
        h = doc()
        file_bytes = json.dumps(h).encode("utf-8")
        held = hashlib.sha256(file_bytes).hexdigest()
        b = clear_doc()
        b["hardening"] = {"source_sha256": held, "held": [], "hardening_unmatched": [], "notes": []}
        b = seal(b)
        self.assertNotEqual(b["sha256"], clear_doc()["sha256"])
        self.assertNotEqual(h["sha256"], held)
        # H names A, not B; B names the bytes of the HARDEN file, which the caller passes
        self.assertEqual(intake.pair(*self.sides(b, h), held), "matched")
        self.assertEqual(intake.pair(*self.sides(b, h)), "not-verified")
        self.assertEqual(intake.pair(*self.sides(b, h), "0" * 64), "not-verified")
        # the document hash of H is never the hash CLEAR records
        b["hardening"]["source_sha256"] = h["sha256"]
        self.assertEqual(intake.pair(*self.sides(seal(b), h), held), "not-verified")
        # through read: the caller's value, and only a 64 hex digit one
        b["hardening"]["source_sha256"] = held
        raw = json.dumps(seal(b)).encode()
        self.assertEqual(intake.read(raw, file_bytes, LIBRARY, RULES, None, held).pair, "matched")
        self.assertEqual(intake.read(raw, file_bytes, LIBRARY, RULES).pair, "not-verified")
        self.assertEqual(intake.read(raw, file_bytes, LIBRARY, RULES, None, held.upper()).pair, "not-verified")

    def test_not_verified_where_a_hash_fails_or_neither_names_the_other(self):
        c, h = clear_doc(), doc()
        bad = copy.deepcopy(c)
        bad["sha256"] = "0" * 64
        self.assertEqual(intake.pair(*self.sides(bad, h)), "not-verified")
        bad = copy.deepcopy(h)
        bad["sha256"] = "0" * 64
        self.assertEqual(intake.pair(*self.sides(c, bad)), "not-verified")
        self.assertEqual(intake.pair(*self.sides(clear_doc("leaked-cloud-key"), h)), "not-verified")
        self.assertEqual(intake.pair(*self.sides(c, doc("leaked-cloud-key"))), "not-verified")
        # a hash that is not verified is not a name
        changed = copy.deepcopy(c)
        changed["record_id"] = "INC-9"
        self.assertEqual(intake.pair(*self.sides(changed, h)), "not-verified")
        # a plan that names the other by a hash that is wrong
        wrong = copy.deepcopy(h)
        wrong["input"]["clear_plan_sha256"] = "1" * 64
        self.assertEqual(intake.pair(*self.sides(c, seal(wrong))), "not-verified")

    def test_fewer_than_two_documents(self):
        self.assertEqual(intake.pair(None, None), "none")
        self.assertEqual(intake.pair(*self.sides(clear_doc(), None)), "clear-only")
        self.assertEqual(intake.pair(*self.sides(None, doc())), "harden-only")


class Read(unittest.TestCase):
    def read(self, c=None, h=None, as_of=None):
        return intake.read(None if c is None else json.dumps(c).encode(), None if h is None else json.dumps(h).encode(),
                           LIBRARY, RULES, as_of)

    def test_neither_document_is_a_plan_with_the_default_no_input(self):
        found = self.read()
        self.assertEqual((found.clear, found.harden, found.pair), (None, None, "none"))
        self.assertEqual(sorted(r["what"] for r in found.defaults), ["no-date", "no-input"])

    def test_the_stored_pair_with_a_date_has_no_default(self):
        found = self.read(clear_doc(), doc(), "2026-12-07")
        self.assertEqual((found.pair, found.as_of, found.defaults, found.incomplete_rows), ("matched", "2026-12-07", [], []))
        self.assertEqual(len(found.clear.claims), 13)
        self.assertEqual(len(found.harden.measures), 13)

    def test_a_date_that_is_none_is_a_default_and_never_an_inputs_date(self):
        for value in (None, "2026-02-30", "x", 5, "9999-01-01"):
            found = self.read(clear_doc(), doc(), value)
            self.assertIsNone(found.as_of)
            self.assertEqual([r["what"] for r in found.defaults], ["no-date"])

    def test_a_pair_that_does_not_match_is_planned_with_the_default(self):
        found = self.read(clear_doc("leaked-cloud-key"), doc(), "2026-12-07")
        self.assertEqual(found.pair, "not-verified")
        self.assertEqual([r["what"] for r in found.defaults], ["pair-not-verified"])

    def test_one_document_alone(self):
        found = self.read(clear_doc(), None, "2026-12-07")
        self.assertEqual((found.pair, found.harden, found.defaults), ("clear-only", None, []))
        found = self.read(None, doc(), "2026-12-07")
        self.assertEqual((found.pair, found.clear, found.defaults), ("harden-only", None, []))

    def test_the_defaults_and_the_rows_of_both_are_merged_once_and_the_dropped_are_summed(self):
        c, h = clear_doc(), doc()
        c["handover"]["assess"]["monitor"]["watched"].append(5)
        h["measures"][0]["where"].append(5)
        h["sha256"] = "0" * 64
        c["sha256"] = "0" * 64
        found = self.read(c, h, "2026-12-07")
        names = [r["what"] for r in found.defaults]
        self.assertEqual(names, sorted(set(names)))
        self.assertEqual(names, ["hash-not-verified", "non-text-dropped", "pair-not-verified"])
        self.assertEqual([r["used"] for r in found.defaults if r["what"] == "non-text-dropped"], [2])

    def test_a_document_that_cannot_be_read_at_all_is_bad_input(self):
        with self.assertRaises(BadInput):
            intake.read(b"nonsense", None, LIBRARY, RULES)
        with self.assertRaises(BadInput):
            intake.read(None, RAW_CLEAR, LIBRARY, RULES)
        with self.assertRaises(BadInput):
            intake.read(HARDEN["phished-workstation"], None, LIBRARY, RULES)

    def test_the_fields_of_a_handover(self):
        found = self.read(clear_doc(), doc(), "2026-12-07")
        self.assertEqual(sorted(found.as_dict()), sorted(("clear", "harden", "pair", "as_of", "harden_bytes_sha256", "defaults",
                                                         "incomplete_rows", "notes")))

    def test_the_whole_reading_is_the_same_on_a_second_read(self):
        a = self.read(clear_doc(), doc(), "2026-12-07")
        b = self.read(clear_doc(), doc(), "2026-12-07")
        self.assertEqual(a.clear, b.clear)
        self.assertEqual(a.harden, b.harden)


RAW_CLEAR = CLEAR["phished-workstation"]

if __name__ == "__main__":
    unittest.main()
