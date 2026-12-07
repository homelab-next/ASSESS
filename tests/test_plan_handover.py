"""What the plan hands on (design 6.1, 6.3), with no input, the stop rows, and the same bytes in any order."""
import copy
import json
import random
import unittest

from attackassess import contract

from .planning import RULES, built, document, seal, served

CLEAR, HARDEN = document("clear", "phished-workstation"), document("harden", "phished-workstation")


class Handover(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = built(CLEAR, HARDEN)

    def test_the_harden_rows_are_one_for_each_state_m_step_with_the_reference(self):
        rows = self.doc["handover"]["harden"]
        steps = {s["id"]: s for s in self.doc["steps"] if (s["item"] or "").startswith("state:M")}
        self.assertEqual([r["step"] for r in rows], sorted(steps))
        self.assertEqual(len(rows), 13)
        for r in rows:
            s = steps[r["step"]]
            self.assertEqual(r["ref"], {"library": "assess", "id": s["item"], "item_sha256": s["ref"]["item_sha256"]})
            self.assertEqual((r["mitigation"], r["after_step"]), (s["item"][6:], f"verify-rollout@{s['item'][6:]}"))

    def test_the_hunt_rows_are_one_for_each_detect_step(self):
        self.assertEqual([r["step"] for r in self.doc["handover"]["hunt"]], ["detect:T1003.001@plan"])

    def test_the_clear_part_names_the_exit_steps_the_close_the_hash_and_the_period(self):
        part = self.doc["handover"]["clear"]
        self.assertEqual(part["plan_sha256"], self.doc["input"]["clear"]["sha256"])
        self.assertEqual((part["close"], part["not_before"], part["exit"]), ("decision:close", "2027-01-06",
                                                                             self.doc["period"]["exit"]))
        self.assertEqual(part["steps"], sum(1 for c in self.doc["claims"] if c["library"] == "clear" for _ in c["steps"]))

    def test_the_lessons_are_the_fixed_block(self):
        self.assertEqual(self.doc["handover"]["lessons"], {"schema": "improvement/1", "phase": "assess",
                                                           "says": RULES.sentences["lessons"]})

    def test_stop_holds_the_four_rows_in_order(self):
        self.assertEqual([[r["when"], r["halts"], r["then"]] for r in self.doc["stop"]], [list(r) for r in RULES.stop_rows])
        self.assertEqual(len(self.doc["stop"]), 4)

    def test_the_standing_is_the_no_result_sentence_and_no_key_is_a_result(self):
        self.assertEqual(self.doc["standing"]["line"], RULES.sentences["no-result"])
        self.assertEqual(self.doc["standing"]["weakest"], "skeleton")

        def keys(value):
            if isinstance(value, dict):
                for k, v in value.items():
                    yield k
                    yield from keys(v)
            elif isinstance(value, list):
                for v in value:
                    yield from keys(v)
        self.assertFalse({"result", "standing_of", "passed"} & set(keys(self.doc)))


class NoInput(unittest.TestCase):
    def test_with_no_input_the_plan_is_the_hand_back_step_and_the_default_no_input(self):
        doc, verdict, lines = served()
        self.assertEqual((verdict, lines), ("clean", []))
        self.assertEqual([s["id"] for s in doc["steps"]], ["hand-back@plan"])
        self.assertEqual([d["what"] for d in doc["defaults"]], ["no-input"])
        self.assertEqual((doc["input"]["pair"], doc["period"], doc["handover"]["harden"]), ("none", None, []))
        self.assertEqual(doc["standing"]["line"], RULES.sentences["no-result"])


class Determinism(unittest.TestCase):
    def test_two_builds_are_the_same_bytes_and_so_are_three_shuffles_of_every_list(self):
        """A shuffled document has another hash, which is the one thing a plan says of it: both are sealed and the hashes are
        put back, so that what is compared is everything else."""
        base_clear, base_harden = seal(CLEAR), seal(HARDEN)
        base = contract.canonical(built(base_clear, base_harden)).decode()
        self.assertEqual(contract.canonical(built(base_clear, base_harden)).decode(), base)
        self.assertIn(base_clear["sha256"], base)
        for seed in range(3):
            rnd = random.Random(seed)

            def shuffled(value):
                if isinstance(value, dict):
                    return {k: shuffled(v) for k, v in value.items()}
                if isinstance(value, list):
                    items = [shuffled(v) for v in value]
                    rnd.shuffle(items)
                    return items
                return value
            clear = seal(shuffled(CLEAR))
            harden = shuffled(HARDEN)
            harden["input"]["clear_plan_sha256"] = clear["sha256"]
            harden = seal(harden)
            plan = contract.canonical(built(clear, harden)).decode()
            plan = plan.replace(clear["sha256"], base_clear["sha256"]).replace(harden["sha256"], base_harden["sha256"])
            # the plan's own hash is of the text with the other hashes in it
            plan = json.loads(plan)
            plan["sha256"] = None
            expected = json.loads(base)
            expected["sha256"] = None
            self.assertEqual(plan, expected, seed)


class Obscured(unittest.TestCase):
    """A mixed-script claim and a claim with a zero-width character are served, withheld as `obscured`, and the linter agrees."""

    def serve_claim(self, claim):
        clear = copy.deepcopy(CLEAR)
        clear["handover"]["assess"]["claims"].append({"claim": claim, "target": "device:x", "after_step": None})
        doc, verdict, lines = served(seal(clear), HARDEN)
        self.assertIsNotNone(doc, lines)
        self.assertIn(verdict, ("clean", "incomplete"))
        return doc

    def test_a_mixed_script_claim_is_withheld_as_obscured(self):
        doc = self.serve_claim("A user may sh\u0430re the folder.")
        self.assertIn("[withheld: obscured]", [c["text"] for c in doc["claims"]])

    def test_a_claim_with_a_zero_width_character_is_withheld_as_obscured(self):
        doc = self.serve_claim("The user may share\u200b the folder.")
        self.assertIn("[withheld: obscured]", [c["text"] for c in doc["claims"]])


if __name__ == "__main__":
    unittest.main()
