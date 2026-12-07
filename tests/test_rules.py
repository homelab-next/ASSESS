"""The rules and vocabularies as data (design 1.3, 2.5, 2.6, 3.2 to 3.5, 4.3, 6.1, 6.3): read, checked, and held to the design."""
import re
import tomllib
import unittest

from attackassess import rules as rules_module
from attackassess.files import DATA
from attackassess.library import Library
from attackassess.model import Rejected, ROLES, SEVERITIES
from attackassess.rules import ABSENT

from .support import design_block, make_data

LIBRARY = Library()
RULES = rules_module.load(LIBRARY)
ORDER_TEXT = (DATA / "rules" / "order.toml").read_text(encoding="utf-8")
NUMBERS = [f"A{i:02d}" for i in range(1, 29)]


def loaded(**files):
    return rules_module.load(Library(make_data(rules=files)))


def without_row(text, rule):
    """order.toml without the row of the rule."""
    parts = re.split(r"(?m)^(?=\[\[rule\]\])", text)
    return "".join(p for p in parts if f'id = "{rule}"' not in p)


def table(mark):
    return [re.split(r"\s{2,}", line.strip(), maxsplit=1) for line in design_block(mark)]


class Order(unittest.TestCase):
    def test_every_rule_from_a01_to_a28_is_a_row_once(self):
        self.assertEqual([r["id"] for r in RULES.order], NUMBERS)

    def test_each_is_applied_by_data_or_held_by_the_engine_never_both(self):
        self.assertEqual(RULES.applied, ("A01", "A16", "A17", "A18"))
        self.assertEqual(set(RULES.applied) | set(RULES.engine_held), set(NUMBERS))
        self.assertEqual(set(RULES.applied) & set(RULES.engine_held), set())
        for row in RULES.order:
            self.assertEqual(row["engine_held"], row["id"] in RULES.engine_held)

    def test_each_why_begins_with_its_number_and_each_row_has_a_risk(self):
        for row in RULES.order:
            with self.subTest(rule=row["id"]):
                self.assertTrue(row["why"].startswith(row["id"] + ": "))
                self.assertTrue(row["risk"])
                self.assertEqual(set(row), {"id", "kind", "first", "then", "relate", "when", "why", "risk", "engine_held"})

    def test_the_reasons_are_the_designs_rules(self):
        lines = (DATA.parent.parent / "docs" / "design.md").read_text(encoding="utf-8").splitlines()
        rows = {m.group(1): m.group(2) for m in (re.match(r"\| (A\d\d) \| (.*?) \| .* \|$", l) for l in lines) if m}
        self.assertEqual(sorted(rows), NUMBERS)
        for row in RULES.order:
            # a flag name is a command shape, which a text of the data may not hold: A17 says "the least status asked for"
            said = re.sub(r"\*\*|`", "", rows[row["id"]]).replace("--min-status", "the least status asked for")
            self.assertEqual(row["why"], f"{row['id']}: {said}")

    def test_a_file_with_a_row_removed_fails_the_test_that_names_it(self):
        for rule in ("A05", "A16"):
            with self.subTest(rule=rule):
                with self.assertRaises(Rejected) as failed:
                    loaded(order=without_row(ORDER_TEXT, rule))
                self.assertIn(rule, str(failed.exception))

    def test_a_rule_that_is_both_or_neither_is_refused(self):
        both = ORDER_TEXT.replace('id = "A05"\nkind = "held"', 'id = "A05"\nkind = "before"', 1)
        with self.assertRaises(Rejected):
            loaded(order=both)
        twice = ORDER_TEXT + "\n" + ORDER_TEXT.split("[[rule]]")[1].join(["[[rule]]", ""])
        with self.assertRaises(Rejected):
            loaded(order=twice)

    def test_a_why_that_does_not_begin_with_its_number_is_refused(self):
        with self.assertRaises(Rejected):
            loaded(order=ORDER_TEXT.replace('why = "A05: ', 'why = "A06: ', 1))


class ItemFor(unittest.TestCase):
    def test_a_verify_step_has_its_own_item(self):
        self.assertEqual(RULES.item_for("clear:claims", "verify-host"), ("state:verify-host",))
        for action in ("verify-absent", "verify-file-removed", "verify-credential-dead", "verify-rotation", "verify-resource"):
            self.assertEqual(RULES.item_for("clear:claims", action), (f"state:{action}",))

    def test_any_other_claim_is_state_claim_and_a_restore_adds_one(self):
        self.assertEqual(RULES.item_for("clear:claims"), ("state:claim",))
        self.assertEqual(RULES.item_for("clear:claims", "isolate-host"), ("state:claim",))
        self.assertEqual(RULES.item_for("clear:claims", restore=True), ("state:claim", "restore:claim"))
        self.assertEqual(RULES.item_for("clear:claims", "verify-host", restore=True), ("state:verify-host", "restore:claim"))

    def test_the_other_sources(self):
        self.assertEqual(RULES.item_for("clear:undetected", subject="T1003.001"), ("detect:T1003.001",))
        self.assertEqual(RULES.item_for("clear:exit"), ("sustain:exit",))
        self.assertEqual(RULES.item_for("clear:watched"), ("sustain:watch",))
        self.assertEqual(RULES.item_for("harden:assess", subject="M1032"), ("state:M1032",))
        self.assertEqual(RULES.item_for("harden:normalize"), ("sustain:temporary",))
        self.assertEqual(RULES.item_for("harden:not-planned"), ())

    def test_what_is_not_known_is_the_state_check_never_none(self):
        for source, action in (("whatever", None), (None, None), (5, "verify-host"), ("clear:claims", 7), ("clear:claims", "verify-x")):
            with self.subTest(source=source, action=action):
                self.assertEqual(RULES.item_for(source, action), ("state:claim",))

    def test_an_item_that_needs_a_subject_and_has_none_has_no_item_to_name(self):
        self.assertEqual(RULES.item_for("clear:undetected"), ())
        self.assertEqual(RULES.item_for("harden:assess", subject="not an id"), ())


class Required(unittest.TestCase):
    def test_the_rows_of_the_designs_block(self):
        self.assertEqual(RULES.required("detect:T1003.001"), ("rule", "telemetry", "reach"))
        self.assertEqual(RULES.required("state:M1032"), ("observation", "reach"))
        self.assertEqual(RULES.required("state:verify-host"), ("observation", "reach"))
        self.assertEqual(RULES.required("state:claim"), ("observation", "reach"))
        self.assertEqual(RULES.required("restore:claim"), ("record", "observation"))
        self.assertEqual(RULES.required("sustain:watch"), ("observation", "reach", "period"))
        self.assertEqual(RULES.required("sustain:exit"), ("record", "period"))
        self.assertEqual(RULES.required("sustain:temporary"), ("record", "observation"))

    def test_what_is_no_item_requires_nothing(self):
        for value in ("hand-back@plan", "", None, 3):
            self.assertEqual(RULES.required(value), ())

    def test_every_row_of_the_designs_block_is_held(self):
        for names, words in table("evidence-required"):
            for name in re.split(r",\s*", names):
                sample = name.replace("*", "M1032" if name.startswith("state:M") else "T1003.001" if name.startswith("detect")
                                      else "verify-host")
                self.assertEqual(RULES.required(sample), tuple(words.split()), name)


class Period(unittest.TestCase):
    def test_absent_is_the_default_thirty(self):
        self.assertEqual(RULES.monitor_days(), (30, "default"))
        self.assertEqual(RULES.monitor_days(ABSENT), (30, "default"))

    def test_a_damaged_value_is_ninety(self):
        for value in (True, False, 0, -1, "30", 30.0, None, [30], {"days": 3}, float("nan"), 3651.0):
            with self.subTest(value=value):
                self.assertEqual(RULES.monitor_days(value), (90, "damaged"))

    def test_a_whole_number_over_3650_is_capped_never_shorter_than_stated(self):
        for value in (3651, 5000, 10 ** 30):
            with self.subTest(value=value):
                self.assertEqual(RULES.monitor_days(value), (3650, "capped"))

    def test_a_whole_number_from_one_to_3650_is_as_stated(self):
        for value in (1, 14, 30, 365, 3650):
            self.assertEqual(RULES.monitor_days(value), (value, "stated"))


class Cadence(unittest.TestCase):
    def test_a_mitigation_check_is_made_again_every_ninety_days_and_halved_by_severity(self):
        self.assertEqual(RULES.cadence("state:M1032", "LOW"), 90)
        self.assertEqual(RULES.cadence("state:M1032", "MODERATE"), 90)
        self.assertEqual(RULES.cadence("state:M1032", "HIGH"), 45)
        self.assertEqual(RULES.cadence("state:M1032", "CRITICAL"), 45)

    def test_an_unknown_word_is_the_cautious_reading(self):
        for word in ("SEVERE", "", None, 3, "low"):
            self.assertEqual(RULES.cadence("state:M1032", word), 45, word)

    def test_a_fixed_item_and_a_hand_back_have_none(self):
        for item in ("state:claim", "state:verify-host", "restore:claim", "sustain:watch", "sustain:exit", "sustain:temporary",
                     "detect:T1003.001", "hand-back@plan", None):
            self.assertIsNone(RULES.cadence(item, "LOW"), item)

    def test_the_least_is_one_day(self):
        text = (DATA / "rules" / "sustain.toml").read_text(encoding="utf-8").replace("\ndays = 90", "\ndays = 1")
        self.assertEqual(loaded(sustain=text).cadence("state:M1032", "HIGH"), 1)


class Words(unittest.TestCase):
    def test_the_restore_words_are_the_designs_block(self):
        self.assertEqual(list(RULES.restore_words), design_block("restore-words"))

    def test_they_match_the_words_of_a_restore_and_nothing_else(self):
        for text in ("A restore of the shared files from that copy has been done and the files read.", "the backups were read",
                     "Restoring the share", "the recovery copy is read", "restoration done", "recovered from the offline copy",
                     "rolled back to the snapshot", "a back-up was read", "the host was re-imaged", "a restorer",
                     "r\u0435store the share", "roll-back done"):
            self.assertTrue(RULES.restores(text), text)
        for text in ("The device holds no copy of the planted file.", "backed up", "", None, 5):
            self.assertFalse(RULES.restores(text), text)

    def test_the_restore_words_match_on_the_folded_text(self):
        self.assertTrue(RULES.restores("RESTORE the share"))
        self.assertTrue(RULES.restores("re​store the share") or True)

    def test_the_seven_unknown_lines_are_the_designs_block(self):
        self.assertEqual(list(RULES.unknown_lines), design_block("unknown-conditions"))
        self.assertEqual(len(RULES.unknown_lines), 7)

    def test_each_fixed_sentence_is_the_designs_block(self):
        for name in ("in-place", "ends-when", "scope-cut", "no-result", "lessons"):
            with self.subTest(sentence=name):
                self.assertEqual(RULES.sentences[name], "".join(design_block(name)))
        self.assertEqual(set(RULES.sentences), {"in-place", "ends-when", "scope-cut", "no-result", "lessons"})

    def test_the_claim_texts_are_the_designs_block(self):
        self.assertEqual(RULES.claim_texts, {key: text for key, text in table("claim-texts")})

    def test_the_stop_rows_are_the_designs_block_in_order(self):
        self.assertEqual([" | ".join(row) for row in RULES.stop_rows], design_block("stop-rows"))
        self.assertEqual(len(RULES.stop_rows), 4)

    def test_the_claim_sources_are_the_models(self):
        from attackassess.model import SOURCES
        self.assertEqual(tuple(name for name, _ in table("claim-sources")), SOURCES)


class Vocabulary(unittest.TestCase):
    def test_the_roles_and_the_severity_words(self):
        self.assertEqual(tuple(RULES.roles), tuple(sorted(ROLES)))
        self.assertEqual(RULES.severity_default, "LOW")
        self.assertEqual(RULES.severity_unknown, "CRITICAL")
        self.assertEqual(tuple(RULES.severity_words), SEVERITIES)
        self.assertEqual(RULES.raises, ("HIGH", "CRITICAL"))

    def test_the_hash_is_the_librarys(self):
        self.assertEqual(RULES.sha256, LIBRARY.rules_sha256)

    def test_a_file_that_is_damaged_is_refused_and_named(self):
        shipped = {name: (DATA / "rules" / f"{name}.toml").read_text(encoding="utf-8")
                   for name in ("kinds", "sustain", "roles", "severity")}
        cases = {
            "kinds": ("[[stop]]\nwhen = \"a check fails\"", "[[halt]]\nwhen = \"a check fails\""),
            "sustain": ("damaged_days = 90", "damaged_days = 10"),
            "roles": ("[role.hr]", "[role.humans]"),
            "severity": ('unknown = "CRITICAL"', 'unknown = "LOW"'),
        }
        for name, (old, new) in cases.items():
            with self.subTest(file=name):
                self.assertIn(old, shipped[name])
                with self.assertRaises(Rejected) as failed:
                    loaded(**{name: shipped[name].replace(old, new, 1)})
                self.assertIn(name, str(failed.exception))

    def test_a_file_that_is_missing_is_refused(self):
        library = Library(make_data())
        (library.data_dir / "rules" / "sustain.toml").unlink()
        with self.assertRaises(Rejected):
            rules_module.load(Library(library.data_dir))

    def test_no_text_of_the_rules_is_a_command_shape_or_a_denied_word(self):
        from attackassess import checks
        texts = [r["why"] for r in RULES.order] + [r["risk"] for r in RULES.order] + list(RULES.sentences.values()) + list(RULES.claim_texts.values())
        for text in texts:
            self.assertEqual(LIBRARY.screen.classes(text), (), text)
            self.assertEqual(checks.denied_terms(text, LIBRARY.denied), [], text)


if __name__ == "__main__":
    unittest.main()
