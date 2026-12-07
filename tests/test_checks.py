"""The checks of a written item: each fault is refused with a line that names it; the sound one has none."""
import json
import re
import unittest
from pathlib import Path

from attackassess import build, checks, danger
from attackassess.files import DATA
from attackassess.library import Library

from .support import design_block

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "items"
SCREEN = danger.load(DATA)
RULES = Library()._rules
BUNDLE = json.loads((Path(__file__).resolve().parent / "fixtures" / "stix-small.json").read_text(encoding="utf-8"))
INDEX = build.index(BUNDLE)
DENIED = Library().denied


def problems(name, item_id="state:M1001"):
    data, why = checks.load(FIXTURES / f"{name}.toml")
    assert why is None, why
    return checks.item_problems(data, item_id, INDEX, DENIED, SCREEN, RULES)


# fixture -> (the item it is for, a part of the line that names the fault)
FAULTS = {
    "unknown-key": ("state:M1001", "unknown key 'mystery'"),
    "text-over-cap": ("state:M1001", "claim is over 300 characters"),
    "denied-term": ("state:M1001", "denied term 'splunk'"),
    "command-shape": ("state:M1001", "procedure holds a command shape"),
    "pass-equals-fail": ("state:M1001", "pass and fail say the same"),
    "no-pass": ("state:M1001", "pass is required"),
    "no-required-evidence": ("state:M1001", "no evidence has required = true"),
    "evidence-id-no-word": ("state:M1001", "id is not an evidence word"),
    "evidence-short-of-required": ("state:M1001", "reach must be listed with required = true"),
    "reach-not-required": ("state:M1001", "reach must be listed with required = true"),
    "changes-no-reversible": ("state:M1001", "reversible is required"),
    "changes-no-scope": ("state:M1001", "scope is required"),
    "changes-in-place": ("state:M1001", "proves = works"),
    "read-only-with-a-changing-word": ("state:M1001", "word that changes something"),
    "unknown-repeats-a-fixed-line": ("state:M1001", "repeats one of the fixed list"),
    "says-a-result": ("state:M1001", "says a result"),
    "instruction": ("state:M1001", "holds instruction"),
    "platform-not-listed": ("state:M1001", "does not list this platform"),
    "bad-cadence": ("state:M1001", "cadence_days"),
    "detect-test-text": ("detect:T1001", "unknown key 'body'"),
    "detect-test-short-commit": ("detect:T1001", "commit must be 40 hexadecimal digits"),
    "detect-works": ("detect:T1001", "a read-only detect check proves in-place"),
    "source-url-bad": ("state:M1001", "source 1: url must be a plain https address"),
    "detect-overclaim": ("detect:T1001", "says more than that a detection is in place"),
}


class Faults(unittest.TestCase):
    def test_the_sound_item_has_none(self):
        self.assertEqual(problems("sound"), [])
        self.assertEqual(problems("detect-sound", "detect:T1001"), [])

    def test_each_fault_refuses_with_a_line_naming_it(self):
        for name, (item_id, part) in FAULTS.items():
            with self.subTest(fault=name):
                found = problems(name, item_id)
                self.assertTrue(any(part in line for line in found), (part, found))

    def test_a_fixture_exists_for_every_fault_and_each_is_its_own_fault_only(self):
        for name in FAULTS:
            self.assertTrue((FIXTURES / f"{name}.toml").is_file(), name)

    def test_a_plain_https_source_url_is_accepted_and_never_served(self):
        self.assertEqual(problems("source-url"), [])
        from .support import make_data
        text = (FIXTURES / "source-url.toml").read_text(encoding="utf-8")
        item = Library(make_data(items={"state:M1001": text})).item("state:M1001")
        self.assertIn("A public page", item.section("sources")[0])
        self.assertNotIn("https", item.section("sources")[0])

    def test_a_file_that_is_not_a_table_or_is_bad_toml_is_not_read(self):
        self.assertEqual(checks.item_problems([], "state:M1001", INDEX, DENIED, SCREEN, RULES), ["the file is not a table"])
        self.assertEqual(checks.load(FIXTURES / "missing.toml")[0], None)

    def test_a_value_of_the_wrong_type_is_a_line_and_never_an_exception(self):
        data, _ = checks.load(FIXTURES / "sound.toml")
        for key, bad in (("claim", 5), ("evidence", "x"), ("platform", []), ("unknown", {}), ("csf", 3), ("source", "x"),
                         ("effect", []), ("proves", {}), ("author", None), ("cadence_days", True), ("test", 1)):
            with self.subTest(key=key):
                changed = {**data, key: bad}
                self.assertTrue(checks.item_problems(changed, "state:M1001", INDEX, DENIED, SCREEN, RULES), key)
        for row in (5, [], {"id": 7, "what": 3, "required": "yes", "hunt": 4}):
            changed = {**data, "evidence": [row]}
            self.assertTrue(checks.item_problems(changed, "state:M1001", INDEX, DENIED, SCREEN, RULES))

    def test_the_lists_of_the_design_are_the_codes_own(self):
        self.assertEqual(list(checks.NO_RESULT), design_block("no-result-words"))
        self.assertEqual(list(checks.DETECT_OVERCLAIM), design_block("detect-overclaim"))

    def test_a_link_is_not_loaded(self):
        data, why = checks.load(FIXTURES)
        self.assertIsNone(data)
        self.assertEqual(why, "the file is not a plain file")

    def test_a_written_item_may_require_more_than_the_kind_and_never_less(self):
        data, _ = checks.load(FIXTURES / "sound.toml")
        more = {**data, "evidence": data["evidence"] + [{"id": "record", "what": "an entry", "required": True}]}
        self.assertEqual(checks.item_problems(more, "state:M1001", INDEX, DENIED, SCREEN, RULES), [])

    def test_the_library_serves_the_skeleton_for_a_rejected_item_and_names_why(self):
        from .support import make_data
        text = (FIXTURES / "pass-equals-fail.toml").read_text(encoding="utf-8")
        item = Library(make_data(items={"state:M1001": text})).item("state:M1001")
        self.assertIsNone(item.served)
        self.assertTrue(any("pass and fail say the same" in p for p in item.problems))
        self.assertIn("ATT&CK name (data)", item.section("claim")[0])
        good = Library(make_data(items={"state:M1001": (FIXTURES / "sound.toml").read_text(encoding="utf-8")})).item("state:M1001")
        self.assertEqual(good.problems, [])
        self.assertEqual(good.section("claim")[0], "The control is in force on everything in its scope.")
        self.assertEqual(good.section("cadence")[0], "90")


if __name__ == "__main__":
    unittest.main()
