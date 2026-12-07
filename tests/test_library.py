"""The library by ID: items, sections, hashes, and what a data folder may not do."""
import json
import os
import re
import tomllib
import unittest

from attackassess import library
from attackassess.files import DATA
from attackassess.library import FIXED, Library, UnknownId, UnknownPlatform, UnknownSection

from .support import design_block, make_data, tmp

SHIPPED = Library()
SMALL = 'author = "model:test"\nclaim = "The control is in force."\n'


class Ids(unittest.TestCase):
    def test_the_ids_are_sorted_and_have_every_mitigation_technique_and_fixed_item(self):
        ids = SHIPPED.ids()
        self.assertEqual(list(ids), sorted(ids))
        self.assertEqual((len([i for i in ids if i.startswith("state:M")]), len([i for i in ids if i.startswith("detect:T")])),
                         (44, 706))
        self.assertTrue(set(FIXED) <= set(ids))
        self.assertEqual(len(ids), 44 + 706 + 11)

    def test_the_fixed_items_are_the_designs_table(self):
        rows = [re.split(r"\s{2,}", line.strip(), maxsplit=1) for line in design_block("fixed-items")]
        self.assertEqual(FIXED, dict(rows))

    def test_an_unknown_id_raises_and_the_nearest_is_a_hint(self):
        with self.assertRaises(UnknownId):
            SHIPPED.item("state:M1O32")
        with self.assertRaises(KeyError):
            SHIPPED.item("state:M1O32")
        self.assertEqual(SHIPPED.nearest("state:M1O32")[0], "state:M1032")

    def test_another_spelling_is_unknown_never_substituted(self):
        for spelling in ("State:m1032", "state:m1032", " state:M1032", "state:M1032 ", "M1032", "", None, 7):
            with self.subTest(spelling=spelling):
                with self.assertRaises(UnknownId):
                    SHIPPED.item(spelling)


class Skeleton(unittest.TestCase):
    def test_no_state_skeleton_says_what_it_was_to_stop(self):
        for item_id in SHIPPED.ids():
            if item_id.startswith("state:M"):
                text = SHIPPED.item(item_id).section("claim")[0].split("ATT&CK name")[0].casefold()
                with self.subTest(item=item_id):
                    self.assertIn("in force", text)
                    for word in ("stop", "block", "prevent"):
                        self.assertNotIn(word, text)

    def test_a_state_skeleton(self):
        item = SHIPPED.item("state:M1032")
        self.assertEqual((item.kind, item.subject, item.title), ("state", "M1032", "Multi-factor Authentication"))
        self.assertEqual((item.proves, item.effect), ("in-place", "read-only"))
        self.assertIsNone(item.written)
        self.assertEqual(item.problems, [])
        text, missing = item.section("claim")
        self.assertEqual(missing, [])
        self.assertIn("Multi-factor Authentication", text)
        self.assertEqual([(e["id"], e["required"]) for e in item.evidence], [("observation", True), ("reach", True)])
        self.assertTrue({"procedure", "pass", "fail"} <= set(item.missing))
        for name in ("claim", "proves", "evidence", "unknown"):
            self.assertNotIn(name, item.missing)
        self.assertEqual(item.section("procedure")[1], ["procedure"])

    def test_the_seven_unknown_lines_of_the_design(self):
        lines = design_block("unknown-conditions")
        self.assertEqual(len(lines), 7)
        self.assertEqual(SHIPPED.item("state:M1032").unknown, lines)
        self.assertEqual(SHIPPED.item("state:M1032").section("unknown")[0], "\n".join(lines))
        tomllib_lines = tomllib.loads((DATA / "rules" / "kinds.toml").read_text(encoding="utf-8"))["unknown"]["lines"]
        self.assertEqual(tomllib_lines, lines)

    def test_the_evidence_of_each_kind(self):
        for item_id, words in (("state:M1032", ["observation", "reach"]), ("state:verify-host", ["observation", "reach"]),
                               ("state:claim", ["observation", "reach"]), ("restore:claim", ["record", "observation"]),
                               ("detect:T1003.001", ["rule", "telemetry", "reach"]),
                               ("sustain:watch", ["observation", "reach", "period"]),
                               ("sustain:exit", ["record", "period"]), ("sustain:temporary", ["record", "observation"])):
            with self.subTest(item=item_id):
                self.assertEqual([e["id"] for e in SHIPPED.item(item_id).evidence], words)

    def test_a_detect_skeleton_carries_the_reference_to_hunt_and_no_text_of_hunts(self):
        item = SHIPPED.item("detect:T1003.001")
        refs = [e["ref"] for e in item.evidence if e["ref"]]
        self.assertEqual(refs, [{"library": "hunt", "id": "T1003.001", "sections": ["evidence"]}])
        self.assertEqual((item.proves, item.effect), ("in-place", "read-only"))
        self.assertNotIn("detects the", item.section("claim")[0])

    def test_the_title_is_the_attack_name_and_the_platforms_are_lower_case(self):
        item = SHIPPED.item("detect:T1003.001")
        self.assertEqual(item.title, "LSASS Memory")
        self.assertEqual(item.platforms, tuple(sorted(item.platforms)))
        self.assertTrue(all(p == p.casefold() for p in item.platforms))
        self.assertEqual(SHIPPED.item("state:claim").platforms, ("any",))

    def test_a_fixed_item_with_no_file_is_a_skeleton_too(self):
        item = Library(make_data()).item("sustain:exit")
        self.assertEqual(item.written, None)
        self.assertEqual(item.section("claim")[1], [])

    def test_an_unknown_section_or_platform_raises_naming_the_valid_ones(self):
        item = SHIPPED.item("state:M1032")
        with self.assertRaises(UnknownSection) as caught:
            item.section("nonsense")
        self.assertIn("claim, proves, evidence", str(caught.exception))
        with self.assertRaises(ValueError):
            item.section("claim", platform="nonsense")
        with self.assertRaises(UnknownPlatform) as caught:
            item.section("claim", platform="nonsense")
        self.assertIn("windows", str(caught.exception))
        self.assertEqual(item.section("claim", platform="Windows")[1], [])

    def test_a_platform_the_item_lists_is_read_in_any_case(self):
        self.assertEqual(SHIPPED.item("state:M1032").section("claim", platform="WINDOWS")[1], [])


class Hashes(unittest.TestCase):
    def test_the_hash_changes_with_the_item_file_and_not_with_another_item(self):
        base = Library(make_data())
        written = Library(make_data(items={"state:M1001": SMALL}))
        changed = Library(make_data(items={"state:M1001": SMALL.replace("in force", "in force here")}))
        other = Library(make_data(items={"state:M1002": SMALL}))
        self.assertNotEqual(base.item("state:M1001").sha256, written.item("state:M1001").sha256)
        self.assertNotEqual(written.item("state:M1001").sha256, changed.item("state:M1001").sha256)
        self.assertEqual(base.item("state:M1001").sha256, other.item("state:M1001").sha256)
        self.assertEqual(base.item("state:M1003").sha256, written.item("state:M1003").sha256)

    def test_the_hash_changes_with_the_index_entry(self):
        data = make_data()
        before = Library(data).item("state:M1001").sha256
        path = data / "attack" / "index.json"
        index = json.loads(path.read_text(encoding="utf-8"))
        index["mitigations"]["M1001"]["name"] = "Another name"
        path.write_text(json.dumps(index), encoding="utf-8")
        after = Library(data)
        self.assertNotEqual(before, after.item("state:M1001").sha256)
        self.assertEqual(Library(make_data()).item("state:M1002").sha256, after.item("state:M1002").sha256)

    def test_the_content_and_rules_hashes_follow_the_files(self):
        base, written = Library(make_data()), Library(make_data(items={"state:M1001": SMALL}))
        self.assertNotEqual(base.content_sha256, written.content_sha256)
        self.assertNotEqual(base.rules_sha256, written.rules_sha256)
        self.assertEqual(Library(make_data()).content_sha256, base.content_sha256)
        self.assertEqual(len(SHIPPED.rules_sha256), 64)
        self.assertEqual(SHIPPED.attack_version, "20.1")

    def test_a_rules_change_changes_the_rules_hash(self):
        a = Library(make_data())
        b = Library(make_data(rules={"denied": 'terms = ["something"]\n'}))
        self.assertNotEqual(a.rules_sha256, b.rules_sha256)


class Folder(unittest.TestCase):
    def test_a_file_whose_name_is_not_an_id_of_the_library_is_reported_and_not_served(self):
        data = make_data(items={"state:M1001": SMALL})
        (data / "items" / "state.M9999.toml").write_text(SMALL, encoding="utf-8")
        (data / "items" / "notes.toml").write_text(SMALL, encoding="utf-8")
        library_ = Library(data)
        self.assertEqual(len(library_.problems), 2)
        self.assertTrue(all("not an ID of the library" in p for p in library_.problems))
        with self.assertRaises(UnknownId):
            library_.item("state:M9999")
        self.assertIsNotNone(library_.item("state:M1001").written)

    def test_a_link_is_not_followed(self):
        data = make_data()
        outside = tmp() / "outside.toml"
        outside.write_text(SMALL, encoding="utf-8")
        (data / "items").mkdir()
        os.symlink(outside, data / "items" / "state.M1001.toml")
        library_ = Library(data)
        self.assertIsNone(library_.item("state:M1001").written)
        self.assertTrue(any("not a plain file" in p for p in library_.problems))

    def test_a_linked_folder_is_not_followed(self):
        data = make_data()
        elsewhere = tmp() / "items"
        elsewhere.mkdir()
        (elsewhere / "state.M1001.toml").write_text(SMALL, encoding="utf-8")
        os.symlink(elsewhere, data / "items")
        library_ = Library(data)
        self.assertIsNone(library_.item("state:M1001").written)
        self.assertEqual(library_.problems, ["items: the folder is a link, which is not followed"])

    def test_a_record_is_read_from_the_records_folder_and_a_bad_one_gives_none(self):
        data = make_data(records={"state:M1001": '[[review]]\nreviewer = "person:b"\n', "state:M1002": "not toml ["})
        library_ = Library(data)
        self.assertEqual(library_.records("state:M1001"), {"review": [{"reviewer": "person:b"}]})
        self.assertEqual(library_.records("state:M1002"), {})
        self.assertEqual(library_.records("state:M1003"), {})

    def test_an_index_that_cannot_be_read_is_a_problem_and_no_item_is_made_up(self):
        data = make_data()
        (data / "attack" / "index.json").write_text("not json", encoding="utf-8")
        library_ = Library(data)
        self.assertTrue(library_.problems)
        self.assertEqual(len([i for i in library_.ids() if i.startswith(("state:M", "detect:T"))]), 0)

    def test_a_written_item_that_is_not_valid_toml_is_not_served(self):
        library_ = Library(make_data(items={"state:M1001": "claim = ["}))
        item = library_.item("state:M1001")
        self.assertIsNone(item.served)
        self.assertTrue(item.problems)
        self.assertEqual(item.section("claim")[1], [])


if __name__ == "__main__":
    unittest.main()
