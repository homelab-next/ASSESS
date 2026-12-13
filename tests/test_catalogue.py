"""The catalogue: every item as a library-catalogue/1 snapshot."""
import json
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

from attackassess import catalogue, contract
from attackassess.library import Item, Library

from .support import make_data, run

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "items"
STRAT2TASK = Path(__file__).resolve().parent.parent.parent / "Strat2Task"
SOUND = (FIXTURES / "sound.toml").read_text(encoding="utf-8")
BAD = (FIXTURES / "denied-term.toml").read_text(encoding="utf-8")
LIBRARY = Library()
FOUND = catalogue.build(LIBRARY)


class Build(unittest.TestCase):
    def test_top_keys(self):
        self.assertEqual(sorted(FOUND), ["content_sha256", "items", "library", "schema", "version", "vocab"])
        self.assertEqual((FOUND["schema"], FOUND["library"]), ("library-catalogue/1", "assess"))
        self.assertEqual(catalogue.rejected(LIBRARY), [])

    def test_taken_only_with_a_date_and_the_content_hash_ignores_it(self):
        found = catalogue.build(LIBRARY, "2026-12-06")
        self.assertEqual(found["taken"], "2026-12-06")
        self.assertEqual(found["content_sha256"], FOUND["content_sha256"])
        for bad in ("6 December", "2026-02-30", "2025-02-29", "2026-13-01", "", 5):
            with self.assertRaises(ValueError):
                catalogue.build(LIBRARY, bad)

    def test_content_hash_is_the_hash_without_itself_and_taken(self):
        body = {k: v for k, v in catalogue.build(LIBRARY, "2026-12-06").items() if k not in ("content_sha256", "taken")}
        self.assertEqual(contract.sha256(body), FOUND["content_sha256"])

    def test_one_item_for_every_id_with_every_key(self):
        ids = [i["id"] for i in FOUND["items"]]
        self.assertEqual(ids, list(LIBRARY.ids()))
        self.assertEqual(len(ids), 761)
        for item in FOUND["items"]:
            self.assertEqual(sorted(item), sorted(["id", "kind", "title", "sections", "status", "sha256", "action_effect",
                                                   "proves"]))
            self.assertIn(item["kind"], ("state", "detect", "restore", "sustain"))
            self.assertEqual(item["action_effect"], "read-only")
            self.assertEqual(item["proves"], "in-place")
            self.assertTrue({"claim", "proves", "evidence", "unknown"} <= set(item["sections"]))
            self.assertRegex(item["sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(set(item["status"].values()) <= {"skeleton", "drafted"})
        fixed = next(i for i in FOUND["items"] if i["id"] == "state:verify-host")
        self.assertEqual(fixed["status"], {"any": "drafted"})
        self.assertIn("procedure", fixed["sections"])

    def test_a_skeleton_names_the_platforms_in_lower_case(self):
        item = next(i for i in FOUND["items"] if i["id"] == "state:M1032")
        self.assertIn("windows", item["status"])
        self.assertEqual(set(item["status"].values()), {"skeleton"})

    def test_an_item_whose_effect_word_is_unknown_is_destructive(self):
        for word in ("sideways", "", None, 7, "READ-ONLY"):
            with mock.patch.object(Item, "effect", new_callable=mock.PropertyMock, return_value=word):
                self.assertEqual(catalogue.action_effect(LIBRARY.item("state:M1032")), "destructive", word)
        for word in ("read-only", "changes", "destructive"):
            with mock.patch.object(Item, "effect", new_callable=mock.PropertyMock, return_value=word):
                self.assertEqual(catalogue.action_effect(LIBRARY.item("state:M1032")), word)

    def test_a_rejected_item_is_left_out(self):
        library = Library(make_data(items={"state:M1001": BAD}))
        self.assertEqual(catalogue.rejected(library), ["state:M1001"])
        found = catalogue.build(library)
        self.assertNotIn("state:M1001", [i["id"] for i in found["items"]])
        self.assertEqual(len(found["items"]), len(library.ids()) - 1)

    def test_a_written_item_lists_its_sections_and_its_hash(self):
        found = catalogue.build(Library(make_data(items={"state:M1001": SOUND})))
        item = next(i for i in found["items"] if i["id"] == "state:M1001")
        self.assertIn("procedure", item["sections"])
        self.assertEqual(item["status"], {"linux": "skeleton", "windows": "drafted"})

    def test_it_holds_no_text_of_a_section_and_no_private_path(self):
        text = json.dumps(FOUND)
        self.assertNotIn("ATT&CK name (data)", text)
        self.assertNotIn("Look on the device", text)
        self.assertLess(len(text), 400_000)


class Command(unittest.TestCase):
    def test_the_command(self):
        code, out, _ = run("catalogue", "--json")
        found = json.loads(out)
        self.assertEqual((code, found["schema"], len(found["items"])), (0, "library-catalogue/1", 761))
        self.assertNotIn("taken", found)
        self.assertEqual(found, FOUND)
        self.assertEqual(json.loads(run("catalogue", "--json", "--date", "2026-12-06")[1])["taken"], "2026-12-06")

    def test_a_date_that_cannot_be_read_exits_2_and_prints_nothing(self):
        for bad in ("yesterday", "2026-13-45", "2026-02-30", "2025-02-29", "0000-01-01"):
            code, out, err = run("catalogue", "--json", "--date", bad)
            self.assertEqual((code, out), (2, ""), bad)
            self.assertTrue(err)
        self.assertEqual(run("catalogue", "--json", "--date", "2024-02-29")[0], 0)

    def test_exit_3_where_an_item_is_rejected(self):
        data = make_data(items={"state:M1001": BAD})
        code, out, err = run("catalogue", "--json", "--data", str(data))
        self.assertEqual(code, 3)
        self.assertNotIn("state:M1001", [i["id"] for i in json.loads(out)["items"]])
        self.assertIn("state:M1001", err)
        self.assertNotIn(str(data), err)

    def test_a_private_folder_in_the_environment_changes_no_byte(self):
        base = run("catalogue", "--json")
        for name in ("FAMILY_PRIVATE_DIR", "ASSESS_CONTEXT"):
            self.assertEqual(run("catalogue", "--json", env={name: "/nonexistent/folder"}), base)

    def test_it_takes_no_context(self):
        code, out, _ = run("catalogue", "--json", "--context", "somewhere")
        self.assertEqual((code, json.loads(out)["error"]["code"]), (2, "unknown-argument"))

    def test_strat2task_accepts_it(self):
        if not STRAT2TASK.is_dir():
            self.skipTest("Strat2Task is not beside this repository")
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(STRAT2TASK))
        try:
            from strat2task import catalogue as theirs
            from strat2task import model as their_model
        finally:
            sys.path.remove(str(STRAT2TASK))
        self.assertEqual(theirs.problems(FOUND), [])
        self.assertEqual(theirs.problems(catalogue.build(LIBRARY, "2026-12-06")), [])
        self.assertIn("assess", their_model.SNAPSHOT_LIBRARIES)     # the libraries whose snapshot Strat2Task takes; it was catalogue.LIBRARIES


if __name__ == "__main__":
    unittest.main()
