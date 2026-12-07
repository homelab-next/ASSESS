"""The eleven fixed items: written, drafted by a model, each passing its checks and read-only."""
import re
import tomllib
import unittest

from attackassess import checks
from attackassess.files import DATA
from attackassess.library import FIXED, Library

from .support import design_block

LIBRARY = Library()


class Fixed(unittest.TestCase):
    def test_the_ids_of_the_items_folder_are_exactly_the_designs_block(self):
        listed = {re.split(r"\s{2,}", line.strip(), maxsplit=1)[0] for line in design_block("fixed-items")}
        files = {p.name[:-5].replace(".", ":", 1) for p in (DATA / "items").glob("*.toml")}
        self.assertEqual(files, listed)
        self.assertEqual(set(FIXED), listed)

    def test_each_passes_its_checks_is_read_only_and_is_a_models_draft(self):
        for item_id in FIXED:
            item = LIBRARY.item(item_id)
            with self.subTest(item=item_id):
                self.assertEqual(item.problems, [])
                self.assertIsNotNone(item.served)
                self.assertEqual(item.effect, "read-only")
                self.assertTrue(item.written["author"].startswith("model:"))
                self.assertEqual(item.missing, ("cadence", "csf") if item_id != "restore:claim" else ("cadence",))

    def test_each_proves_what_its_text_supports(self):
        # every fixed item reads a record or a state: it shows that something is in place, never that it works
        for item_id in FIXED:
            with self.subTest(item=item_id):
                self.assertEqual(LIBRARY.item(item_id).proves, "in-place")

    def test_each_pass_covers_the_place_its_claim_names(self):
        # a fixed table, not a reading of words: the phrase the claim and the pass must both hold
        place = {"state:verify-file-removed": "the device", "state:verify-host": "artefact",
                 "state:verify-credential-dead": "disabled or replaced", "restore:claim": "recovered files were read"}
        for item_id, phrase in place.items():
            item = LIBRARY.item(item_id)
            with self.subTest(item=item_id):
                self.assertIn(phrase, item.section("claim")[0].casefold())
                self.assertIn(phrase, item.section("pass", "any")[0].casefold())

    def test_the_credential_item_says_a_record_not_a_refusal(self):
        item = LIBRARY.item("state:verify-credential-dead")
        self.assertNotIn("refused", item.section("claim")[0])
        self.assertTrue(any("session" in line or "token" in line for line in item.unknown))
        self.assertTrue(any("sign-in" in e["what"] for e in item.evidence if e["id"] == "reach"))

    def test_each_requires_the_evidence_of_its_kind(self):
        want = {"state": ["observation", "reach"], "restore": ["record", "observation"],
                "sustain:watch": ["observation", "reach", "period"], "sustain:exit": ["record", "period"],
                "sustain:temporary": ["record", "observation"]}
        for item_id in FIXED:
            key = item_id if item_id.startswith("sustain") else item_id.split(":")[0]
            with self.subTest(item=item_id):
                self.assertEqual([e["id"] for e in LIBRARY.item(item_id).evidence if e["required"]], want[key])

    def test_the_words_of_evidence_toml_are_the_designs_block_and_the_rows_are_the_requirements(self):
        raw = tomllib.loads((DATA / "rules" / "evidence.toml").read_text(encoding="utf-8"))
        block = [re.split(r"\s{2,}", line.strip(), maxsplit=1) for line in design_block("evidence")]
        self.assertEqual(list(raw["words"].items()), [(w, d) for w, d in block])
        rows = [re.split(r"\s{2,}", line.strip(), maxsplit=1) for line in design_block("evidence-required")]
        self.assertEqual([(r["items"], r["words"]) for r in raw["required"]],
                         [([i.strip() for i in left.split(",")], words.split()) for left, words in rows])

    def test_no_text_of_a_fixed_item_holds_a_command_shape_or_a_product(self):
        for path in (DATA / "items").glob("*.toml"):
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if line.startswith("#"):
                    continue
                with self.subTest(file=path.name, line=number):
                    value = line.split("=", 1)[-1]
                    self.assertNotIn("command-shape", LIBRARY.screen.classes(value))
                    self.assertEqual(checks.denied_terms(value, LIBRARY.denied), [])

    def test_a_fixed_item_hash_follows_its_file(self):
        self.assertEqual(len({LIBRARY.item(i).sha256 for i in FIXED}), 11)


if __name__ == "__main__":
    unittest.main()
