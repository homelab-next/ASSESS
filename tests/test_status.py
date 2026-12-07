"""Computed status: from records that name a hash, never typed; a record in a data file authenticates nothing."""
import unittest
from pathlib import Path

from attackassess import status
from attackassess.library import Library

from .support import make_data

SOUND = (Path(__file__).resolve().parent / "fixtures" / "items" / "sound.toml").read_text(encoding="utf-8")
BAD = SOUND.replace("known difference", "known difference in splunk")
ID = "state:M1001"


def review(sha, who, verdict="pass"):
    return f'[[review]]\nsha256 = "{sha}"\nreviewer = "{who}"\ndate = "2026-12-01"\nverdict = "{verdict}"\n'


def test_record(sha, good=True, bad=True):
    return (f'[[test]]\nsha256 = "{sha}"\ntester = "person:t"\npassed_known_good = {str(good).lower()}\n'
            f'failed_known_bad = {str(bad).lower()}\n')


def lib(text=SOUND, records=None):
    return Library(make_data(items={ID: text} if text is not None else None, records=records))


def with_records(make, text=SOUND):
    """A library whose records are made from the item's own hash."""
    sha = lib(text).item(ID).sha256
    return lib(text, {ID: make(sha)})


class Of(unittest.TestCase):
    def test_no_file_is_skeleton(self):
        self.assertEqual(status.of(lib(None).item(ID), "windows", {}), "skeleton")

    def test_a_file_that_fails_is_rejected_on_every_platform(self):
        self.assertEqual(status.words_of(lib(BAD).item(ID), {}), {"linux": "rejected", "windows": "rejected"})

    def test_a_sound_file_is_drafted_on_the_platform_it_covers_only(self):
        self.assertEqual(status.words_of(lib().item(ID), {}), {"linux": "skeleton", "windows": "drafted"})

    def test_a_passing_review_by_another_person_in_a_data_file_authenticates_nothing(self):
        library = with_records(lambda sha: review(sha, "person:b"))
        item, records = library.item(ID), library.records(ID)
        self.assertEqual(status.of(item, "windows", records), "drafted")
        self.assertEqual(status.of(item, "windows", records, frozenset()), "drafted")
        self.assertEqual(status.of(item, "windows", records, frozenset({"state:M1002", "rules"})), "drafted")
        self.assertNotIn("reviewed", status.words_of(item, records).values())
        self.assertEqual(len(status.ignored(library)), 1)
        self.assertIn(ID, status.ignored(library)[0])
        self.assertIn("authenticates nothing", status.ignored(library)[0])

    def test_with_the_item_authenticated_by_the_caller_it_is_reviewed(self):
        library = with_records(lambda sha: review(sha, "person:b"))
        self.assertEqual(status.of(library.item(ID), "windows", library.records(ID), frozenset({ID})), "reviewed")
        self.assertEqual(status.ignored(library, frozenset({ID})), [])

    def test_the_author_a_model_or_a_bare_name_is_drafted_even_when_authenticated(self):
        for who in ("person:model", "person: MODEL ", "PERSON:model", "model:x", "somebody", "person:", "person:!!"):
            with self.subTest(who=who):
                text = SOUND.replace('author = "model:assistant"', 'author = "person:model"')
                library = with_records(lambda sha: review(sha, who), text)
                self.assertEqual(status.of(library.item(ID), "windows", library.records(ID), frozenset({ID})), "drafted")

    def test_a_fail_written_after_the_pass_decides(self):
        library = with_records(lambda sha: review(sha, "person:b") + review(sha, "person:c", "fail"))
        self.assertEqual(status.of(library.item(ID), "windows", library.records(ID), frozenset({ID})), "drafted")

    def test_a_persons_fail_is_not_cancelled_by_their_own_later_pass(self):
        library = with_records(lambda sha: review(sha, "person:b", "fail") + review(sha, "person:b"))
        self.assertEqual(status.of(library.item(ID), "windows", library.records(ID), frozenset({ID})), "drafted")

    def test_a_review_of_another_hash_is_drafted(self):
        library = lib(SOUND, {ID: review("0" * 64, "person:b")})
        self.assertEqual(status.of(library.item(ID), "windows", library.records(ID), frozenset({ID})), "drafted")

    def test_no_record_gives_tested_without_both_known_setups_and_authentication(self):
        both = lambda sha: review(sha, "person:b") + test_record(sha)
        library = with_records(both)
        item, records = library.item(ID), library.records(ID)
        self.assertEqual(status.of(item, "windows", records, frozenset({ID})), "tested")
        self.assertEqual(status.of(item, "windows", records), "drafted")
        for good, bad in ((True, False), (False, True), (False, False)):
            with self.subTest(good=good, bad=bad):
                library = with_records(lambda sha: review(sha, "person:b") + test_record(sha, good, bad))
                self.assertEqual(status.of(library.item(ID), "windows", library.records(ID), frozenset({ID})), "reviewed")
        library = with_records(lambda sha: test_record(sha))
        self.assertEqual(status.of(library.item(ID), "windows", library.records(ID), frozenset({ID})), "drafted")

    def test_a_later_test_that_fails_stands(self):
        library = with_records(lambda sha: review(sha, "person:b") + test_record(sha) + test_record(sha, True, False))
        self.assertEqual(status.of(library.item(ID), "windows", library.records(ID), frozenset({ID})), "reviewed")

    def test_a_record_that_is_not_a_table_or_is_bad_toml_changes_nothing(self):
        library = lib(SOUND, {ID: "not toml ["})
        self.assertEqual(status.of(library.item(ID), "windows", library.records(ID), frozenset({ID})), "drafted")
        self.assertEqual(status.of(lib().item(ID), "windows", None, frozenset({ID})), "drafted")


class Words(unittest.TestCase):
    def test_tier(self):
        self.assertEqual([status.tier(w) for w in ("skeleton", "rejected", "drafted", "reviewed", "tested")],
                         ["none", "none", "draft", "checked", "proven"])
        for word in ("anything-else", None, 5, ["tested"], "Drafted"):
            self.assertEqual(status.tier(word), "none")

    def test_weakest(self):
        self.assertEqual(status.weakest({"a": "reviewed", "b": "skeleton"}), "skeleton")
        self.assertEqual(status.weakest({"a": "reviewed", "b": "tested"}), "reviewed")
        self.assertEqual(status.weakest({"a": "drafted", "b": "made-up"}), "made-up")
        self.assertEqual(status.weakest({}), "skeleton")


class Rules(unittest.TestCase):
    def test_the_rules_are_drafted_and_a_review_in_a_file_raises_nothing(self):
        library = Library(make_data())
        self.assertEqual(status.of_rules(library), "drafted")
        library = Library(make_data(records={"rules": review(library.rules_sha256, "person:b")}))
        self.assertEqual(status.of_rules(library), "drafted")
        self.assertTrue(any("rules:" in line or "records: rules" in line for line in status.ignored(library)))

    def test_the_rules_are_reviewed_only_when_authenticated_and_the_hash_is_theirs(self):
        base = Library(make_data())
        library = Library(make_data(records={"rules": review(base.rules_sha256, "person:b")}))
        self.assertEqual(library.rules_sha256, base.rules_sha256, "records are not part of the rules hash")
        self.assertEqual(status.of_rules(library), "drafted")
        self.assertEqual(status.of_rules(library, frozenset({"rules"})), "reviewed")
        self.assertEqual(status.of_rules(library, frozenset({"state:M1001"})), "drafted")


if __name__ == "__main__":
    unittest.main()
