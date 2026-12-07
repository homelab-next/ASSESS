"""One printable line, a folded form for matching, a safe ID, and the readings of mitigation and technique IDs."""
import hashlib
import unittest

from attackassess import text


class OneLine(unittest.TestCase):
    def test_control_and_format_characters_are_removed(self):
        self.assertEqual(text.one_line("a​b‏c\x1b[0m d\x00e")[0], "abc[0m de")

    def test_new_lines_fold_to_one_space(self):
        self.assertEqual(text.one_line("a\nb\r\nc d\u0085e\t f"), ("a b c d e f", False))

    def test_it_never_returns_a_line_break(self):
        for value in ("a\nb", "\n\n", "x y", "\r"):
            self.assertNotRegex(text.one_line(value)[0], r"[\r\n  \x85]")

    def test_it_cuts_at_the_cap(self):
        self.assertEqual(text.one_line("x" * 500), ("x" * 300, True))
        self.assertEqual(text.one_line("x" * 10, cap=10), ("x" * 10, False))
        self.assertEqual(text.one_line("x" * 11, cap=10), ("x" * 10, True))

    def test_a_non_string_gives_nothing(self):
        for value in (None, 5, 1.5, ["a"], {"a": 1}, b"x"):
            self.assertEqual(text.one_line(value), ("", False))

    def test_a_compatibility_form_is_folded_and_a_lone_surrogate_dropped(self):
        self.assertEqual(text.one_line("ＡＢ")[0], "AB")
        self.assertEqual(text.one_line("a\udcffb")[0], "ab")


class Fold(unittest.TestCase):
    def test_case_spacing_and_hidden_characters_hide_nothing(self):
        self.assertEqual(text.fold("  Ig​NORE \n  Rules "), "ignore rules")
        self.assertEqual(text.fold(None), "")


class SafeId(unittest.TestCase):
    def test_a_plain_id_is_kept(self):
        self.assertEqual(text.safe_id("isolate-host@device:fs-02"), "isolate-host@device:fs-02")

    def test_a_text_with_a_space_or_new_line_is_hashed_and_always_to_the_same(self):
        for value in ("isolate host", "a\nb", "", "-starts-with-dash", "x" * 201, "a b"):
            got = text.safe_id(value)
            self.assertEqual(got, "x-" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16])
            self.assertEqual(text.safe_id(value), got)

    def test_two_ids_that_differ_in_a_hidden_character_differ(self):
        self.assertNotEqual(text.safe_id("a\x01b"), text.safe_id("a\x02b"))
        self.assertNotEqual(text.safe_id("ab"), text.safe_id("a​b"))

    def test_a_lone_surrogate_does_not_raise(self):
        self.assertTrue(text.safe_id("a\udcffb").startswith("x-"))


class Ids(unittest.TestCase):
    def test_a_mitigation_after_spaces_and_case(self):
        self.assertEqual(text.mitigation("m1032 "), "M1032")
        self.assertEqual(text.mitigation("\t M1032\t"), "M1032")

    def test_what_is_not_a_mitigation_reads_none(self):
        for value in ("M10320", "M103", "M1O32", "M1032​", "​M1032", "T1003", None, 1032, "m 1032", "M1032\n"):
            self.assertIsNone(text.mitigation(value), value)

    def test_a_technique(self):
        self.assertEqual(text.technique(" t1003.001 "), "T1003.001")
        self.assertEqual(text.technique("T1003"), "T1003")
        for value in ("T1003.01", "T10030", "T1003.0010", "T1003.", "t1003​", None, "M1032"):
            self.assertIsNone(text.technique(value), value)

    def test_the_digits_are_ascii(self):
        self.assertIsNone(text.mitigation("M١٢٣٤"))


if __name__ == "__main__":
    unittest.main()
