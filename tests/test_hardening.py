"""Small hardenings: a linked data folder is reported, an empty section is refused, only ASCII digits make an ID, a
hash does not follow the line endings of a checkout, and a refusal repeats no typed platform."""
import json
import os
import unittest

from attackassess import build
from attackassess.library import Library

from .support import REPO, make_data, run, tmp
from .test_build import bundle, by_name


class Links(unittest.TestCase):
    def test_a_linked_folder_is_reported_by_check(self):
        for folder in ("items", "rules", "records"):
            data = make_data()
            real = tmp()
            target = data / folder
            if target.exists():
                os.rename(target, real / folder)
            else:
                (real / folder).mkdir()
            os.symlink(real / folder, target)
            with self.subTest(folder=folder):
                code, out, err = run("check", "--data", str(data))
                self.assertEqual(code, 1, out + err)
                self.assertIn(f"{folder}: the folder is a link, which is not followed", out + err)

    def test_a_linked_file_in_records_is_reported(self):
        data = make_data()
        (data / "records").mkdir()
        outside = tmp() / "x.toml"
        outside.write_text("", encoding="utf-8")
        os.symlink(outside, data / "records" / "state.M1001.toml")
        code, out, err = run("check", "--data", str(data))
        self.assertEqual(code, 1, out + err)
        self.assertIn("records: state.M1001.toml: the file is a link, which is not followed", out + err)

    def test_the_shipped_library_has_no_link_problem(self):
        self.assertEqual(Library().problems, [])


class Small(unittest.TestCase):
    def test_an_empty_section_is_unknown_never_the_whole_item(self):
        code, out, _ = run("get", "state:M1032", "--section=", "--json")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["error"]["code"], "unknown-section")

    def test_other_scripts_digits_are_not_an_id(self):
        doc = bundle()
        for ref in by_name(doc, "Alpha Technique")["external_references"]:
            if ref.get("external_id") == "T1001":
                ref["external_id"] = "T١٠٠٣"
        with self.assertRaises(ValueError):
            build.index(doc)

    def test_a_refusal_repeats_no_typed_platform(self):
        for argv in (("get", "state:M1032", "--platform", "../typed-secret-value", "--json"),
                     ("list", "--platform", "../typed-secret-value", "--json")):
            code, out, err = run(*argv)
            with self.subTest(argv=argv):
                self.assertEqual(code, 2)
                self.assertNotIn("secret", out + err)
                self.assertIn("valid:", out)


class LineEndings(unittest.TestCase):
    def test_an_item_hash_is_the_same_whatever_the_line_endings(self):
        text = 'author = "model:test"\nclaim = "The control is in force."\n'
        hashes = set()
        for ending in ("\n", "\r\n", "\r"):
            data = make_data(items={"state:M1001": text.replace("\n", ending)})
            hashes.add(Library(data).item("state:M1001").sha256)
        self.assertEqual(len(hashes), 1)

    def test_the_checkout_keeps_lf(self):
        self.assertIn("eol=lf", (REPO / ".gitattributes").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
