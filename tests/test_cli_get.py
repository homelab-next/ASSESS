"""The command line by ID: text output."""
import re
import unittest
from pathlib import Path

from .support import make_data, run

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "items"


class Get(unittest.TestCase):
    def test_text_starts_with_the_status(self):
        code, out, _ = run("get", "state:M1032", "--section", "claim")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("status: "), out[:80])
        self.assertIn("Multi-factor Authentication", out)

    def test_a_platform_is_named_in_the_status(self):
        code, out, _ = run("get", "state:M1032", "--section", "claim", "--platform", "Windows")
        self.assertEqual((code, out.splitlines()[0]), (0, "status: skeleton (windows)"))

    def test_the_whole_item_says_what_is_not_written(self):
        code, out, _ = run("get", "state:M1032")
        self.assertEqual(code, 0)
        for name in ("claim", "proves", "evidence", "unknown"):
            self.assertIn(f"## {name}", out)
        code, out, _ = run("get", "state:M1032", "--section", "procedure")
        self.assertIn("nothing is written yet for: procedure", out)

    def test_a_fixed_item_is_drafted_and_has_its_procedure(self):
        code, out, _ = run("get", "state:verify-host", "--section", "procedure")
        self.assertEqual((code, out.splitlines()[0]), (0, "status: any=drafted"))
        self.assertIn("Look on the device", out)

    def test_an_unknown_id_exits_2_on_standard_error_and_substitutes_nothing(self):
        code, out, err = run("get", "state:M9999")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("state:M9999", err)
        self.assertNotIn("Traceback", err)
        code, out, err = run("get", "state:M1O32")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("nearest valid ID: state:M1032", err)
        self.assertEqual(run("get", "State:m1032")[0], 2)

    def test_unknown_section_and_platform_exit_2(self):
        self.assertEqual(run("get", "state:M1032", "--section", "nope")[0], 2)
        self.assertEqual(run("get", "state:M1032", "--platform", "plan9")[0], 2)

    def test_list_filters(self):
        code, out, _ = run("list", "--technique", "T1021.001")
        self.assertEqual(code, 0)
        self.assertIn("state:M1032 Multi-factor Authentication", out)
        self.assertIn("detect:T1021.001", out)
        self.assertEqual(run("list", "--status", "nope")[0], 2)
        self.assertEqual(run("list", "--kind", "plan")[0], 2)
        self.assertEqual(run("list", "--platform", "plan9")[0], 2)
        self.assertEqual(run("list", "--technique", "T10")[0], 2)
        self.assertEqual(run("list", "--mitigation", "state:M1032")[0], 2)
        self.assertEqual(len(run("list", "--kind", "state")[1].splitlines()), 44 + 7)
        self.assertEqual(run("list", "--mitigation", "M1032")[1].strip(), "state:M1032 Multi-factor Authentication")
        self.assertEqual(len(run("list", "--status", "drafted")[1].splitlines()), 11)

    def test_gaps_hash_and_check(self):
        code, out, _ = run("gaps")
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines()[:4], ["state: 44", "detect: 706", "restore: 0", "sustain: 0"])
        self.assertEqual(len(out.splitlines()), 4 + 44 + 706)
        code, out, _ = run("hash", "state:M1032")
        self.assertRegex(out, r'^sha256 = "[0-9a-f]{64}"\n$')
        self.assertRegex(run("hash", "rules")[1], r'^sha256 = "[0-9a-f]{64}"\n$')
        self.assertEqual(run("hash", "state:M9999")[0], 2)
        self.assertEqual(run("check"), (0, "clean\n", ""))

    def test_a_faulty_fixture_fails_the_check_by_its_id_and_never_a_path(self):
        data = make_data(items={"state:M1001": (FIXTURES / "denied-term.toml").read_text(encoding="utf-8")})
        code, out, err = run("check", "--data", str(data))
        self.assertEqual(code, 1)
        self.assertIn("state:M1001: ", out)
        self.assertIn("denied term 'splunk'", out)
        self.assertNotIn(str(data), out + err)

    def test_a_review_record_is_reported_as_ignored(self):
        library_hash = re.search(r'"([0-9a-f]{64})"', run("hash", "state:M1001", "--data", str(make_data()))[1])[1]
        data = make_data(records={"state:M1001": f'[[review]]\nsha256 = "{library_hash}"\nreviewer = "person:b"\nverdict = "pass"\n'})
        code, out, _ = run("check", "--data", str(data))
        self.assertEqual((code, out.splitlines()[0]), (0, "clean"))
        self.assertIn("ignored", out)
        self.assertIn("nothing is reviewed", out)

    def test_a_record_of_another_hash_is_a_problem(self):
        data = make_data(records={"state:M1001": '[[review]]\nsha256 = "00"\nreviewer = "person:b"\nverdict = "pass"\n'})
        code, out, _ = run("check", "--data", str(data))
        self.assertEqual(code, 1)
        self.assertIn("matches nothing here", out)

    def test_a_stray_file_in_items_is_a_problem(self):
        data = make_data()
        (data / "items").mkdir()
        (data / "items" / "state.M9999.toml").write_text('author = "x"\n', encoding="utf-8")
        code, out, _ = run("check", "--data", str(data))
        self.assertEqual(code, 1)
        self.assertIn("not an ID of the library", out)


if __name__ == "__main__":
    unittest.main()
