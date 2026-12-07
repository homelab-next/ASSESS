"""The command line by ID: library-answer/1."""
import json
import unittest
from pathlib import Path

from .support import REPO, make_data, run, tmp

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "items"
SOUND = (FIXTURES / "sound.toml").read_text(encoding="utf-8")


def answer(*args, **kw):
    code, out, err = run(*args, **kw)
    return code, json.loads(out), err


class Get(unittest.TestCase):
    def test_get_is_an_answer(self):
        code, found, _ = answer("get", "state:M1032", "--section", "claim", "--json")
        self.assertEqual(code, 0)
        self.assertEqual((found["schema"], found["library"], found["command"], found["ok"], found["private"]),
                         ("library-answer/1", "assess", "get", True, False))
        self.assertEqual(found["trust"]["scope"], "platform")
        self.assertEqual(set(found["trust"]["status"].values()), {"skeleton"})
        self.assertEqual(sorted(found["data"]), ["id", "kind", "missing", "platform", "section", "sha256", "text", "title"])
        self.assertTrue(found["data"]["text"])

    def test_a_rejected_item_serves_the_skeleton_and_says_why(self):
        data = make_data(items={"state:M1001": (FIXTURES / "pass-equals-fail.toml").read_text(encoding="utf-8")})
        code, found, _ = answer("get", "state:M1001", "--section", "claim", "--json", "--data", str(data))
        self.assertEqual(code, 0)
        self.assertEqual(set(found["trust"]["status"].values()), {"rejected"})
        self.assertIn("ATT&CK name (data)", found["data"]["text"])
        self.assertTrue(any("pass and fail say the same" in n for n in found["notes"]))

    def test_the_failures(self):
        code, found, _ = answer("get", "state:M9999", "--json")
        self.assertEqual((code, found["ok"], found["error"]["code"]), (2, False, "unknown-id"))
        self.assertIsInstance(found["error"]["nearest"], list)
        code, found, _ = answer("get", "state:M1O32", "--json")
        self.assertEqual(found["error"]["nearest"][0], "state:M1032")
        self.assertNotIn("data", found)
        self.assertEqual(answer("get", "State:m1032", "--json")[1]["error"]["code"], "unknown-id")
        self.assertEqual(answer("get", "state:M1032", "--section", "nope", "--json")[1]["error"]["code"], "unknown-section")
        self.assertEqual(answer("get", "state:M1032", "--platform", "plan9", "--json")[1]["error"]["code"],
                         "unknown-platform")

    def test_an_unknown_flag_is_refused_and_repeats_no_typed_value(self):
        code, found, _ = answer("get", "state:M1032", "--json", "--frobnicate=secretvalue")
        self.assertEqual((code, found["error"]["code"]), (2, "unknown-argument"))
        self.assertNotIn("secretvalue", json.dumps(found))
        code, found, _ = answer("--json", "nonsense")
        self.assertEqual((code, found["error"]["code"]), (2, "unknown-argument"))
        code, found, _ = answer("list", "--json", "--kind=secretvalue2", "--bogus")
        self.assertNotIn("secretvalue2", json.dumps(found))

    def test_a_data_folder_makes_the_answer_private_and_is_not_named(self):
        data = make_data()
        code, found, _ = answer("list", "--json", "--data", str(data))
        self.assertEqual((code, found["private"], found["data"]["total"]), (0, True, 3 + 5 + 11))
        self.assertNotIn(str(data), json.dumps(found))
        code, found, _ = answer("get", "state:M9999", "--json", "--data", str(data))
        self.assertTrue(found["private"])


class Others(unittest.TestCase):
    def test_list(self):
        code, found, _ = answer("list", "--technique", "T1021.001", "--json")
        self.assertIn("state:M1032", [i["id"] for i in found["data"]["items"]])
        self.assertEqual((found["data"]["more"], found["cut"]), (0, False))
        item = next(i for i in found["data"]["items"] if i["id"] == "state:M1032")
        self.assertEqual(set(item["status"].values()), {"skeleton"})
        self.assertEqual(item["kind"], "state")

    def test_list_by_kind_has_total_and_more(self):
        code, found, _ = answer("list", "--kind", "detect", "--json")
        self.assertEqual((found["data"]["total"], len(found["data"]["items"]), found["data"]["more"]), (706, 706, 0))
        self.assertEqual(sorted(found["data"]), ["items", "more", "total"])
        self.assertEqual(answer("list", "--kind", "exercise", "--json")[1]["error"]["code"], "bad-input")

    def test_gaps_counts_items_at_skeleton_by_kind(self):
        code, found, _ = answer("gaps", "--json")
        self.assertEqual(found["data"]["by_kind"], {"state": 44, "detect": 706, "restore": 0, "sustain": 0})
        self.assertEqual(found["data"]["total"], 750)
        data = make_data(items={"state:M1001": SOUND})
        code, found, _ = answer("gaps", "--json", "--data", str(data))
        self.assertNotIn("state:M1001", [i["id"] for i in found["data"]["items"]])
        self.assertEqual(found["data"]["by_kind"]["state"], 2 + 7, "two mitigations and the seven fixed items the folder does not write")

    def test_hash(self):
        code, found, _ = answer("hash", "state:M1032", "--json")
        self.assertRegex(found["data"]["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(answer("hash", "state:M9999", "--json")[0], 2)
        code, found, _ = answer("hash", "rules", "--json")
        self.assertEqual(found["data"]["id"], "rules")
        code, text, _ = run("hash", "rules")
        self.assertIn(found["data"]["sha256"], text)

    def test_check_with_a_faulty_fixture_names_the_id(self):
        data = make_data(items={"state:M1001": (FIXTURES / "command-shape.toml").read_text(encoding="utf-8")})
        code, found, _ = answer("check", "--json", "--data", str(data))
        self.assertEqual((code, found["error"]["code"]), (1, "rejected"))
        self.assertTrue(all(p.startswith("state:M1001: ") for p in found["error"]["problems"]))
        code, found, _ = answer("check", "--json")
        self.assertEqual((code, found["data"]["problems"], found["data"]["items"], found["data"]["written"]), (0, [], 761, 11))


class Clean(unittest.TestCase):
    CASES = [("get", "state:M1032", "--json"), ("get", "state:M9999", "--json"), ("list", "--json"), ("gaps", "--json"),
             ("hash", "state:M1032", "--json"), ("check", "--json"), ("get", "state:M1032", "--bogus", "--json")]
    MALFORMED = [(), ("get",), ("get", "--json"), ("get", "x", "y"), ("list", "--kind"), ("list", "--status", "--json"),
                 ("hash",), ("hash", "--json"), ("check", "extra"), ("check", "--data"), ("get", "state:M1032", "--section"),
                 ("--json",), ("bogus",), ("bogus", "--json"), ("get", "state:M1032", "--platform", "--json"),
                 ("list", "--technique", "--json"), ("gaps", "--limit", "3"), ("get", "\x00"), ("get", "a" * 5000),
                 ("get", "state:M1032", "--data", "/nonexistent/folder", "--json"), ("-h", "--json")]

    def test_no_traceback_home_or_working_directory(self):
        elsewhere = tmp()
        for argv in self.CASES:
            code, out, err = run(*argv, cwd=elsewhere)
            for text in (out, err):
                self.assertNotIn("Traceback", text)
                self.assertNotIn(str(Path.home()), text)
                self.assertNotIn(str(elsewhere), text)
                self.assertNotIn(str(REPO), text)

    def test_no_traceback_on_standard_output_for_twenty_malformed_command_lines(self):
        self.assertEqual(len(self.MALFORMED), 21)
        for argv in self.MALFORMED:
            try:
                code, out, err = run(*argv)
            except ValueError:      # a NUL cannot be an argument of a process
                continue
            with self.subTest(argv=argv[:3]):
                self.assertNotIn("Traceback", out + err)
                self.assertIn(code, (0, 2), (code, err[-200:]))

    def test_an_internal_error_prints_no_traceback_unless_asked(self):
        import contextlib
        import io
        import os
        from unittest import mock
        from attackassess import cli
        for flag, shown in ((None, False), ("1", True)):
            err = io.StringIO()
            env = {"ASSESSPLAN_DEBUG": flag} if flag else {}
            with mock.patch.dict(os.environ, env), mock.patch.dict(cli.RUNNERS, {"list": mock.Mock(side_effect=OSError("x"))}), \
                    contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                code = cli.main(["list"])
            self.assertEqual(code, 1)
            self.assertEqual("Traceback" in err.getvalue(), shown, err.getvalue())
            self.assertNotIn(str(REPO), err.getvalue() if not shown else "")

    def test_the_same_bytes_under_another_environment(self):
        other = {"TZ": "Pacific/Kiritimati", "LC_ALL": "C", "LANG": "C", "PYTHONHASHSEED": "7", "HOME": str(tmp())}
        for argv in self.CASES:
            self.assertEqual(run(*argv), run(*argv, env=other, cwd=tmp()), argv)


class ClosedPipe(unittest.TestCase):
    def test_a_reader_that_goes_away_gives_no_traceback_and_no_failure(self):
        import os
        import subprocess
        import sys
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO)}
        for argv in (("catalogue", "--json"), ("list", "--json"), ("list",)):
            with self.subTest(argv=argv):
                proc = subprocess.Popen([sys.executable, "-B", "-m", "attackassess", *argv], stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, env=env, cwd=REPO)
                proc.stdout.read(10)
                proc.stdout.close()
                err = proc.stderr.read().decode("utf-8")
                self.assertEqual(proc.wait(timeout=60), 0, err)
                self.assertEqual(err, "")


if __name__ == "__main__":
    unittest.main()
