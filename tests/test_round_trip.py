"""Task 28: the round trip with the real siblings, read only. Where CLEAR and HARDEN are beside this repository, for each of CLEAR's
shipped scenarios: CLEAR's plan, the plan HARDEN makes from it, and the ASSESS plan made from the two (exit 0 or 3, and the
linter agrees); every claim of the hand-over and every measure of HARDEN's plan is in the register; the plan then folds and hands
back with no result (every check not run, exit 3), and with a stated result for every check (the exit is 0 only when every check
stands as a stated pass).

The siblings are run as subprocesses with bytecode off and are never written: a snapshot of their files is taken before and
after. The stored fixtures (`tests/fixtures/clear`, `harden`) are compared with what the siblings write now; a difference is
a note that names the scenario on standard error, never a failure. Skipped where the siblings are not there."""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from attackassess import contract, results, text

from . import support

REPO = support.REPO
CLEAR = REPO.parent / "CLEAR"
HARDEN = REPO.parent / "HARDEN"
AS_OF = "2026-12-07"
HERE = Path(__file__).resolve().parent
PRESENT = (CLEAR / "attackclear").is_dir() and (HARDEN / "attackharden").is_dir()


def snapshot(folder):
    """{relative path: (size, modified)} of every file below a folder but its bytecode and its repository's own folder."""
    found = {}
    for place, folders, names in os.walk(folder):
        folders[:] = [f for f in folders if f not in ("__pycache__", ".git")]
        for name in names:
            path = Path(place) / name
            stat = path.stat()
            found[str(path.relative_to(folder))] = (stat.st_size, stat.st_mtime_ns)
    return found


def sibling(folder, module, *argv):
    """(exit code, stdout bytes) of one command of a sibling, run in its own folder without writing bytecode."""
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(folder)}
    for name in ("FAMILY_PRIVATE_DIR",):
        env.pop(name, None)
    done = subprocess.run([sys.executable, "-B", "-m", module, *argv], capture_output=True, cwd=str(folder), env=env, timeout=300)
    return done.returncode, done.stdout


def note(text_):
    sys.stderr.write("round trip note: " + text_ + "\n")


@unittest.skipUnless(PRESENT, "CLEAR and HARDEN are not both beside this repository")
class RoundTrip(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.before = (snapshot(CLEAR), snapshot(HARDEN))
        cls.work = support.tmp()
        cls.names = sorted(p.name for p in (CLEAR / "attackclear" / "data" / "scenarios").iterdir() if p.is_dir())
        cls.made = {}
        for name in cls.names:
            clear_code, clear_bytes = sibling(CLEAR, "attackclear", "plan", f"attackclear/data/scenarios/{name}", "--person-authored",
                                              "--json", "--as-of", AS_OF)
            found = {"clear_code": clear_code}
            if clear_code == 0:
                (cls.work / f"{name}.clear.json").write_bytes(clear_bytes)
                harden_code, harden_bytes = sibling(HARDEN, "attackharden", "plan", "--from", str(cls.work / f"{name}.clear.json"),
                                                    "--format", "json", "--as-of", AS_OF)
                found["harden_code"] = harden_code
                if harden_code in (0, 3):
                    (cls.work / f"{name}.harden.json").write_bytes(harden_bytes)
            cls.made[name] = found

    @classmethod
    def tearDownClass(cls):
        after = (snapshot(CLEAR), snapshot(HARDEN))
        support.release(cls.work)
        if after != cls.before:
            raise AssertionError("a sibling's folder was written to")

    def files(self, name):
        return str(self.work / f"{name}.clear.json"), str(self.work / f"{name}.harden.json")

    def planned(self, name):
        clear, harden = self.files(name)
        code, out, err = support.run("plan", "--from", clear, "--harden", harden, "--as-of", AS_OF, "--format", "json")
        self.assertIn(code, (0, 3), name + " " + err[:200])
        path = self.work / f"{name}.plan.json"
        path.write_text(out, encoding="utf-8")
        return str(path), json.loads(out)

    def test_each_scenario_of_clear_gives_an_assess_plan_and_the_linter_agrees(self):
        made = 0
        for name in self.names:
            with self.subTest(scenario=name):
                if self.made[name]["clear_code"] != 0 or self.made[name].get("harden_code") not in (0, 3):
                    note(f"{name}: a sibling gave no plan ({self.made[name]}); the scenario is left out")
                    continue
                path, plan = self.planned(name)
                clear, harden = self.files(name)
                code, out, err = support.run("lint", path, "--from", clear, "--harden", harden, "--as-of", AS_OF)
                self.assertIn(code, (0, 3), out[:300])
                self.assertEqual(plan["schema"], "assess-plan/1")
                made += 1
        self.assertGreaterEqual(made, 8)

    def test_every_claim_of_the_hand_over_and_every_measure_is_in_the_register(self):
        for name in self.names:
            if self.made[name].get("harden_code") not in (0, 3):
                continue
            with self.subTest(scenario=name):
                _, plan = self.planned(name)
                clear, harden = (json.loads(Path(p).read_text(encoding="utf-8")) for p in self.files(name))
                register = plan["claims"]
                keyed = {(c["library"], c["source"], c["target"], c["text"]) for c in register}
                for claim in clear["handover"]["assess"]["claims"]:
                    shown = (text.one_line(claim["claim"], 10 ** 9)[0], text.safe_id(claim["target"]))
                    self.assertTrue(any(c[0] == "clear" and c[1] == "clear:claims" and (c[3], c[2]) == shown or
                                        (c[0] == "clear" and c[1] == "clear:claims" and c[2] == shown[1] and c[3].startswith("x-"))
                                        for c in keyed), (name, claim["target"]))
                for row in harden["handover"]["assess"]:
                    self.assertTrue(any(c[0] == "harden" and c[1] == "harden:assess" and c[2] == row["subject"] for c in keyed),
                                    (name, row["subject"]))
                for measure in harden["measures"]:
                    self.assertTrue(any(c[0] == "harden" and c[2] == measure["mitigation"] for c in keyed),
                                    (name, measure["mitigation"]))

    def test_the_plan_folds_with_no_result_and_hands_back_with_every_check_not_run(self):
        for name in self.names:
            if self.made[name].get("harden_code") not in (0, 3):
                continue
            with self.subTest(scenario=name):
                path, plan = self.planned(name)
                checks = [s for s in plan["steps"] if s["ref"] is not None]
                code, out, _ = support.run("fold", path, "--json")
                self.assertEqual(code, 0)
                counts = json.loads(out)["data"]["counts"]
                self.assertEqual(counts, {"pass-stated": 0, "fail": 0, "unknown": 0, "stale": 0, "not-run": len(checks)})
                code, out, _ = support.run("handback", path)
                self.assertEqual(code, 3)
                document = json.loads(out)
                self.assertEqual(document["close"]["open"], len(checks))
                self.assertEqual(document["plan_sha256"], plan["sha256"])
                self.assertEqual(len(document["holds"]), len(checks))
                self.assertNotIn("release", json.dumps(document))

    def test_a_stated_result_for_every_check_folds_and_the_exit_is_0_only_when_each_stands(self):
        for name in self.names[:4]:
            if self.made[name].get("harden_code") not in (0, 3):
                continue
            with self.subTest(scenario=name):
                path, plan = self.planned(name)
                folder = self.work / f"{name}.results"
                folder.mkdir()
                checks = [s for s in plan["steps"] if s["ref"] is not None]
                for number, step in enumerate(checks):
                    body = results.template(plan, step["id"])
                    body = (body.replace('result = ""', 'result = "pass"').replace('scope = ""', 'scope = "whole"')
                            .replace('runner = ""', 'runner = "person:example"').replace('started = ""', 'started = "2026-12-08T09:00:00Z"')
                            .replace('ended = ""', 'ended = "2026-12-08T09:30:00Z"').replace('locator = ""', 'locator = "loc-1"'))
                    (folder / f"r{number:04d}.toml").write_text(body, encoding="utf-8")
                code, out, _ = support.run("fold", path, str(folder), "--json")
                self.assertEqual(code, 0)
                counts = json.loads(out)["data"]["counts"]
                self.assertEqual(counts["not-run"] + counts["stale"] + counts["fail"], 0)
                self.assertEqual(counts["pass-stated"] + counts["unknown"], len(checks))
                code, out, _ = support.run("handback", path, str(folder))
                self.assertEqual(code, 0 if counts["pass-stated"] == len(checks) else 3)

    def test_the_stored_fixtures_are_what_the_siblings_write_or_a_note_names_the_scenario(self):
        for name in sorted(p.stem for p in (HERE / "fixtures" / "clear").glob("*.json")):
            with self.subTest(scenario=name):
                if not (CLEAR / "attackclear" / "data" / "scenarios" / name).is_dir():
                    note(f"{name}: CLEAR no longer ships this scenario")
                    continue
                code, fresh = sibling(CLEAR, "attackclear", "plan", f"attackclear/data/scenarios/{name}", "--person-authored", "--json")
                if code != 0 or fresh != (HERE / "fixtures" / "clear" / f"{name}.json").read_bytes():
                    note(f"{name}: the stored CLEAR plan is not what CLEAR writes now")
                code, fresh = sibling(HARDEN, "attackharden", "plan", "--from", str(HERE / "fixtures" / "clear" / f"{name}.json"),
                                      "--format", "json")
                stored = HERE / "fixtures" / "harden" / f"{name}.json"
                if stored.is_file() and (code != 0 or fresh != stored.read_bytes()):
                    note(f"{name}: the stored HARDEN plan is not what HARDEN writes now")


if __name__ == "__main__":
    unittest.main()
