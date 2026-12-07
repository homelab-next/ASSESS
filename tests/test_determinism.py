"""The same input gives the same bytes: in fresh processes under other hash seeds, time zones, locales and working folders,
and for any order of the lists of the inputs."""
import unittest

from attackassess import render, scenarios

from .planning import LIBRARY
from .support import REPO, run, tmp
from .test_scenarios import NAMES, folder


def args(name):
    base = folder(name)
    out = ["plan"]
    if (base / "clear-plan.json").exists():
        out += ["--from", str(base / "clear-plan.json")]
    if (base / "harden-plan.json").exists():
        out += ["--harden", str(base / "harden-plan.json")]
    return out + ["--as-of", "2026-12-07"]


class Processes(unittest.TestCase):
    def test_the_same_bytes_from_fresh_processes_under_other_surroundings(self):
        elsewhere = tmp()
        settings = [{"PYTHONHASHSEED": "0"}, {"PYTHONHASHSEED": "1"}, {"PYTHONHASHSEED": "random", "TZ": "Pacific/Kiritimati"},
                    {"PYTHONHASHSEED": "random", "LC_ALL": "tr_TR.UTF-8", "LANG": "tr_TR.UTF-8"},
                    {"PYTHONHASHSEED": "random", "HOME": str(elsewhere), "TZ": "America/St_Johns"}]
        for name in ("phished-workstation", "hostile-handover", "mismatched-pair"):
            for form in ("--json", "--format=md"):
                seen = set()
                for env in settings:
                    code, out, err = run(*args(name), form, env=env, cwd=elsewhere)
                    self.assertIn(code, (0, 3), (name, env, err))
                    self.assertEqual(err, "")
                    seen.add(out)
                self.assertEqual(len(seen), 1, (name, form))


class Shuffles(unittest.TestCase):
    def test_every_list_of_both_inputs_in_another_order_gives_the_same_plan(self):
        for name in NAMES:
            with self.subTest(scenario=name):
                self.assertEqual([l for l in scenarios.run(LIBRARY, name) if "shuffle" in l or "second run" in l], [])

    def test_the_mixing_really_changes_the_bytes_of_the_input(self):
        raw = (folder("phished-workstation") / "clear-plan.json").read_bytes()
        self.assertNotEqual(scenarios.mixed(raw, 0), raw)
        self.assertNotEqual(scenarios.mixed(raw, 0), scenarios.mixed(raw, 1))
        self.assertEqual(scenarios.mixed(raw, 0), scenarios.mixed(raw, 0))
