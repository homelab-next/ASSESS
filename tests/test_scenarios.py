"""The eleven shipped scenarios (design 10): each plans as its `expect.toml` says, the linter agrees, and every mutation is
refused with the invariant it names."""
import json
import tomllib
import unittest

from attackassess import contract, scenarios
from attackassess.files import DATA

from .planning import LIBRARY, SCENARIOS as REAL
from .support import REPO, run

HAND_MADE = ("hostile-handover", "empty-handover", "clear-only", "harden-only", "mismatched-pair", "undetected-not-stated")
NAMES = sorted(REAL + HAND_MADE)
NOTHING_TO_PLAN = ("empty-handover",)


def folder(name):
    return DATA / "scenarios" / name


def expect(name):
    return tomllib.loads((folder(name) / "expect.toml").read_text(encoding="utf-8"))


class Shipped(unittest.TestCase):
    def test_the_eleven_are_there(self):
        self.assertEqual(scenarios.names(LIBRARY), NAMES)

    def test_every_scenario_passes(self):
        for name in NAMES:
            with self.subTest(scenario=name):
                self.assertEqual(scenarios.run(LIBRARY, name), [])

    def test_the_command_runs_them_all(self):
        code, out, err = run("scenarios")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual([line.split(":")[0] for line in out.splitlines()], NAMES)
        self.assertNotIn("FAILED", out)
        code, out, _ = run("scenarios", "--json")
        self.assertEqual(code, 0)
        self.assertEqual([r["name"] for r in json.loads(out)["data"]["scenarios"]], NAMES)

    def test_every_stored_input_plan_is_sealed_with_its_own_hash(self):
        for name in NAMES:
            for file, schema in (("clear-plan.json", "clear-plan/1"), ("harden-plan.json", "harden-plan/1")):
                path = folder(name) / file
                if not path.exists():
                    continue
                document = json.loads(path.read_bytes())
                self.assertEqual(document["schema"], schema, name)
                self.assertEqual(document["sha256"], contract.sha256({k: v for k, v in document.items() if k != "sha256"}),
                                 f"{name}/{file}")

    def test_the_five_made_by_the_libraries_are_stored_as_they_wrote_them(self):
        for name in REAL:
            for side, file in (("clear", "clear-plan.json"), ("harden", "harden-plan.json")):
                self.assertEqual((folder(name) / file).read_bytes(),
                                 (REPO / "tests" / "fixtures" / side / f"{name}.json").read_bytes(), f"{name}/{file}")

    def test_a_scenario_with_anything_to_plan_has_eight_mutations_of_five_invariants(self):
        for name in NAMES:
            rows = expect(name).get("mutation", [])
            if name in NOTHING_TO_PLAN:
                continue
            with self.subTest(scenario=name):
                self.assertGreaterEqual(len(rows), 8)
                self.assertLessEqual(len(rows), 12)
                self.assertGreaterEqual(len({r["expect"] for r in rows}), 5)

    def test_every_expect_names_the_invariant_it_checks(self):
        for name in NAMES:
            self.assertIn("exit", expect(name), name)
            for row in expect(name).get("mutation", []):
                self.assertRegex(row["expect"], r"^I(0[1-9]|[12]\d)$", name)

    def test_the_hostile_one_is_incomplete_and_shows_no_planted_text(self):
        self.assertEqual(expect("hostile-handover")["exit"], 3)
        self.assertTrue(expect("hostile-handover").get("withheld"))

    def test_an_unknown_scenario_is_a_bad_input(self):
        self.assertTrue(scenarios.run(LIBRARY, "no-such-one"))
        self.assertTrue(scenarios.run(LIBRARY, "../x"))
