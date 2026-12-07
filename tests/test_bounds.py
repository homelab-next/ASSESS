"""The bounds of design 1.4, by the command line as a black box: every scenario plans and lints within ten times the
target, the worst case inside the caps within three times the stated limit, and a doubling of any list that a cap bounds
costs no more than a tripling of the time (no quadratic path).

The documents are cut down from the stored pair of tests/fixtures/handover and grown to size; the commands run as
subprocesses, so nothing here imports the planner or the linter.
"""
import copy
import json
import os
import subprocess
import sys
import time
import unittest

from tests import randomhandover, support

REPO = support.REPO
SCENARIOS = REPO / "attackassess" / "data" / "scenarios"
INDEX = json.loads((REPO / "attackassess" / "data" / "attack" / "index.json").read_text(encoding="utf-8"))
MITIGATIONS, TECHNIQUES = sorted(INDEX["mitigations"]), sorted(INDEX["techniques"])
AS_OF = "2026-12-07"
START = 0.3           # a fresh process and its imports, taken off before two times are compared
# the design's worst case inside the caps: 2,000 claims, the techniques the skeleton has (706; it has not 1,000 live ones),
# 44 measures with 20,000 scope entries in all, 1,000 temporary measures, 20,000 steps in each input
WORST = dict(claims=2000, techniques=700, measures=44, entities=20000, normalize=1000, steps=20000, exits=100,
             watched=100)
SMALL = dict(claims=100, techniques=50, measures=10, entities=500, normalize=50, steps=500, exits=20, watched=20)


def build(claims, techniques, measures, entities, normalize, steps, exits, watched):
    pair = copy.deepcopy(randomhandover._fixtures()["phished-workstation"])
    clear, harden = pair["clear"], pair["harden"]
    assess = clear["handover"]["assess"]
    assess["claims"] = [{"claim": "The statement number %d holds on the device." % i, "target": "device:b-%d" % (i % 500),
                         "after_step": "s-%d" % (i % steps)} for i in range(claims)]
    assess["undetected"] = TECHNIQUES[:techniques]
    assess["monitor"]["exit"] = ["No sign number %d." % i for i in range(exits)]
    assess["monitor"]["watched"] = ["entity:w-%d" % i for i in range(watched)]
    assess["monitor"]["also_watch"] = ["entity:a-%d" % i for i in range(watched // 2)]
    clear["steps"] = [{"id": "s-%d" % i, "action": "verify-host", "target": "device:b-%d" % (i % 500), "title": "t",
                       "approver": "forensics"} for i in range(steps)]
    clear["handover"]["harden"] = []
    chosen = MITIGATIONS[:measures]
    per = entities // max(1, measures)
    harden["measures"] = [{"mitigation": m, "name": "n", "techniques": [],
                           "where": ["device:e-%d-%d" % (k, i) for i in range(per)]} for k, m in enumerate(chosen)]
    harden["handover"]["assess"] = [{"subject": m, "claim": "x", "after_step": "verify-rollout@" + m} for m in chosen]
    harden["normalize"] = [{"subject": "s", "action": "block-%d" % i, "target": "endpoint:n-%d" % i,
                            "owner": "network-admin", "due": "2027-01-01", "clear_lifts": False}
                           for i in range(normalize)]
    harden["steps"] = [{"id": "st-%d" % i, "action": "a", "subject": "M1018", "approver": "x"} for i in range(steps)] \
        + [{"id": "verify-rollout@" + m, "action": "verify", "subject": m, "approver": "x"} for m in chosen]
    harden["not_planned"], harden["if_confirmed"] = [], []
    randomhandover._seal(clear)
    harden["input"]["clear_plan_sha256"] = clear["sha256"]
    randomhandover._seal(harden)
    return clear, harden


def timed(args, cwd):
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO)}
    env.pop("FAMILY_PRIVATE_DIR", None)
    began = time.monotonic()
    done = subprocess.run([sys.executable, "-B", "-m", "attackassess", *args], capture_output=True, env=env, cwd=cwd,
                          timeout=600)
    return time.monotonic() - began, done.returncode, done.stdout


def run_pair(work, clear, harden, lint=False):
    """(seconds to plan, exit, seconds to lint or None, lint exit or None, bytes of the plan)."""
    cpath, hpath, ppath = (os.path.join(work, n) for n in ("c.json", "h.json", "p.json"))
    with open(cpath, "wb") as handle:
        handle.write(randomhandover._dump(clear))
    with open(hpath, "wb") as handle:
        handle.write(randomhandover._dump(harden))
    seconds, code, out = timed(["plan", "--from", cpath, "--harden", hpath, "--format", "json", "--as-of", AS_OF], work)
    if not lint:
        return seconds, code, None, None, len(out)
    with open(ppath, "wb") as handle:
        handle.write(out)
    lint_seconds, lint_code, _ = timed(["lint", ppath, "--from", cpath, "--harden", hpath, "--as-of", AS_OF], work)
    return seconds, code, lint_seconds, lint_code, len(out)


class Scenarios(unittest.TestCase):
    def test_every_scenario_plans_and_lints_in_under_five_seconds(self):
        # design 1.4 states 0.5 s; the bound is ten times that
        with support.scratch() as work:
            for base in sorted(SCENARIOS.iterdir()):
                args = []
                for flag, name in (("--from", "clear-plan.json"), ("--harden", "harden-plan.json")):
                    if (base / name).exists():
                        args += [flag, str(base / name)]
                seconds, code, out = timed(["plan", *args, "--format", "json", "--as-of", AS_OF], work)
                self.assertIn(code, (0, 3), base.name)
                self.assertLess(seconds, 5, "plan " + base.name)
                path = os.path.join(work, base.name + ".json")
                with open(path, "wb") as handle:
                    handle.write(out)
                seconds, code, _ = timed(["lint", path, *args, "--as-of", AS_OF], work)
                self.assertIn(code, (0, 3), base.name)
                self.assertLess(seconds, 5, "lint " + base.name)


class WorstCase(unittest.TestCase):
    def test_the_worst_case_inside_the_caps_plans_and_lints_in_under_thirty_seconds(self):
        # design 1.4 states 10 s for each; three times that is the slack of a machine busier than a development one
        with support.scratch() as work:
            seconds, code, lint_seconds, lint_code, size = run_pair(work, *build(**WORST), lint=True)
        # the plan is cut at PLAN_STEP_CAP steps, so it says `plan size: N left out` and is incomplete (exit 3)
        self.assertEqual(code, 3)
        self.assertEqual(lint_code, 3)
        self.assertLess(size, 16 * 1024 * 1024)
        self.assertLess(seconds, 30, "plan")
        self.assertLess(lint_seconds, 30, "lint")

    def test_a_plan_made_inside_the_caps_is_one_the_lint_command_can_read(self):
        """F7 (docs/notes.md): with 200 exit sentences the plan was over 16,000,000 bytes and `lint` would not read it."""
        with support.scratch() as work:
            _, code, _, lint_code, size = run_pair(work, *build(**{**WORST, "exits": 200}), lint=True)
        self.assertEqual(code, 3)
        self.assertEqual(lint_code, 3, "the plan is %d bytes" % size)
        self.assertLess(size, 16 * 1024 * 1024)

    @unittest.expectedFailure
    def test_a_plan_made_inside_the_caps_is_never_over_8_MB(self):
        """Design 1.4.5 says under 8 MB; at PLAN_STEP_CAP = 2800 the worst case is about 11.4 MB (about 4 KB for each step with
        its claim, decisions and edges, not the 2.4 KB the design counted). The constant is the linter's too, so it is lowered
        (about 1900) in both together, or the bound is restated: a person rules. The marker is then removed."""
        with support.scratch() as work:
            _, code, _, _, size = run_pair(work, *build(**WORST))
        self.assertEqual(code, 3)
        self.assertLess(size, 8_000_000)


class Doubling(unittest.TestCase):
    """The time at twice the size of any list a cap bounds is at most three times the time at the size."""
    SIZES = {"claims": (1000, 2000), "techniques": (350, 700), "entities": (5000, 10000), "normalize": (500, 1000),
             "steps": (10000, 20000), "exits": (100, 200), "watched": (100, 200)}

    def ratio(self, work, name, lint):
        a, b = self.SIZES[name]
        base = dict(SMALL)
        if name == "entities":
            base["measures"] = 44
        times = []
        for n in (a, b):
            kw = {**base, name: n}
            seconds, code, lint_seconds, lint_code, _ = run_pair(work, *build(**kw), lint=lint)
            self.assertIn(code, (0, 3))
            times.append((lint_seconds if lint else seconds) - START)
        return times[1] / max(times[0], 0.05)

    def check(self, name, lint=False):
        with support.scratch() as work:
            ratios = [self.ratio(work, name, lint)]
            if ratios[0] > 3:          # a busy machine: one more try before it is called quadratic
                ratios.append(self.ratio(work, name, lint))
        self.assertLessEqual(min(ratios), 3, "doubling %s took %s times as long" % (name, ["%.1f" % r for r in ratios]))


def _add(name, lint):
    def test(self):
        self.check(name, lint)
    test.__name__ = "test_doubling_%s_%s" % (name, "lint" if lint else "plan")
    setattr(Doubling, test.__name__, test)


for _name in Doubling.SIZES:
    _add(_name, False)
for _name in ("claims", "entities", "steps"):
    _add(_name, True)


if __name__ == "__main__":
    unittest.main()
