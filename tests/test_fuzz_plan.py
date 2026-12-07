"""Fuzz from real plans with an independent oracle: the exit-code contract, the bytes, and tests/oracle.py's verdict.

For each seed tests/randomhandover.py makes a pair of hostile documents; `assessplan plan` is run on it as a subprocess
(never imported), and:

* the exit is 2 exactly where a document is no document to plan from, else 0 or 3, never 1, never a traceback;
* the plan is the same bytes on a second run and on a shuffle of every list of the inputs (a plan that names a row by its
  position is left out of the shuffle);
* `assessplan lint` on it is clean or incomplete (exit 0 or 3), and exit 3 exactly where the oracle finds a reason;
* tests/oracle.py has no objection.

ASSESS_FUZZ=N sets how many seeds (default 150, about 15 seconds); ASSESS_FUZZ_START=K the first seed, to shard a larger run.
A seed that was ruled a finding is listed in KNOWN with its note in docs/notes.md and is checked by its own test.
"""
import collections
import concurrent.futures
import hashlib
import json
import os
import subprocess
import sys
import unittest

from tests import oracle, randomhandover, support

REPO = support.REPO
COUNT = int(os.environ.get("ASSESS_FUZZ", "150"))
START = int(os.environ.get("ASSESS_FUZZ_START", "0"))
INDEX = json.loads((REPO / "attackassess" / "data" / "attack" / "index.json").read_text(encoding="utf-8"))
# seed -> finding of docs/notes.md ("Fuzz findings") that a person has to rule; the sweep leaves these seeds out and
# test_known_findings runs each one and fails once it no longer shows a problem, so the entry is then removed.
# ASSESS_FUZZ_RAW=1 runs every seed, known or not.
KNOWN = {}
KNOWN.update({seed: "F1" for seed in (12, 22, 27, 37, 54, 65, 66, 72, 73, 77, 87, 120, 129)})
KNOWN.update({seed: "F2" for seed in (0, 4, 5, 8, 11, 19, 28, 45, 47, 50, 70, 79, 89, 92, 99, 107, 131, 133, 147)})
KNOWN.update({55: "F3"})
KNOWN.update({seed: "F4" for seed in (29, 43, 51, 52, 57, 101, 130)})
KNOWN.update({64: "F5", 71: "F6"})
if os.environ.get("ASSESS_FUZZ_RAW"):
    KNOWN = {}


def _run(args, work, timeout=300):
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO)}
    env.pop("FAMILY_PRIVATE_DIR", None)
    done = subprocess.run([sys.executable, "-B", "-m", "attackassess", *args], capture_output=True, env=env,
                          cwd=str(work), timeout=timeout)
    return done.returncode, done.stdout, done.stderr


def _write(work, name, raw):
    if raw is None:
        return None
    path = os.path.join(work, name)
    with open(path, "wb") as handle:
        handle.write(raw)
    return path


def _args(clear, harden, as_of):
    args = ["plan", "--format", "json"]
    if clear:
        args += ["--from", clear]
    if harden:
        args += ["--harden", harden]
    if as_of is not None:
        args += ["--as-of", as_of]
    return args


def _by_content(plan_bytes, clear, harden):
    """A plan with the hash of each input and its own hash set aside: a shuffle of the lists is the same document with
    another hash, and the plan names that hash, so the plans are compared by everything else."""
    names = {}
    for label, raw in (("clear", clear), ("harden", harden)):
        if raw is not None:
            names[json.loads(raw).get("sha256")] = "<" + label + ">"

    def clean(value):
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items() if k != "sha256" or not isinstance(v, str)}
        if isinstance(value, list):
            return [clean(v) for v in value]
        return names.get(value, value) if isinstance(value, str) else value

    return clean(json.loads(plan_bytes))


def seed_problems(seed, work):
    """(list of problems, exit code, plan or None) of one seed."""
    return case_problems(randomhandover.case(seed), work)


def case_problems(case, work):
    """(list of problems, exit code, plan or None) of one case: the documents, and the `--as-of` text."""
    seed = case.seed
    tag = "s%d" % seed
    clear = _write(work, tag + "-c.json", case.clear)
    harden = _write(work, tag + "-h.json", case.harden)
    problems = []
    code, out, err = _run(_args(clear, harden, case.as_of), work)
    if b"Traceback" in err:
        problems.append("traceback")
    unreadable = not (randomhandover.readable(case.clear, "clear-plan/1")
                      and randomhandover.readable(case.harden, "harden-plan/1"))
    if unreadable:
        if code != 2:
            problems.append("a document that is no document gave exit %d" % code)
        return problems, code, None
    if code not in (0, 3):
        lines = [l[:4] for l in out.decode("utf-8", "replace").splitlines() if l[:1] == "I" and l[1:3].isdigit()]
        problems.append("exit %d for an input that is no more than odd (%s)" % (code, " ".join(lines[:6])))
        return problems, code, None
    try:
        plan = json.loads(out)
    except ValueError:
        problems.append("exit %d and no plan on standard output" % code)
        return problems, code, None
    parsed_clear = json.loads(case.clear) if case.clear is not None else None
    parsed_harden = json.loads(case.harden) if case.harden is not None else None
    bytes_sha = hashlib.sha256(case.harden).hexdigest() if case.harden is not None else None
    objections = oracle.objections(plan, parsed_clear, parsed_harden, index=INDEX, as_of=case.as_of,
                                   harden_bytes_sha256=bytes_sha)
    problems += ["oracle: " + line for line in objections]
    want_incomplete = oracle.expect_incomplete(parsed_clear, parsed_harden, INDEX, case.as_of, bytes_sha)
    if want_incomplete is not None and (code == 3) != want_incomplete:
        problems.append("exit %d where the oracle says the plan is %s" % (code, "incomplete" if want_incomplete else "whole"))
    if (code == 3) != bool(plan.get("incomplete")):
        problems.append("exit %d and the incomplete list of the plan disagree" % code)
    # determinism: a second run, then a shuffle of every list of the inputs
    code2, out2, _ = _run(_args(clear, harden, case.as_of), work)
    if (code2, out2) != (code, out):
        problems.append("a second run gave other bytes")
    positional = any("[" in str(row.get("target")) for row in plan.get("incomplete", []) if isinstance(row, dict))
    shuffle = None if positional else randomhandover.shuffled(case)
    if shuffle is not None:
        sc = _write(work, tag + "-sc.json", shuffle[0])
        sh = _write(work, tag + "-sh.json", shuffle[1])
        code3, out3, _ = _run(_args(sc, sh, case.as_of), work)
        if code3 != code or _by_content(out, case.clear, case.harden) != _by_content(out3, shuffle[0], shuffle[1]):
            problems.append("a shuffle of the inputs' lists gave another plan (exit %d)" % code3)
    # the linter, on the plan as served
    plan_path = _write(work, tag + "-plan.json", out)
    lint_args = ["lint", plan_path] + (["--from", clear] if clear else []) + (["--harden", harden] if harden else []) \
        + (["--as-of", case.as_of] if case.as_of is not None else [])
    lcode, lout, lerr = _run(lint_args, work)
    if b"Traceback" in lerr:
        problems.append("lint: traceback")
    if lcode not in (0, 3):
        problems.append("lint exit %d: %s" % (lcode, lout.decode("utf-8", "replace").strip().splitlines()[:3]))
    elif lcode != code:
        problems.append("lint exit %d where plan exit %d" % (lcode, code))
    # the first line of a rendering
    if seed % 5 == 0:
        mcode, mout, _ = _run([a for a in _args(clear, harden, case.as_of) if a not in ("json", "--format")], work)
        first = mout.decode("utf-8", "replace").split("\n", 1)[0]
        if mcode != code or first != oracle.SENT_NO_RESULT:
            problems.append("the Markdown does not begin with the no-result sentence")
    return problems, code, plan


def sweep(seeds):
    """{seed: (problems, exit)} over seeds, run in a few processes at a time; the folder is removed at the end."""
    out = {}
    with support.scratch() as work:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(12, os.cpu_count() or 4)) as pool:
            futures = {pool.submit(seed_problems, s, work): s for s in seeds}
            for future in concurrent.futures.as_completed(futures):
                seed = futures[future]
                try:
                    problems, code, _ = future.result()
                except Exception as exc:  # a failing run is a problem of that seed, never of the sweep
                    problems, code = ["the run itself failed: %s" % type(exc).__name__], -1
                out[seed] = (problems, code)
    return out


def fixture_problems(change, as_of=None, harden=True):
    """The problems of the stored `phished-workstation` pair after `change(clear, harden)`, both sealed again."""
    import copy
    pair = copy.deepcopy(randomhandover._fixtures()["phished-workstation"])
    clear, harden_doc = pair["clear"], pair["harden"]
    change(clear, harden_doc)
    randomhandover._seal(clear)
    harden_doc["input"]["clear_plan_sha256"] = clear["sha256"]
    randomhandover._seal(harden_doc)
    case = randomhandover.Case(-1, randomhandover._dump(clear), randomhandover._dump(harden_doc) if harden else None,
                               as_of, False, {}, False)
    with support.scratch() as work:
        return case_problems(case, work)[0]


class FuzzPlan(unittest.TestCase):
    def test_the_sweep(self):
        seeds = [s for s in range(START, START + COUNT) if s not in KNOWN]
        result = sweep(seeds)
        shares = collections.Counter(code for _, code in result.values())
        print("fuzz %d..%d exits: %s" % (START, START + COUNT - 1,
                                         ", ".join("%s: %d" % (k, v) for k, v in sorted(shares.items()))),
              file=sys.stderr)
        failed = {seed: p for seed, (p, _) in sorted(result.items()) if p}
        report = "\n".join("seed %d: %s" % (seed, "; ".join(p[:4])) for seed, p in list(failed.items())[:20])
        self.assertEqual(failed, {}, "\n" + report)

    def test_the_maker_is_a_function_of_its_seed(self):
        for seed in (0, 1, 17, 99):
            self.assertEqual(randomhandover.made(seed), randomhandover.made(seed))
        self.assertNotEqual(randomhandover.made(3), randomhandover.made(4))

    def test_the_maker_reaches_every_exit_class(self):
        cases = [randomhandover.case(s) for s in range(300)]
        self.assertTrue(any(c.unreadable for c in cases))
        self.assertTrue(any(c.clear is None for c in cases))
        self.assertTrue(any(c.harden is None for c in cases))
        self.assertTrue(any(c.clear is not None and b"withheld" not in c.clear and b"\\ud800" in c.clear for c in cases))

    def test_known_findings(self):
        if not KNOWN:
            self.skipTest("no seed is ruled a finding")
        for seed, note in KNOWN.items():
            with self.subTest(seed=seed):
                with support.scratch() as work:
                    problems, _, _ = seed_problems(seed, work)
                self.assertTrue(problems, "seed %d is listed as a finding and no longer is: %s" % (seed, note))


if __name__ == "__main__":
    unittest.main()


class Findings(unittest.TestCase):
    """Minimal inputs for the findings of docs/notes.md, each an input that is no more than odd. Each test states what a
    reading of the design asks, and is marked as failing until the person has ruled and the code follows; when one
    passes, the marker is removed."""
    WHERE_PAIR = ["a|b.sh", "x-bf2ff3ef0fefbeed"]            # two texts, one form: the second is the first's `x-` form
    BIDI = "bidi \u202e text \u202c here"

    @unittest.expectedFailure
    def test_F1_a_period_ending_after_the_year_2999_is_served(self):
        self.assertEqual(fixture_problems(lambda c, h: None, as_of="2999-12-31"), [])

    @unittest.expectedFailure
    def test_F2_two_watched_names_of_one_form_are_served(self):
        self.assertEqual(fixture_problems(
            lambda c, h: c["handover"]["assess"]["monitor"]["watched"].extend(self.WHERE_PAIR), harden=False), [])

    @unittest.expectedFailure
    def test_F2_two_scope_names_of_one_form_are_served(self):
        self.assertEqual(fixture_problems(lambda c, h: h["measures"][0]["where"].extend(self.WHERE_PAIR)), [])

    @unittest.expectedFailure
    def test_F3_a_lone_surrogate_in_a_version_is_served(self):
        self.assertEqual(fixture_problems(lambda c, h: c.__setitem__("version", "a\ud800b"), harden=False), [])

    @unittest.expectedFailure
    def test_F4_a_format_character_in_a_name_does_not_show_as_the_plain_name(self):
        self.assertEqual(fixture_problems(
            lambda c, h: c["handover"]["assess"]["claims"][0].__setitem__("target", "device:fs-0\u200b2"), harden=False), [])

    @unittest.expectedFailure
    def test_F4_a_format_character_in_an_unknown_id_does_not_show_as_a_valid_one(self):
        self.assertEqual(fixture_problems(
            lambda c, h: c["handover"]["assess"]["undetected"].append("T1003\u200b.001"), harden=False), [])

    @unittest.expectedFailure
    def test_F5_an_unknown_technique_of_the_handover_is_listed_when_undetected_is_stated(self):
        self.assertEqual(fixture_problems(
            lambda c, h: c["handover"]["harden"][0]["techniques"].append("T9999"), harden=False), [])

    @unittest.expectedFailure
    def test_F6_a_blank_exit_sentence_is_not_dropped_without_a_trace(self):
        self.assertEqual(fixture_problems(
            lambda c, h: c["handover"]["assess"]["monitor"]["exit"].append("   "), harden=False), [])

    @unittest.expectedFailure
    def test_F8_one_reading_of_a_text_with_format_characters_between_spaces_as_an_id(self):
        self.assertEqual(fixture_problems(lambda c, h: h["measures"][0]["techniques"].append(self.BIDI)), [])

    @unittest.expectedFailure
    def test_F8_one_reading_of_a_text_with_format_characters_between_spaces_as_an_action(self):
        self.assertEqual(fixture_problems(lambda c, h: h["normalize"][0].__setitem__("action", self.BIDI)), [])

    @unittest.expectedFailure
    def test_F9_a_step_id_with_a_format_character_names_no_step(self):
        def change(c, h):
            for step in h["steps"]:
                if step["id"].startswith("verify-rollout@M"):
                    step["id"] = step["id"][:-1] + "\u2060" + step["id"][-1]
                    break
        self.assertEqual(fixture_problems(change), [])
