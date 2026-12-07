"""The leaf-mutation test (design 10, proves I22) over the plans of the shipped scenarios.

Every leaf of the served plan (a scalar, an empty list or an empty object) is changed, one at a time, to a value of another
type and to another value of its type; the plan is sealed again and judged by the linter against the original inputs and the
original plan as its plain plan. Every change is refused, and none raises. By default one seeded instance of each path shape
(a path with its list positions as `*`), and no more than about 3,000 changes; `ASSESS_FUZZ=1` runs every leaf and
`ASSESS_FUZZ_SEED` chooses the sample.
"""
import copy
import os
import random
import unittest

from attackassess import contract, intake, lint, serve
from attackassess import rules as rules_module

from .planning import AS_OF, LIBRARY
from .test_scenarios import NAMES, folder

RULES = rules_module.load(LIBRARY)
BUDGET = 3000
COULD_NOT = "the plan could not be judged"


def inputs(name):
    base = folder(name)
    pick = lambda f: (base / f).read_bytes() if (base / f).exists() else None
    return pick("clear-plan.json"), pick("harden-plan.json")


def leaves(value, path=()):
    """Every path to a scalar, an empty list or an empty object."""
    if isinstance(value, dict) and value:
        for key, inner in value.items():
            yield from leaves(inner, path + (key,))
    elif isinstance(value, list) and value:
        for index, inner in enumerate(value):
            yield from leaves(inner, path + (index,))
    else:
        yield path


def shape(path):
    return tuple("*" if isinstance(p, int) else p for p in path)


def at(value, path):
    for p in path:
        value = value[p]
    return value


def other_type(value):
    """A value of another type than `value`."""
    if isinstance(value, bool):
        return "yes"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return 7
    if value is None:
        return "x"
    if isinstance(value, list):
        return {}
    return []


def other_value(value):
    """Another value of the type of `value`, or None where the type has only one (null)."""
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, str):
        return value + "x"
    if isinstance(value, list):
        return ["x"]
    if isinstance(value, dict):
        return {"x": "y"}
    return None


def changes(document):
    """Every leaf the sweep may change: all but the plan's own hash."""
    return [path for path in leaves(document) if path != ("sha256",)]


def sample(document, seed):
    """The leaves to change: every leaf with ASSESS_FUZZ=1, else one seeded leaf of each path shape."""
    every = changes(document)
    if os.environ.get("ASSESS_FUZZ") == "1":
        return every
    rng = random.Random(seed)
    groups = {}
    for path in every:
        groups.setdefault(shape(path), []).append(path)
    return [rng.choice(groups[s]) for s in sorted(groups, key=repr)]


def mutated(document, path, value):
    found = copy.deepcopy(document)
    parent = at(found, path[:-1])
    parent[path[-1]] = value
    body = {k: v for k, v in found.items() if k != "sha256"}
    return {**body, "sha256": contract.sha256(body)}


class Fixture:
    """A scenario's inputs, its plain plan, and the plan under test (the plain one, or the one made with `pack`)."""

    def __init__(self, name, pack=None):
        self.name = name
        self.clear, self.harden = inputs(name)
        self.plain, self.verdict, _ = serve.build(LIBRARY, self.clear, self.harden, as_of=AS_OF)
        self.plan = self.plain if pack is None else serve.build(LIBRARY, self.clear, self.harden, as_of=AS_OF, pack=pack)[0]
        self.parsed = (serve._parsed(self.clear, intake.CLEAR_SCHEMA), serve._parsed(self.harden, intake.HARDEN_SCHEMA))
        self.held = serve._bytes_hash(self.harden)

    def judge(self, document):
        return serve._judge(document, self.parsed[0], self.parsed[1], self.plain, LIBRARY, RULES, self.held)


def sweep(fixture, paths):
    """(clean, crashed): the (path, value) of every change the linter let through, and of every one it could not judge."""
    clean, crashed = [], []
    for path in paths:
        original = at(fixture.plan, path)
        for value in (other_type(original), other_value(original)):
            if value is None or value == original and type(value) is type(original):
                continue
            lines = fixture.judge(mutated(fixture.plan, path, value))
            if any(COULD_NOT in str(l) for l in lines):
                crashed.append((path, value))
            if lint.verdict(lines) != "refused":
                clean.append((path, value))
    return clean, crashed


class Plain(unittest.TestCase):
    def test_every_leaf_change_of_every_scenario_plan_is_refused_and_none_raises(self):
        seed = int(os.environ.get("ASSESS_FUZZ_SEED", "0"))
        chosen, total = {}, 0
        for name in NAMES:
            fixture = Fixture(name)
            paths = sample(fixture.plan, seed)
            chosen[name] = (fixture, paths)
            total += 2 * len(paths)
        if os.environ.get("ASSESS_FUZZ") != "1" and total > BUDGET:
            rng = random.Random(seed)
            for name, (fixture, paths) in chosen.items():
                keep = max(1, len(paths) * BUDGET // total)
                chosen[name] = (fixture, sorted(rng.sample(paths, keep)))
        done = 0
        for name, (fixture, paths) in chosen.items():
            with self.subTest(scenario=name):
                clean, crashed = sweep(fixture, paths)
                done += 2 * len(paths)
                self.assertEqual([shape(p) for p, _ in crashed], [], "the linter could not judge")
                self.assertEqual([(shape(p), repr(v)[:40]) for p, v in clean], [], "lints clean")
        self.assertGreater(done, 1000)

    def test_the_plan_itself_is_not_refused(self):
        for name in NAMES:
            fixture = Fixture(name)
            self.assertNotEqual(lint.verdict(fixture.judge(fixture.plan)), "refused", name)

    def test_the_sample_is_the_same_for_the_same_seed_and_has_every_shape(self):
        fixture = Fixture("identity-no-foothold")
        self.assertEqual(sample(fixture.plan, 3), sample(fixture.plan, 3))
        self.assertNotEqual(sample(fixture.plan, 3), sample(fixture.plan, 4))
        self.assertEqual({shape(p) for p in sample(fixture.plan, 3)}, {shape(p) for p in changes(fixture.plan)})

