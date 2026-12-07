"""The leaf-mutation sweep over the plans made with the fixture pack (design 10): only the paths of the allow-list of design 8
may lint clean, and the test's own list of allowed paths is the design's."""
import os
import unittest

from attackassess import context, lint

from .planning import LIBRARY
from .test_context import FIX
from .test_scenario_leaf_mutation import Fixture, sample, shape, sweep


# ---------------------------------------------------------------- the same sweep over plans made with the fixture pack
# the paths a pack may add (design 8), each named as the design names it, and the shapes of the plan it stands for
PACK_PATHS = {
    "context": [("context",)],
    "pack_sha256": [("context", "pack_sha256")], "fit": [("context", "fit")], "used": [("context", "used", "*")],
    "defaults": [("context", "defaults", "*")], "refused": [("context", "refused", "*")],
    "unused": [("context", "unused", "*")], "notes": [("context", "notes", "*")],
    "context.used": [("context", "used", "*")], "context.notes": [("context", "notes", "*")],
    "how": [("steps", "*", "how")], "window": [("steps", "*", "window")],
    "approver_holder": [("steps", "*", "approver_holder")],
    "cadence.days": [("steps", "*", "cadence", "days")], "cadence.why": [("steps", "*", "cadence", "why")],
    "period.days": [("period", "days")], "period.days_source": [("period", "days_source")],
    "days_source": [("period", "days_source")], "period.not_before": [("period", "not_before")], "handover.clear.not_before": [("handover", "clear", "not_before")],
}
# words of values, and the pack's own key `cadence_days`, which is no path of a plan
NOT_PATHS = {"null", "generic", "fitted", "cadence_days"}
PACK_SCENARIOS = ("identity-no-foothold", "phished-workstation")


def design_tokens():
    """The names in backticks of the list `What a pack may add` in section 8 of the design, words of values left out."""
    from .support import REPO
    text = (REPO / "docs" / "design.md").read_text(encoding="utf-8")
    start = text.index("**What a pack may add, and nothing else.**")
    section = text[start:text.index("Nothing else:", start)]
    import re
    return set(re.findall(r"`([a-z0-9_.]+)`", section)) - NOT_PATHS


def allowed(path_shape):
    return any(path_shape[:len(s)] == s and (len(path_shape) == len(s) or s == ("context",)) for v in PACK_PATHS.values() for s in v)


class Pack(unittest.TestCase):
    def test_the_list_of_allowed_paths_is_the_designs(self):
        self.assertEqual(set(PACK_PATHS), design_tokens())

    def test_only_the_paths_a_pack_may_add_lint_clean(self):
        seed = int(os.environ.get("ASSESS_FUZZ_SEED", "0"))
        saw = set()
        for name in PACK_SCENARIOS:
            fixture = Fixture(name, pack=context.read(FIX / "good", LIBRARY, LIBRARY.screen))
            laid = fixture.plan
            self.assertIn("context", laid)
            self.assertTrue(laid["context"]["used"], name)
            self.assertNotEqual(lint.verdict(fixture.judge(laid)), "refused")
            clean, crashed = sweep(fixture, sample(laid, seed))
            self.assertEqual([shape(p) for p, _ in crashed], [])
            outside = sorted({shape(p) for p, _ in clean if not allowed(shape(p))})
            self.assertEqual(outside, [], f"{name}: a change outside the allow-list lints clean")
            saw |= {shape(p) for p, _ in clean}
        # the free texts a pack may hold are among what lints clean: the sweep is not refusing everything
        self.assertTrue(saw, "no change at all lints clean: the allow-list is not exercised")
