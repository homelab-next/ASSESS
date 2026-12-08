"""Leaf mutation of the linter (the whole-plan comparison, I22): every value of every hand-built plan is changed, one at a
time, to a value of another type and to another value of its type (containers get an element or a key added or taken
away), the plan is resealed and linted with its inputs and its plain plan, and each change must be refused. The plans are
plain (no `context` block), so nothing is allowed to differ but the plan's own hash. Over the plan made with a pack, only
the paths of the design's allow-list ("What a pack may add") may lint clean.

By default one seeded instance of each path shape is tried; ASSESS_FUZZ=1 runs every path, and ASSESS_FUZZ_SEED changes
the sample."""
import copy
import os
import random
import re
import unittest

from attackassess import lint

from . import lintplans as P
from .test_lint_independent import DESIGN

FULL = bool(os.environ.get("ASSESS_FUZZ"))
SEED = int(os.environ.get("ASSESS_FUZZ_SEED", "1"))
PER_SHAPE = 10 ** 9 if FULL else 1
# what a pack may add (design 8): paths, with every list index written #; compared with the linter's own list and with
# the design's text, so none changes alone
ALLOWED = (r"/sha256", r"/context(/.*)?", r"/steps/#/(how|window|approver_holder)", r"/steps/#/cadence/(days|why)",
           r"/period/(days|days_source|not_before)", r"/handover/clear/not_before")
_ALLOWED = [re.compile(x + "$") for x in ALLOWED]
PACKED = ("whole", "undetected-not-stated") if FULL else ("whole",)


# Paths whose value is a free text of the planner, a harmless order, or a label the design leaves to the planner. Each
# is held by the whole-plan comparison (I22) alone; every other value of the plan is checked against the input, the
# library, or the design's fixed sentences, so a planner with the same bug in its plain plan is still refused.
HOLDS_ONLY_THROUGH_I22 = frozenset((
    # orders of lists (the bytes are the planner's; the content is checked)
    "/claims", "/claims/#/steps", "/decisions", "/edges", "/steps", "/steps/#/after", "/steps/#/evidence",
    "/not_assessed",
    "/handover/clear/exit", "/handover/harden", "/handover/hunt", "/period/exit", "/incomplete", "/defaults",
    # texts of ASSESS's own: the item's `do`, `title`, `pass`, `fail`, an evidence `what` are compared when the caller
    # passes `items`; a decision's question and options, an edge's reason, the rows' free words are screened (I23, I24)
    "/steps/#/do", "/steps/#/title", "/steps/#/pass", "/steps/#/fail", "/steps/#/evidence/#/what",
    "/steps/#/proves_note", "/steps/#/cadence/why", "/steps/#/because", "/steps/#/labels_defaulted",
    "/steps/#/unknown", "/decisions/#/question", "/decisions/#/options", "/decisions/#/options/#/answer",
    "/decisions/#/options/#/means", "/decisions/#/options/#/unblocks", "/decisions/#/blocks",
    "/decisions/#/informed_by", "/edges/#/why", "/defaults/#/why", "/defaults/#/closes", "/defaults/#/used",
    "/incomplete/#/also", "/incomplete/#/lacks", "/incomplete/#/target", "/not_assessed/#/nearest",
    "/not_assessed/#/nearest/#", "/period/days_source", "/claims/#/kind", "/version",
))


def shape(path):
    return "/" + "/".join("#" if isinstance(k, int) else k for k in path)


def allowed(path):
    return any(r.match(shape(path)) for r in _ALLOWED)


def paths(doc, here=()):
    """Every path of the document: leaves and containers (the empty path excluded)."""
    if isinstance(doc, dict):
        for k, v in doc.items():
            yield here + (k,)
            yield from paths(v, here + (k,))
    elif isinstance(doc, list):
        for i, v in enumerate(doc):
            yield here + (i,)
            yield from paths(v, here + (i,))


def get(doc, path):
    for k in path:
        doc = doc[k]
    return doc


def mutations(doc, path):
    """The documents with the value at `path` changed in each way that suits its type, and in a way of another type."""
    value = get(doc, path)
    outs = []

    def put(new, remove=False, label="set"):
        d = copy.deepcopy(doc)
        parent = get(d, path[:-1])
        if remove:
            del parent[path[-1]]
        else:
            parent[path[-1]] = new
        outs.append(("%s %s" % ("remove" if remove else label, shape(path)), d))

    # another value of its type
    if isinstance(value, bool):
        put(not value)
    elif isinstance(value, int):
        put(value + 1)
    elif isinstance(value, str):
        put(value + " Rewritten.")
        put("Rewritten.")
    elif value is None:
        put("Rewritten.")
    elif isinstance(value, list):
        d = copy.deepcopy(doc)
        get(d, path).append(copy.deepcopy(value[-1]) if value else "Rewritten.")
        outs.append(("append " + shape(path), d))
        if value:
            d = copy.deepcopy(doc)
            get(d, path).pop(0)
            outs.append(("drop first of " + shape(path), d))
            if len(value) > 1:
                d = copy.deepcopy(doc)
                get(d, path).reverse()
                outs.append(("reverse " + shape(path), d))
    elif isinstance(value, dict):
        d = copy.deepcopy(doc)
        get(d, path)["extra"] = "Rewritten."
        outs.append(("add key to " + shape(path), d))
    # a value of another type
    for other in (None, 7, "Rewritten.", [], 1.5):
        if type(other) is not type(value):
            put(copy.deepcopy(other), label="retype")
    if isinstance(path[-1], str):
        put(None, remove=True)
    return outs


def resealed(doc):
    doc.pop("sha256", None)
    return P.seal(doc)


def pick(plan, rng, skip=lambda path: False):
    by_shape = {}
    for path in paths(plan):
        by_shape.setdefault(shape(path), []).append(path)
    for key in sorted(by_shape):
        chosen = by_shape[key]
        if len(chosen) > PER_SHAPE:
            chosen = rng.sample(chosen, PER_SHAPE)
        for path in chosen:
            if not skip(path):
                yield path


class LeafMutation(unittest.TestCase):
    maxDiff = None

    def lines(self, doc, clear, harden, plain, kw):
        return [str(x) for x in lint.problems(doc, clear_plan=clear, harden_plan=harden, plain=plain, **kw)]

    def sweep(self, name, plan, clear, harden, plain, kw, skip):
        base = set(self.lines(plan, clear, harden, plain, kw))
        rng = random.Random("%s/%d" % (name, SEED))
        gaps, tried = [], 0
        for path in pick(plan, rng, skip):
            for label, doc in mutations(plan, path):
                tried += 1
                if not set(self.lines(resealed(doc), clear, harden, plain, kw)) - base:
                    gaps.append(label)
        return tried, gaps

    def test_every_value_of_a_plain_plan_is_held(self):
        total = 0
        for name, (plan, clear, harden, kw) in sorted(P.scenarios().items()):
            if not FULL and name not in ("whole", "incomplete", "hostile", "hostile-names", "homoglyph-claim", "pair-b", "dropped-rows", "unknown-and-not-planned", "empty"):
                continue
            tried, gaps = self.sweep(name, plan, clear, harden, plan, kw, lambda path: shape(path) == "/sha256")
            total += tried
            self.assertEqual(gaps, [], name)
        self.assertGreater(total, 1000)

    def test_what_holds_only_through_the_plain_plan_is_the_short_list_below(self):
        """The planner has the same bug in its plain plan (plain = the mutated plan): every change that still lints
        clean is on HOLDS_ONLY_THROUGH_I22, a list of shapes with the reason each is free of the input and the library."""
        found = {}
        for name, (plan, clear, harden, kw) in sorted(P.scenarios().items()):
            if not FULL and name not in ("whole", "incomplete", "hostile", "hostile-names", "homoglyph-claim", "pair-b", "dropped-rows", "unknown-and-not-planned", "empty", "undetected-not-stated"):
                continue
            base = set(self.lines(plan, clear, harden, plan, kw))
            rng = random.Random("shared/%s/%d" % (name, SEED))
            for path in pick(plan, rng, lambda path: shape(path) == "/sha256"):
                for label, doc in mutations(plan, path):
                    doc = resealed(doc)
                    if not set(self.lines(doc, clear, harden, doc, kw)) - base:
                        found.setdefault(shape(path), set()).add(label.split(" ")[0])
        free = {k for k in found if k not in HOLDS_ONLY_THROUGH_I22}
        self.assertEqual(sorted(free), [], {k: sorted(found[k]) for k in free})
        # a harmless re-ordering is the only thing free on every list the input or the design fixes
        for key in ("/steps/#/pass", "/steps/#/fail", "/steps/#/do", "/steps/#/title"):
            self.assertIn(key, HOLDS_ONLY_THROUGH_I22)
        # and the list holds nothing that the input or the design states
        for key in ("/steps/#/approver", "/steps/#/scope/entities", "/steps/#/scope/environment", "/steps/#/not_before",
                    "/steps/#/ref/item_sha256", "/steps/#/ref/id", "/steps/#/ref/library", "/steps/#/phase",
                    "/steps/#/proves", "/steps/#/gate", "/steps/#/status", "/input/clear/incomplete",
                    "/input/clear/record_confirmed", "/input/harden/weakest", "/library", "/stop", "/min_status",
                    "/edges/#/rule", "/edges/#/kind", "/handover/clear/steps", "/period/days", "/period/watched/#"):
            self.assertNotIn(key, HOLDS_ONLY_THROUGH_I22)

    def test_only_what_a_pack_may_add_is_free_in_a_plan_with_a_pack(self):
        total = 0
        scenarios = P.scenarios()
        for name in PACKED:
            plain, clear, harden, kw = scenarios[name]
            packed = P.with_pack(plain)
            self.assertEqual(set(self.lines(packed, clear, harden, plain, kw)),
                             set(self.lines(plain, clear, harden, plain, kw)), name)
            tried, gaps = self.sweep(name, packed, clear, harden, plain, kw, allowed)
            total += tried
            self.assertEqual(gaps, [], name)
        self.assertGreater(total, 1000)

    def test_a_pack_block_accounts_for_what_it_adds(self):
        """The allowed paths are free only with their line: take the line away and the same plan is refused."""
        plain, clear, harden, kw = P.scenarios()["whole"]
        packed = P.with_pack(plain)
        for line in list(packed["context"]["used"]):
            doc = copy.deepcopy(packed)
            doc["context"]["used"].remove(line)
            self.assertTrue(set(self.lines(resealed(doc), clear, harden, plain, kw)) -
                            set(self.lines(plain, clear, harden, plain, kw)), line)

    def test_the_allow_list_is_the_linters_and_the_designs(self):
        self.assertEqual(tuple(lint.ALLOWED_PATHS), ALLOWED)
        section = DESIGN[DESIGN.index("**What a pack may add, and nothing else.**"):DESIGN.index("## 9. Trust")]
        for word in ("pack_sha256", "fit", "used", "defaults", "refused", "unused", "notes", "`how`", "`window`",
                     "`approver_holder`", "`cadence.days`", "`cadence.why`", "`period.days`", "`period.days_source`",
                     "`period.not_before`", "`handover.clear.not_before`"):
            self.assertIn(word, section, word)
        for key in ("a shorter cadence", "a longer period"):
            self.assertIn(key, section)

    def test_the_sweep_sees_a_break_it_should(self):
        """A probe: a linter that compared nothing would let a changed text through; this one does not."""
        plan, clear, harden, kw = P.scenarios()["whole"]
        doc = copy.deepcopy(plan)
        doc["steps"][0]["title"] = doc["steps"][0]["title"] + " Rewritten."
        self.assertTrue(set(self.lines(resealed(doc), clear, harden, plan, kw)))


if __name__ == "__main__":
    unittest.main()
