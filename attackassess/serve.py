"""Serving a plan: lint before serve (design 5.1, 5.5).

Every plan is made twice over, in a sense: by the planner from the inputs, and judged by the independent linter from the same
inputs. `build` is the only way the package makes a plan, and it returns the plan only with the verdict the linter gave:
`clean` (exit 0), `incomplete` (only `Missing` lines, all answered by decisions and rows of `incomplete[]`: exit 3), or
`refused` (any other line: no plan, the lines instead: exit 1). Nothing is ever silently refused, and a text of the plan is in
no line. A plan with `Missing` lines is made again with what is missing named behind `decision:unhandled:<target>`: only waiting
is added, no step is taken out and no edge dropped.
"""

import hashlib

from . import context, intake, lint, plan, rules as rules_module
from .intake import CLEAR_SCHEMA, HARDEN_SCHEMA, HandOver

CLEAN, INCOMPLETE, REFUSED = "clean", "incomplete", "refused"
LINE_CAP = 300


def index_of(library):
    """The IDs the skeleton has, as the linter is given them: mitigations and techniques."""
    return set(library.index["mitigations"]) | set(library.index["techniques"])


def _tables(document, library, rules):
    """(items, statuses) of the library for the items the steps of a document name."""
    found = set()
    steps = document.get("steps") if isinstance(document, dict) else None
    for step in steps if isinstance(steps, list) else ():
        item = step.get("item") if isinstance(step, dict) else None
        if isinstance(item, str):
            found.add(item)
    known = set(library.ids())
    facts = {i: plan.Facts(library, rules, i) for i in sorted(found & known)}
    return {i: f.for_lint() for i, f in facts.items()}, {i: f.status for i, f in facts.items()}


def _judge(document, clear, harden, plain, library, rules, harden_bytes_sha256=None):
    """The linter's lines. What the linter cannot judge is a refusal line, never an exception."""
    try:
        items, statuses = _tables(document, library, rules)
        return [str(line) if not isinstance(line, lint.Missing) else line for line in
                lint.problems(document, clear, harden, index=index_of(library), items=items, plain=plain, statuses=statuses,
                              authenticated=frozenset(), rules_sha256=rules.sha256,
                              harden_bytes_sha256=harden_bytes_sha256)]
    except Exception:
        return ["I01 the plan could not be judged"]


def _bytes_hash(raw):
    """The SHA-256 of the raw bytes of the HARDEN input (design 2.7), which the caller holds; None where there are none."""
    return hashlib.sha256(bytes(raw)).hexdigest() if isinstance(raw, (bytes, bytearray)) else None


def _parsed(raw, schema):
    return intake.parse(raw, schema) if raw is not None else None


def _made(handover, library, rules, as_of, min_status, extra=()):
    if extra:
        found = handover.as_dict()
        have = {r["decision"] for r in found["incomplete_rows"]}
        rows = list(found["incomplete_rows"]) + [
            {"target": t, "decision": f"decision:unhandled:{t}", "lacks": w, "also": []} for t, w in sorted(set(extra))
            if f"decision:unhandled:{t}" not in have]
        found["incomplete_rows"] = sorted(rows, key=lambda r: (r["target"], r["lacks"]))
        handover = HandOver(**found)
    return plan.seal(plan.build(handover, library, rules, as_of=as_of, min_status=min_status))


def build(library, clear_raw=None, harden_raw=None, *, as_of=None, min_status="drafted", pack=None):
    """(the plan or None, the verdict, the lines). BadInput where an input cannot be read at all (exit 2). The plan is returned
    only when the linter has run on it and the verdict is `clean` or `incomplete`; with `refused` there is none and the lines
    say why."""
    rules = rules_module.load(library)
    clear, harden = _parsed(clear_raw, CLEAR_SCHEMA), _parsed(harden_raw, HARDEN_SCHEMA)
    held = _bytes_hash(harden_raw)
    handover = intake.read(clear_raw, harden_raw, library, rules, as_of, held)
    least = plan.clamp(min_status)
    first = _made(handover, library, rules, as_of, least)
    lines = _judge(first, clear, harden, first, library, rules, held)
    missing = [l for l in lines if isinstance(l, lint.Missing)]
    if lines and len(missing) == len(lines) and lint.verdict(lines) != INCOMPLETE:
        # only `Missing` lines: say what is missing, behind decisions, and judge again
        first = _made(handover, library, rules, as_of, least, [(m.target, m.lacks) for m in missing])
        lines = _judge(first, clear, harden, first, library, rules, held)
    verdict = lint.verdict(lines)
    if pack is not None and verdict in (CLEAN, INCOMPLETE):
        first, lines, verdict = _with_pack(first, pack, clear, harden, library, rules, held, lines, verdict)
    lines = [str(l)[:LINE_CAP] for l in lines]
    return (first if verdict in (CLEAN, INCOMPLETE) else None), verdict, lines


def _with_pack(plain, pack, clear, harden, library, rules, held, lines, verdict):
    """(the plan, its lines, its verdict) with the pack laid over the plain plan and judged against it. A pack never refuses a
    plan: where the linter refuses the plan made with it, the pack is left out, and the plan says so in `context.refused`."""
    laid = context.lay(plain, pack)
    judged = _judge(laid, clear, harden, plain, library, rules, held)
    if lint.verdict(judged) != REFUSED:
        return laid, judged, lint.verdict(judged)
    empty = context.Pack()
    empty.unused = list(pack.unused)
    empty.refused = ["the whole pack: the plan made with it did not pass the linter, so the pack is left out"]
    laid = context.lay(plain, empty)
    judged = _judge(laid, clear, harden, plain, library, rules, held)
    if lint.verdict(judged) == REFUSED:
        return plain, lines, verdict
    return laid, judged, lint.verdict(judged)


def lint_plan(document, clear_raw, harden_raw, library, *, as_of=None, min_status="drafted"):
    """(verdict, lines, notes) for a plan someone else holds: the plain plan is rebuilt here from the inputs and the caller's own
    `as_of` and `min_status`, never from the plan's own, and the plan is compared with it."""
    rules = rules_module.load(library)
    clear, harden = _parsed(clear_raw, CLEAR_SCHEMA), _parsed(harden_raw, HARDEN_SCHEMA)
    held = _bytes_hash(harden_raw)
    handover = intake.read(clear_raw, harden_raw, library, rules, as_of, held)
    plain = _made(handover, library, rules, as_of, plan.clamp(min_status))
    lines = _judge(document, clear, harden, plain, library, rules, held)
    verdict = lint.verdict(lines)
    try:
        notes = [str(n)[:LINE_CAP] for n in lint.notes(document)]
    except Exception:
        notes = []
    return verdict, [str(l)[:LINE_CAP] for l in lines], notes
