"""The fold (design 4.2): a pure function of a plan's step and the records that name it. A standing is never stored.

The cautious reading rules throughout. Nothing unanswered, partial, stale or invalid counts as `pass-stated`, and
`pass-stated` is a claim written in a file: no word above it is reachable here. Nothing is read but what is given: no clock, no file.
"""

from . import contract, results, text

WORDS = ("pass-stated", "fail", "unknown", "stale", "not-run")
# the seven lines of design 4.3 that a standing is explained by, and the sentences this module adds; no word is `pass` alone
LINES = ("No result is recorded for this check.",
         "The result names another plan or another version of the check.",
         "The look covered only a part of the scope.",
         "An expected evidence has no locator.",
         "The look was not shown to be able to see what it looked for.",
         "The step this check re-tests is not recorded done.",
         "The run was invalid: an input differed, a record did not arrive, or the look itself failed.")
SAYS = {
    "pass-stated": "A record states the whole scope was looked at, with a locator for every required evidence: a claim written in a file.",
    "fail": "A record says the check failed.",
    "says-unknown": "A record says nothing, or not enough, was seen.",
}
# an item that must name entities: an empty scope is never `whole`
_NAMES_ENTITIES = ("state:", "restore:", "sustain:watch", "sustain:temporary")
# after every time of the form, so that a record whose time cannot be read is the latest of the records that are no pass
_LATEST = "~"


def _expected(step):
    """{evidence word: required} of a step, or None where the plan says none."""
    return results._expected(step)


def _own(step, record, plan_sha256):
    """(word, line) of one record that names the step, by itself."""
    ref = step.get("ref")
    item_hash = ref.get("item_sha256") if isinstance(ref, dict) else None
    if (plan_sha256 is not None and record.get("plan_sha256") != plan_sha256) or not results._hex(record.get("item_sha256")) \
            or record.get("item_sha256") != item_hash or not results._hex(record.get("plan_sha256")):
        return "stale", LINES[1]
    result = record.get("result")
    if result == "fail":
        return "fail", SAYS["fail"]
    if result == "unknown":
        return "unknown", SAYS["says-unknown"]
    if result != "pass":
        return "unknown", LINES[6]
    try:
        lines = results.problems(record, {"sha256": plan_sha256, "steps": [step]} if plan_sha256 is not None else {"steps": [step]})
    except Exception:
        lines = ["record: cannot be read"]
    if any(not isinstance(line, results.Note) for line in lines):
        return "unknown", LINES[6]
    if record.get("scope") != "whole":
        return "unknown", LINES[2]
    scope = step.get("scope")
    if not isinstance(scope, dict) or scope.get("cut") != 0:
        return "unknown", LINES[2]
    item = step.get("item")
    entities = scope.get("entities")
    if not isinstance(item, str) or not isinstance(entities, list):
        return "unknown", LINES[6]
    if item.startswith(_NAMES_ENTITIES) and not entities:
        return "unknown", LINES[2]
    expected = _expected(step)
    if expected is None:
        return "unknown", LINES[6]
    given = {}
    for entry in record.get("evidence") if isinstance(record.get("evidence"), list) else ():
        if isinstance(entry, dict) and isinstance(entry.get("id"), str):
            given[entry["id"]] = entry.get("locator")
    for word, required in expected.items():
        locator = given.get(word)
        if required and not (isinstance(locator, str) and locator.strip()):
            return "unknown", LINES[3]
    return "pass-stated", SAYS["pass-stated"]


def _key(record):
    """What orders records by `ended`: a time of the form is its own text, which sorts as the time does."""
    ended = record.get("ended")
    return ended if results._utc(ended) else _LATEST


def _decide(step, records, plan_sha256):
    """(word, line, the deciding record) of the records that name the step, in the order given."""
    named = [r for r in records if isinstance(r, dict) and isinstance(r.get("step"), str) and r["step"] == step.get("id")]
    if not named:
        return "not-run", LINES[0], None
    own = [_own(step, r, plan_sha256) for r in named]
    latest = max(range(len(named)), key=lambda i: (_key(named[i]), i))
    passed = [i for i, (word, _) in enumerate(own) if word == "pass-stated"]
    chosen = latest
    if passed and passed[-1] < len(named) - 1:
        chosen = len(named) - 1          # a record that is no pass, written after the last pass, decides
    return own[chosen][0], own[chosen][1], named[chosen]


def of(step, records, plan_sha256=None):
    """The word of a step of a plan (a dict) over the records given. `plan_sha256` is the plan's hash: a record that names
    another is stale; where it is not given, only the version of the check is compared (the fold always gives it)."""
    if not isinstance(step, dict) or not isinstance(records, (list, tuple)):
        return "not-run"
    return _decide(step, records, plan_sha256)[0]


def _hash(record):
    try:
        return contract.sha256(record)
    except (TypeError, ValueError, RecursionError, OverflowError):
        return contract.sha256(results.shown(record))


def checks(plan):
    """[(name, step)] of the checks of a plan, in its order: the steps that name an item. A name is the step's ID, or its `x-` form
    where the ID is no plain name; a name is held once."""
    steps = plan.get("steps") if isinstance(plan, dict) else None
    found, seen = [], set()
    for step in steps if isinstance(steps, list) else ():
        if not isinstance(step, dict) or not isinstance(step.get("id"), str) or not isinstance(step.get("ref"), dict):
            continue
        name = text.safe_id(step["id"])
        if name not in seen:
            seen.add(name)
            found.append((name, step))
    return found


def fold(plan, records):
    """{"steps": {id: {standing, result_sha256, why}}, "counts": {the five words}} over the checks of a plan: its steps
    that name an item. Nothing is read but the two arguments; nothing is changed or stored."""
    sha = plan.get("sha256") if isinstance(plan, dict) else None
    given = records if isinstance(records, (list, tuple)) else ()
    out = {}
    counts = {word: 0 for word in WORDS}
    for name, step in checks(plan):
        word, line, record = _decide(step, given, sha if results._hex(sha) else "")
        out[name] = {"standing": word, "result_sha256": _hash(record) if record is not None else None, "why": line}
        counts[word] += 1
    return {"steps": out, "counts": counts}
