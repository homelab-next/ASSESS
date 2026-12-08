"""What ASSESS hands back (design 6.2): `assess-handback/1`, a pure function of a plan and its fold.

It holds a row for each check that is not `pass-stated`, in the words of the library that owns the subject, and says nothing
more: a stated pass removes a row and settles nothing in CLEAR, HARDEN or HUNT, whose own decisions a person answers. No text
of a result's note is in it. Nothing is read but the two arguments: no clock, no file.
"""

import re

from . import __version__, contract, standing, text

SCHEMA = "assess-handback/1"
SAYS = {
    "clear": "the monitoring period is not shown to have met its exit criteria",
    "harden": "treat the measure as not verified: what waits for its final verification stays held; plan again where it failed",
    "temporary-fail": "the temporary measure is not in the state its owner decided",
    "temporary-open": "the temporary measure is not shown to be in the state its owner decided",
    "hunt": "no deployed detection is shown for the technique",
}
CLOSE = {
    "open": "checks remain that are not pass-stated, so the plan is not shown to hold; closing is a person's decision",
    "none": "no check is open or failed, and each is a claim written in a file; closing is still a person's decision",
    "empty": "the plan holds no check, so nothing is shown; closing is a person's decision",
}
KINDS = {"clear": "plan-defect", "harden": "control-gap", "hunt": "detection-gap"}
_MEASURE = re.compile(r"state:(M[0-9]{4})")


def owner(step):
    """(library, kind, subject) of the library that owns a check's subject, or None where no library does. The subject is
    a mitigation or a technique ID, or the step's ID in its plain form."""
    item = step.get("item")
    if not isinstance(item, str):
        return None
    name = text.safe_id(step.get("id"))
    if item.startswith("detect:"):
        return "hunt", KINDS["hunt"], text.technique(item[7:]) or text.safe_id(item[7:])
    found = _MEASURE.fullmatch(item)
    if found:
        return "harden", KINDS["harden"], found.group(1)
    source = step.get("source") if isinstance(step.get("source"), dict) else {}
    if item == "sustain:temporary" or source.get("library") == "harden":
        return "harden", KINDS["harden"], name
    if (isinstance(source.get("source"), str) and source["source"].startswith("clear:")) or source.get("library") == "clear":
        return "clear", KINDS["clear"], name
    return None


def _says(step, library, word):
    if library == "hunt":
        return SAYS["hunt"]
    if library == "clear":
        return SAYS["clear"]
    if step.get("item") == "sustain:temporary":
        return SAYS["temporary-fail"] if word == "fail" else SAYS["temporary-open"]
    return SAYS["harden"]


def build(plan, fold):
    """The sealed document of a plan and its fold. The counts are counted again from the standings, so no count given is
    believed; a check the fold does not hold is `not-run`, and a standing that is no word of the five is `unknown`."""
    held = fold.get("steps") if isinstance(fold, dict) and isinstance(fold.get("steps"), dict) else {}
    counts = {word: 0 for word in standing.WORDS}
    results, holds, improvements = [], [], []
    for name, step in standing.checks(plan):
        row = held.get(name) if isinstance(held.get(name), dict) else {}
        word = row.get("standing", "not-run")
        word = word if isinstance(word, str) and word in standing.WORDS else "unknown"
        counts[word] += 1
        sha = row.get("result_sha256")
        if isinstance(sha, str) and word != "not-run":
            results.append({"step": name, "result_sha256": sha, "standing": word})
        if word == "pass-stated":
            continue
        found = owner(step)
        if found is None:
            continue
        library, kind, subject = found
        holds.append({"library": library, "subject": subject, "step": name, "standing": word,
                      "says": _says(step, library, word)})
        if word == "fail":
            improvements.append({"library": library, "kind": kind, "subject": subject, "step": name, "phase": "assess"})
    total = sum(counts.values())
    open_ = total - counts["pass-stated"]
    body = {
        "schema": SCHEMA, "library": contract.TOKEN, "version": __version__,
        "plan_sha256": plan.get("sha256") if isinstance(plan, dict) and isinstance(plan.get("sha256"), str) else None,
        "results": results, "counts": counts, "holds": holds, "improvements": improvements,
        "close": {"decision": "decision:close", "open": open_,
                  "says": CLOSE["empty"] if total == 0 else CLOSE["open"] if open_ else CLOSE["none"]},
    }
    return {**body, "sha256": contract.sha256(body)}


def is_open(document):
    """Whether anything is open or failed, or nothing is checked at all: the exit is then 3, and 0 only otherwise."""
    close = document.get("close") if isinstance(document, dict) else None
    counts = document.get("counts") if isinstance(document, dict) else None
    if not isinstance(close, dict) or not isinstance(counts, dict):
        return True
    return close.get("open") != 0 or sum(n for n in counts.values() if isinstance(n, int)) == 0
