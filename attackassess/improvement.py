"""The hand-off record `improvement/1` as ASSESS writes and checks it (the shared contract, part 16): the template that code prints
for a check that failed or stayed open, and the check of one a person filled.

ASSESS invents no lesson: `lessons` is empty in a template, and an empty one is refused by the check. The libraries it may name
are those of the contract (`clear`, `hunt`, `harden`). Takes no action; no line it writes holds any of a record's text.
"""

import re
import tomllib

from pathlib import Path

from . import contract, handback, results, standing
from .files import regular

SCHEMA = "improvement/1"
LIBRARIES = ("clear", "hunt", "harden")
KINDS = ("plan-defect", "order-defect", "procedure-defect", "detection-gap", "control-gap", "comms-gap")
PHASES = ("hunt", "clear", "harden", "assess", "other")
KEYS = ("schema", "id", "author", "library", "kind", "phase", "subject", "plan_sha256", "steps", "ledger", "evidence", "lessons",
        "lacked", "proposal")
PROPOSAL_KEYS = ("library", "change")
# the longest text and the longest list the contract's readers take
TEXT_CAP = 1000
LIST_CAP = 100
LOCATOR_CAP = 300
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,39}")
_PLACE = re.compile(r"[A-Za-z_]+(?:\[[0-9]+\])?(?:\.[a-z]+)?")


def _text(value, place, lines, required=True):
    """The line a text earns at its place (never the text): not a text, empty, too long, withheld by the screen, or holding an
    absolute path."""
    if value is None and not required:
        return
    if not isinstance(value, str):
        lines.append(f"{place}: is not a text")
    elif not value.strip():
        lines.append(f"{place}: is empty")
    elif len(value) > TEXT_CAP:
        lines.append(f"{place}: is longer than {TEXT_CAP} characters")
    else:
        results._text_line(value, place, lines)


def _list(value, place, lines, whole):
    """The lines of a list of texts (or of line numbers where `whole`)."""
    if not isinstance(value, list):
        lines.append(f"{place}: is no list")
        return
    if len(value) > LIST_CAP:
        lines.append(f"{place}: holds more than {LIST_CAP} entries")
        return
    for i, entry in enumerate(value):
        if whole:
            if type(entry) is not int or entry < 1:
                lines.append(f"{place}[{i}]: is no line number")
        else:
            _text(entry, f"{place}[{i}]", lines)


def _word(data, key, words, lines, required=True, at=""):
    """The line of a key that is missing, or is no word of the list; `at` is the place of the table it is in."""
    if key not in data:
        if required:
            lines.append(f"{at}{key}: missing")
        return
    value = data[key]
    if not (isinstance(value, str) and value in words):
        lines.append(f"{at}{key}: is no word of the list")


def problems(data):
    """The lines a parsed record earns, in a fixed order; an error is a plain `str`, a note a `results.Note`. Each starts with
    its place and holds none of the record's text. Never raises."""
    if not isinstance(data, dict):
        return ["record: is not a table"]
    lines = []
    if any(key not in KEYS for key in data):
        lines.append("record: unknown key")
    if data.get("schema") != SCHEMA:
        lines.append("schema: is not improvement/1")
    if "id" in data and not (isinstance(data["id"], str) and _ID.fullmatch(data["id"])):
        lines.append("id: is no id of up to 40 letters, digits, dots, dashes and underscores")
    if "author" in data:
        _text(data["author"], "author", lines)
    _word(data, "library", LIBRARIES, lines)
    _word(data, "kind", KINDS, lines)
    _word(data, "phase", PHASES, lines, required=False)
    if "subject" not in data:
        lines.append("subject: missing")
    else:
        _text(data["subject"], "subject", lines)
    if "plan_sha256" in data and not results._hex(data["plan_sha256"]):
        lines.append("plan_sha256: is not 64 lower-case hex digits")
    for key, whole in (("steps", False), ("evidence", False), ("ledger", True)):
        if key in data:
            _list(data[key], key, lines, whole)
    if "lessons" not in data:
        lines.append("lessons: missing")
    else:
        _text(data["lessons"], "lessons", lines)
    if "lacked" in data:
        _text(data["lacked"], "lacked", lines)
    if "proposal" in data:
        rows = data["proposal"]
        if not isinstance(rows, list) or len(rows) > LIST_CAP:
            lines.append("proposal: is no list of tables, at most " + str(LIST_CAP))
        else:
            for i, row in enumerate(rows):
                at = f"proposal[{i}]"
                if not isinstance(row, dict):
                    lines.append(f"{at}: is no table")
                    continue
                if any(key not in PROPOSAL_KEYS for key in row):
                    lines.append(f"{at}: unknown key")
                _word(row, "library", LIBRARIES, lines, at=at + ".")
                if "change" not in row:
                    lines.append(f"{at}.change: missing")
                else:
                    _text(row["change"], f"{at}.change", lines)
    return [line if isinstance(line, results.Note) else _one_line(line) for line in lines][:results.MAX_LINES]


def _one_line(line):
    """A line of at most 300 printable ASCII characters."""
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in str(line))[:300]


def stale_note(data, plan):
    """The note of a record that names another plan than the one given; None where it matches or names none."""
    if isinstance(data, dict) and isinstance(plan, dict) and data.get("plan_sha256") not in (None, plan.get("sha256")):
        return results.Note("plan_sha256: stale: the plan it rests on has changed since")
    return None


def load(path):
    """(the record, its lines): None and one line where the file is no plain TOML file of a size that can be read."""
    try:
        where = Path(path)
        raw = regular(where, where.parent)
        data = tomllib.loads(raw.decode("utf-8")) if raw is not None else None
    except (TypeError, ValueError, RecursionError, OSError):
        data = None
    if data is None:
        return None, ["record: cannot be read"]
    return data, problems(data)


def shown(data):
    """The record as it may be shown: its own keys only, every text held to the screen."""
    if not isinstance(data, dict):
        return {}
    out = {}
    for key in KEYS:
        if key not in data:
            continue
        value = data[key]
        if key in ("steps", "evidence", "ledger") and isinstance(value, list):
            out[key] = [results._shown(entry) for entry in value[:LIST_CAP]]
        elif key == "proposal" and isinstance(value, list):
            out[key] = [{k: results._shown(row[k]) for k in PROPOSAL_KEYS if k in row} if isinstance(row, dict) else results.WITHHELD
                        for row in value[:LIST_CAP]]
        else:
            out[key] = results._shown(value)
    return out


def _quoted(value):
    return results._plain(value)


def template(plan, result):
    """The TOML of a record to hand back for one result that is not a stated pass that stands: the owner of the subject, the kind,
    the plan and the step by hash and ID, the locators that are plain, and `lessons` left empty. A ValueError where the result
    is no record of a step of this plan, is for another plan or version of the check, stands as a stated pass, or the step has
    no owner. A fault of the record elsewhere is no reason to refuse: a doubtful fail is a fail, and a locator that is not plain is left out."""
    if not isinstance(plan, dict) or not results._hex(plan.get("sha256")) or not isinstance(result, dict):
        raise ValueError("the plan or the result is no document")
    step = results._step_of(plan, result.get("step"))
    ref = step.get("ref") if step is not None else None
    if not isinstance(ref, dict):
        raise ValueError("the result names no check of the plan")
    if result.get("plan_sha256") != plan["sha256"] or result.get("item_sha256") != ref.get("item_sha256"):
        raise ValueError("the result is for another plan or another version of the check")
    if standing.of(step, [result], plan["sha256"]) == "pass-stated":
        raise ValueError("the result stands as a stated pass: there is nothing to hand back")
    found = handback.owner(step)
    if found is None:
        raise ValueError("no library owns the subject of the check")
    library, kind, subject = found
    step_id = result["step"]
    locators = []
    for entry in result.get("evidence") if isinstance(result.get("evidence"), list) else ():
        value = entry.get("locator") if isinstance(entry, dict) else None
        if isinstance(value, str) and value.strip() and len(value) <= LOCATOR_CAP and all(32 <= ord(c) < 127 for c in value):
            lines = []
            results._text_line(value, "evidence", lines)
            if not lines:
                locators.append(value)
    name = "IMP-" + contract.sha256(["improvement", plan["sha256"], step_id])[:12]
    out = [
        "# An improvement: what a check that failed or stayed open taught about a library's content. One subject to a file.",
        "# ASSESS wrote what it knows from the plan and the result. A person writes the lessons: none was learned here.",
        "# Name places by step id or locator, never by a path on a disk.",
        f'schema = "{SCHEMA}"',
        f"id = {_quoted(name)}",
        'author = "your name"',
        f"library = {_quoted(library)}",
        f"kind = {_quoted(kind)}",
        'phase = "assess"',
        f"subject = {_quoted(subject)}",
        f'plan_sha256 = "{plan["sha256"]}"',
        f"steps = [{_quoted(step_id)}]",
        "evidence = [" + ", ".join(_quoted(v) for v in locators) + "]",
        'lessons = ""',
        '# lacked = "what the plan did not have"',
        "",
        "# [[proposal]]                   # a change of content, for each library it concerns",
        f'# library = "{library}"',
        '# change = "what to change, in words"',
    ]
    return "\n".join(out) + "\n"
