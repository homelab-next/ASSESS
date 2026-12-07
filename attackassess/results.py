"""The result record `assess-result/1` (design 4.1): its template, and its check against the plan.

Takes no action: nothing is run, fetched or evaluated. The text of a result file is hostile, so no line of output holds
any of it, and `shown` gives the record with every text held to the screen.
"""

import re
import tomllib
import unicodedata
from pathlib import Path

from . import danger, text
from .files import regular
from .model import EVIDENCE, RESULTS, SCOPES

SCHEMA = "assess-result/1"
TOP_KEYS = ("schema", "step", "plan_sha256", "item_sha256", "result", "scope", "runner", "started", "ended", "note", "evidence")
EVIDENCE_KEYS = ("id", "locator", "sha256")
# the lines of one check, and the evidence entries one record shows: no record that is well formed needs more
MAX_LINES = 100
WITHHELD = "[withheld: obscured]"
# the longest text the screen reads: its patterns are slow on a long text, and no note or locator needs more
TEXT_CAP = 2000

_HEX64 = re.compile(r"[0-9a-f]{64}")
_TIME = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z")
_RUNNER = re.compile(r"(person|model|persona):[^/\\~]+")
# a path on a disk: a token that starts with a slash, a back slash, `~`, `file:` or a drive letter
_PATH = re.compile(r"(?:^|[\s\"'(\[{<])(?:[/\\]|~(?:[/\\]|\s|$)|file:|[A-Za-z]:[/\\])")

_screen = None


class Note(str):
    """A line that is a note and no error of the file."""


def _classed(value):
    """The class that withholds a text, or None. A control, format or surrogate character hides what a text says, and so
    does a text too long to be read."""
    global _screen
    if len(value) > TEXT_CAP or any(not c.isspace() and unicodedata.category(c) in ("Cc", "Cf", "Cs") for c in value):
        return "obscured"
    if _screen is None:
        _screen = danger.load()
    return _screen.withheld(text.one_line(value, 10 ** 9)[0], "input")[1]


def _text_line(value, place, lines, path=True):
    """Adds the line a text earns at its place (never the text): not a text, withheld by the screen, or holding a path."""
    if not isinstance(value, str):
        lines.append(f"{place}: is not a text")
        return
    cls = _classed(value)
    if cls is not None:
        lines.append(f"{place}: [withheld: {cls}]")
    elif path and _PATH.search(text.one_line(value, 10 ** 9)[0]):
        lines.append(f"{place}: holds an absolute path")


def _utc(value):
    """Whether a value is a real UTC time of the form YYYY-MM-DDTHH:MM:SSZ."""
    found = _TIME.fullmatch(value) if isinstance(value, str) else None
    if found is None:
        return False
    year, month, day, hour, minute, second = map(int, found.groups())
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    days = (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[month - 1] if 1 <= month <= 12 else 0
    return 1 <= day <= days and hour < 24 and minute < 60 and second < 60


def _hex(value):
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def _step_of(plan, step_id):
    """The step of the plan with this ID, or None."""
    steps = plan.get("steps") if isinstance(plan, dict) else None
    for step in steps if isinstance(steps, list) else ():
        if isinstance(step, dict) and step.get("id") == step_id:
            return step
    return None


def _expected(step):
    """{evidence word: required} of a step, or None where the plan says none."""
    entries = step.get("evidence") if isinstance(step, dict) else None
    if not isinstance(entries, list):
        return None
    return {e["id"]: e.get("required") is True for e in entries if isinstance(e, dict) and isinstance(e.get("id"), str)}


def _evidence_lines(data, step, lines):
    """The lines of the evidence entries."""
    entries = data["evidence"]
    if not isinstance(entries, list):
        lines.append("evidence: is no list")
        return
    expected = _expected(step)
    seen = set()
    for i, entry in enumerate(entries):
        if len(lines) >= MAX_LINES:
            return
        at = f"evidence[{i}]"
        if not isinstance(entry, dict):
            lines.append(f"{at}: is no table")
            continue
        if any(key not in EVIDENCE_KEYS for key in entry):
            lines.append(f"{at}: unknown key")
        word = entry.get("id")
        if "id" not in entry:
            lines.append(f"{at}.id: missing")
        elif not isinstance(word, str) or word not in EVIDENCE:
            lines.append(f"{at}.id: is no word of the list")
        elif word in seen:
            lines.append(f"{at}.id: is named twice")
        elif expected is not None and word not in expected:
            lines.append(f"{at}.id: is not expected by the step")
        else:
            seen.add(word)
        if "locator" not in entry:
            lines.append(f"{at}.locator: missing")
        else:
            _text_line(entry["locator"], f"{at}.locator", lines)
        if entry.get("sha256", "") != "" and not _hex(entry["sha256"]):
            lines.append(f"{at}.sha256: is not 64 lower-case hex digits")


def _pass_note(data, step):
    """The reasons a stated pass folds to unknown (design 4.2), as one note, or None. Not an error of the file."""
    reasons = []
    if data["scope"] != "whole":
        reasons.append("scope is not whole")
    required = {w for w, needed in (_expected(step) or {}).items() if needed} if step is not None else None
    given = {}
    entries = data.get("evidence")
    for entry in entries if isinstance(entries, list) else ():
        if isinstance(entry, dict) and isinstance(entry.get("id"), str):
            given[entry["id"]] = entry.get("locator")
    blank = [w for w in (required if required is not None else given)
             if not isinstance(given.get(w), str) or not given[w].strip()]
    if blank:
        reasons.append("an evidence has no locator")
    return Note("result: stated pass, folds to unknown: " + "; ".join(reasons)) if reasons else None


def problems(data, plan=None):
    """The lines a parsed record earns, in a fixed order, at most MAX_LINES: an error is a `str`, a note a `Note`. Each starts
    with its place and holds none of the record's text. With a plan: the step, the evidence and the hashes are read
    against it. Never raises."""
    if not isinstance(data, dict):
        return ["record: is not a table"]
    lines = []
    if any(key not in TOP_KEYS for key in data):
        lines.append("record: unknown key")
    for key in TOP_KEYS[:9]:
        if key not in data:
            lines.append(f"{key}: missing")
    if data.get("schema", SCHEMA) != SCHEMA:
        lines.append("schema: is no word of the list")

    step_id = data.get("step")
    step = None
    if "step" in data:
        _text_line(step_id, "step", lines)
        if plan is not None and isinstance(step_id, str):
            step = _step_of(plan, step_id)
            if step is None or not isinstance(step.get("ref"), dict):
                lines.append("step: is no step of the plan")
        elif isinstance(step_id, str) and not step_id.strip():
            lines.append("step: is empty")

    for key, source in (("plan_sha256", plan), ("item_sha256", step.get("ref") if step is not None else None)):
        if key not in data:
            continue
        if not _hex(data[key]):
            lines.append(f"{key}: is not 64 lower-case hex digits")
        elif isinstance(source, dict) and source.get("sha256" if key == "plan_sha256" else "item_sha256") not in (None, data[key]):
            lines.append(Note(f"{key}: stale"))

    for key, words in (("result", RESULTS), ("scope", SCOPES)):
        if key in data and not (isinstance(data[key], str) and data[key] in words):
            lines.append(f"{key}: is no word of the list")
    if "runner" in data:
        runner = data["runner"]
        if not isinstance(runner, str):
            lines.append("runner: is not a text")
        elif _RUNNER.fullmatch(runner) is None:
            lines.append("runner: is no principal")
        else:
            _text_line(runner, "runner", lines, path=False)
    for key in ("started", "ended"):
        if key in data and not _utc(data[key]):
            lines.append(f"{key}: is not UTC of the form YYYY-MM-DDTHH:MM:SSZ")
    if "note" in data:
        _text_line(data["note"], "note", lines)
    if "evidence" in data:
        _evidence_lines(data, step, lines)

    if data.get("result") == "pass" and data.get("scope") in SCOPES:
        stated = _pass_note(data, step)
        if stated is not None:
            lines.append(stated)
    return lines[:MAX_LINES]


def load(path):
    """(the record, its lines): the record is None, with one line, where the file is no plain file of a size that can be read,
    no UTF-8 or no TOML. A link is never followed. The line never names the path."""
    try:
        where = Path(path)
        raw = regular(where, where.parent)
        data = tomllib.loads(raw.decode("utf-8")) if raw is not None else None
    except (TypeError, ValueError, RecursionError, OSError):   # TOMLDecodeError and UnicodeDecodeError are ValueErrors
        data = None
    if data is None:
        return None, ["record: cannot be read"]
    return data, problems(data)


def _shown(value):
    """One value of a record as it may be shown: a text that fails the screen by its class, what is no text, number or
    truth word (a date, a table) by the obscured word."""
    if isinstance(value, str):
        cls = None if _hex(value) else _classed(value)   # a hash is its shape alone; the screen reads it as a word
        return value if cls is None else f"[withheld: {cls}]"
    return value if isinstance(value, (bool, int)) else WITHHELD


def shown(data):
    """The record as it may be shown: its own keys only, every text held to the screen, a list of evidence cut at
    MAX_LINES. A new value: the record is not changed."""
    if not isinstance(data, dict):
        return {}
    out = {key: _shown(data[key]) for key in TOP_KEYS if key in data and key != "evidence"}
    entries = data.get("evidence")
    if isinstance(entries, list):
        out["evidence"] = [{key: _shown(entry[key]) for key in EVIDENCE_KEYS if key in entry} if isinstance(entry, dict)
                           else WITHHELD for entry in entries[:MAX_LINES]]
    elif "evidence" in data:
        out["evidence"] = WITHHELD
    return out


def _plain(value):
    """A text that is written into the template: plain printable ASCII, else ValueError."""
    if not isinstance(value, str) or not all(32 <= ord(c) < 127 for c in value):
        raise ValueError("the plan holds an ID that is no plain text")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def template(plan, step_id):
    """The TOML of a result for one step: its ID, both hashes and one evidence for each the step expects, and none of the
    plan's texts. A step the plan does not hold, or a plan with no hash, is a ValueError."""
    step = _step_of(plan, step_id)
    ref = step.get("ref") if step is not None else None
    if not isinstance(ref, dict):
        raise ValueError("the step is not a step of the plan, or has no item")
    plan_sha, item_sha = plan.get("sha256"), ref.get("item_sha256")
    if not _hex(plan_sha) or not _hex(item_sha):
        raise ValueError("the plan or the step holds no hash")
    out = [f'schema = "{SCHEMA}"', f"step = {_plain(step_id)}", f'plan_sha256 = "{plan_sha}"', f'item_sha256 = "{item_sha}"']
    out += [f'{key} = ""' for key in ("result", "scope", "runner", "started", "ended", "note")]
    for word in _expected(step) or ():
        out += ["", "[[evidence]]", f"id = {_plain(word)}", 'locator = ""', 'sha256 = ""']
    return "\n".join(out) + "\n"
