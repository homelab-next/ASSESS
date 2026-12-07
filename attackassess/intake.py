"""Reading the hand-overs of CLEAR's and HARDEN's plans (design 1).

Every value of a document is hostile data. `parse` refuses what cannot be a document at all (exit 2); `clear`, `harden`
and `read` are pure, never raise on content, require nothing and refuse nothing: what is missing is replaced by the most
cautious reading and said, as a default or as an incomplete row; what is not understood is left out and noted; every text is
held to one printable line, cut at a cap and passed through the screen, and is never put into a question, a rule or a
command: it is shown as data under its own key. Nothing but the keys the design names is read.
"""

import difflib
import hashlib
import json
import re

from . import contract, text
from .model import (CLAIMS_CAP, ENTITY_CAP, ITEM_CAP, KINDS, NORMALIZE_CAP, ROLES, SEVERITIES, STATUSES,
                    PLAN_STEP_CAP, TECHNIQUE_CAP, TOTAL_ENTITY_CAP, BadInput)
from .rules import ABSENT

CLEAR_SCHEMA, HARDEN_SCHEMA = "clear-plan/1", "harden-plan/1"
MAX_BYTES, MAX_DEPTH = 16_000_000, 32
LINE_CAP, NOTE_CAP = 300, 200
INCIDENT = "incident"
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/\\-]{0,199}")
ACTION = re.compile(r"[a-z][a-z0-9-]{0,59}")
VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,39}")
ATTACK_VERSION = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){0,2}")
SHA = re.compile(r"[0-9a-f]{64}")
DATE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})")
SURROGATE = re.compile("[\ud800-\udfff]")
FORM = re.compile(r"x-[0-9a-f]{16}")
# the keys that are read, and no others (design 1.1, 1.2)
CLEAR_TOP = ("schema", "library", "version", "sha256", "record_id", "record_sha256", "record_confirmed", "attack_version",
             "as_of", "incomplete", "return_to_hunt", "declaration", "standing", "hardening", "handover", "steps")
CLEAR_STEP = ("id", "action", "target", "title", "approver")
CLEAR_ASSESS = ("claims", "undetected", "monitor")
CLEAR_CLAIM = ("claim", "target", "after_step", "kind")
CLEAR_MONITOR = ("days", "exit", "watched", "also_watch")
HARDEN_TOP = ("schema", "library", "version", "sha256", "as_of", "input", "standing", "incomplete", "handover", "measures",
              "normalize", "steps", "not_planned", "if_confirmed")
HARDEN_STEP = ("id", "action", "subject", "approver")
HARDEN_MEASURE = ("mitigation", "techniques", "where")
HARDEN_NORMALIZE = ("subject", "clear_step", "action", "target", "owner", "due", "clear_lifts")
# the incomplete row of a cut: its target, and `<what>: N left out`
CUT_TARGET = {"claims": "claims", "techniques": "techniques", "entities in all": "entities", "normalize rows": "normalize",
              "watched": "watched", "exit": "exit", "not planned": "not-planned", "unreadable rows": "unreadable-rows",
              "unknown ids": "unknown-ids"}
# the lists whose rows can be unreadable, in the order they are named in design 1.3
ROW_LISTS = ("claims", "measures", "assess", "not_planned", "if_confirmed", "normalize")
UNREADABLE = "the row cannot be read"
CLEAR_FIELDS = ("sha256", "hash_ok", "version", "record_id", "record_sha256", "record_confirmed", "as_of", "severity",
                "return_to_hunt", "incomplete", "hardening_sha256", "weakest", "attack_version", "steps", "claims",
                "undetected", "stated", "unknown_ids", "monitor", "defaults", "incomplete_rows", "notes")
HARDEN_FIELDS = ("sha256", "hash_ok", "version", "as_of", "clear_plan_sha256", "weakest", "incomplete", "steps", "measures",
                 "normalize", "not_planned", "if_confirmed", "unknown_ids", "defaults", "incomplete_rows", "notes")
HANDOVER_FIELDS = ("clear", "harden", "pair", "as_of", "harden_bytes_sha256", "defaults", "incomplete_rows", "notes")


class _Side:
    FIELDS = ()
    _data = None

    def __init__(self, **found):
        self._data = {name: found[name] for name in self.FIELDS}

    def __getattr__(self, name):
        data = self._data
        if data is not None and name in data:
            return data[name]
        raise AttributeError(name)

    def as_dict(self):
        return dict(self._data)

    def __eq__(self, other):
        return type(other) is type(self) and self._data == other._data

    __hash__ = None


class ClearSide(_Side):
    """What was read of a `clear-plan/1`. Every list is in a fixed order, so the same document in any order is an equal
    value (a row that cannot be read at all is named by its position, and is the one thing a shuffle changes)."""
    FIELDS = CLEAR_FIELDS


class HardenSide(_Side):
    """What was read of a `harden-plan/1`."""
    FIELDS = HARDEN_FIELDS


class HandOver(_Side):
    """The two sides, how they pair, and the defaults, incomplete rows and notes of both."""
    FIELDS = HANDOVER_FIELDS


def parse(raw, schema):
    """The document in the bytes, or BadInput: not JSON, a number that is not finite, a key twice, nesting over 32, over
    16 MB, not an object, another schema. The message never repeats the document's own text."""
    if not isinstance(raw, (bytes, bytearray)):
        raise BadInput("the input is not bytes")
    if len(raw) > MAX_BYTES:
        raise BadInput("the input is over 16 MB")

    def pairs(items):
        found = {}
        for key, value in items:
            if key in found:
                raise BadInput("a key is given twice")
            found[key] = value
        return found

    def constant(_name):
        raise BadInput("the input holds a number that is not a number")

    def number(digits):
        value = float(digits)
        if value != value or value in (float("inf"), float("-inf")):
            raise BadInput("the input holds a number that is not finite")
        return value

    try:
        document = json.loads(bytes(raw).decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant,
                              parse_float=number)
    except BadInput:
        raise
    except (ValueError, RecursionError):
        raise BadInput("the input is not JSON") from None
    stack = [(document, 1)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, (dict, list)):
            if depth > MAX_DEPTH:
                raise BadInput("the input is nested over 32 deep")
            stack.extend((inner, depth + 1) for inner in (value.values() if isinstance(value, dict) else value))
    if not isinstance(document, dict):
        raise BadInput("the input is not an object")
    if document.get("schema") != schema:
        raise BadInput(f"the input is not a {schema} document")
    return document


def _x(value):
    """`x-` and the first 16 hex digits of the hash of a text: a name for what is not plainly an ID."""
    return "x-" + hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _calendar(value):
    """Whether the value is a real date as YYYY-MM-DD, from 2000 to 2999."""
    found = DATE.fullmatch(value) if isinstance(value, str) else None
    if not found:
        return False
    year, month, day = (int(g) for g in found.groups())
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    last = (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[month - 1] if 1 <= month <= 12 else 0
    return 2000 <= year <= 2999 and 1 <= day <= last


def _whole(value):
    """A whole number (a boolean is no number)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _keep_line(value):
    """The one line of a text as `text.one_line` makes it, with no cut and a lone surrogate kept (it hashes by its code
    point)."""
    return text.one_line_whole(value, keep_surrogates=True)


def _digest(value):
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()


def _hash_of(document):
    """The hash of the document without its own `sha256`, or None where it has no UTF-8 form."""
    try:
        return contract.sha256({k: v for k, v in document.items() if k != "sha256"})
    except (ValueError, TypeError, RecursionError, UnicodeError):
        return None


class _Shared:
    """What the caps over both documents count: the rows that cannot be read, and the IDs the skeleton does not have (design
    1.4: each list has one cap whichever document the rows are in)."""

    def __init__(self):
        self.unknown_rows = {}                      # shown form -> its row, once each
        self.unreadable_at = {name: [] for name in ROW_LISTS}
        self.unreadable_count = {name: 0 for name in ROW_LISTS}

    def merge(self, other):
        for shown, row in other.unknown_rows.items():
            old = self.unknown_rows.get(shown)
            if old is None or (row["source"], row["kind"]) < (old["source"], old["kind"]):
                self.unknown_rows[shown] = row
        for name in ROW_LISTS:
            self.unreadable_at[name] = sorted(self.unreadable_at[name] + other.unreadable_at[name])[:ITEM_CAP]
            self.unreadable_count[name] += other.unreadable_count[name]


class _Reader:
    """What one document's reading says: notes, defaults, incomplete rows, and the counts of what was dropped."""

    def __init__(self, library, rules, side, shared=None, deferred=False):
        self.library, self.rules, self.screen, self.side = library, rules, library.screen, side
        self.notes, self.defaults, self.incomplete = set(), {}, set()
        self.dropped = 0
        self.forms = {}
        self.written = {}
        self.shared = _Shared() if shared is None else shared
        self.deferred = deferred                    # the caps of the shared rows are applied by the caller, over both documents

    # what is said

    def note(self, line):
        self.notes.add(text.one_line(line, 300)[0])

    def default(self, what, used, why, closes):
        self.defaults[what] = {"what": what, "used": used, "why": why, "closes": closes}

    def unreadable(self, name, at):
        """A row of the list `name` that cannot be read: counted, and its position kept for the first ITEM_CAP of all."""
        self.shared.unreadable_count[name] += 1
        if len(self.shared.unreadable_at[name]) < ITEM_CAP:
            self.shared.unreadable_at[name].append(at)

    def unreadable_rows(self):
        """The incomplete rows of the rows that cannot be read: the first ITEM_CAP, in the order of ROW_LISTS and of each
        list, each by its position; the rest one counted row."""
        room, shared = ITEM_CAP, self.shared
        for name in ROW_LISTS:
            for at in shared.unreadable_at[name][:room]:
                self.lack(f"{name}[{at}]", UNREADABLE)
            room -= min(room, len(shared.unreadable_at[name]))
        self.cut("unreadable rows", sum(shared.unreadable_count.values()) - ITEM_CAP)

    def unknowns(self):
        """The IDs the skeleton does not have or of a wrong form, once each: the first ITEM_CAP in plain string order of the
        shown form, each with the nearest and an incomplete row; the rest one counted row."""
        shown = sorted(self.shared.unknown_rows)
        kept = []
        for name in shown[:ITEM_CAP]:
            row = self.shared.unknown_rows[name]
            self.lack(name, "not an ID the skeleton has")
            kept.append({**row, "nearest": self.nearest(name, row["kind"])})
        self.cut("unknown ids", len(shown) - ITEM_CAP)
        return kept

    def lack(self, target, lacks):
        self.incomplete.add((target, f"decision:unhandled:{target}", lacks))

    def cut(self, what, count, target=None):
        if count > 0:
            self.note(f"{what}: {count} left out")
            self.lack(target or CUT_TARGET[what], f"{what}: {count} left out")

    def unknown_keys(self, value, known, where):
        """Say how many keys of the table are not read; their values are never touched."""
        if isinstance(value, dict):
            extra = sum(1 for k in value if k not in known)
            if extra:
                self.note(f"{where}: {extra} unknown key(s) not read")

    def get(self, table, key, default=None):
        return table.get(key, default) if isinstance(table, dict) else default

    # text

    def line(self, value, where, cap=LINE_CAP):
        """(the text as it is shown, the class that withheld it or None, whether it was cut, the hash of the whole one line, never
        of the cut one: the identity of the text, design 2.5). A
        text that is empty, or no text, gives None for the line. A lone surrogate has no UTF-8 form: it is withheld as
        obscured."""
        if not isinstance(value, str):
            return None, None, False, None
        if SURROGATE.search(value):
            self.note(f"{where}: withheld (obscured)")
            return "[withheld: obscured]", "obscured", False, _digest(_keep_line(value))
        whole, _ = text.one_line(value, 10 ** 9)
        if not whole:
            return None, None, False, None
        cut = len(whole) > cap
        one = whole[:cap]
        if cut:
            self.note(f"{where}: cut at {cap} characters")
        shown, found = self.screen.withheld(one, hidden=text.hides_format(value))
        if found:
            self.note(f"{where}: withheld ({found})")
        return shown, found, cut, _digest(whole)

    def shown(self, value):
        """A text of a document that the plan names as it is (`version`, `record_id`): its one line cut at the cap, or None
        where it is empty or no text; a text with a lone surrogate has no UTF-8 form and is `x-` and the hash of its one
        line (design 1.3, I29)."""
        if isinstance(value, str) and SURROGATE.search(value):
            return _x(_keep_line(value))
        return text.one_line(value, LINE_CAP)[0] or None

    def key(self, value):
        """The text as it is held: a text with a lone surrogate as it is (it takes the `x-` form), else as one line cut at
        the cap. Two texts that are one line are one."""
        return _keep_line(value) if SURROGATE.search(value) else text.one_line(value, LINE_CAP)[0]

    def form(self, value):
        """An ID or a target as it is held (design 1.3): the text as one line, itself where that is of the ID form, else its
        `x-` form. It is data, shown under its own key and never in a question or a `do`, so no screen turns it into
        anything else."""
        if not isinstance(value, str):
            return _x("\x00" + repr(value))
        found = self.forms.get(value)
        if found is None:
            found = self.forms[value] = self.made(self.key(value), text.hides_format(value))
        return found

    def made(self, line, hidden=False):
        """The form of one line: itself where it is of the ID form, the screen would not withhold it, no format character
        was removed from it (`hidden`) and it is not itself of the shape of an `x-` form; else its `x-` form."""
        if not hidden and not FORM.fullmatch(line) and ID.fullmatch(line) and not self.screen.classes(line):
            return line
        return _x(line)

    def forms_of(self, values):
        """{text: form} for texts. Texts that are one line are one; two different lines that give one form both take the
        `x-` form of their own text."""
        keys = {v: self.key(v) for v in set(values)}
        made = {v: self.made(k, text.hides_format(v)) for v, k in keys.items()}
        lines = {}
        for v, f in made.items():
            lines.setdefault(f, set()).add(keys[v])
        return {v: (made[v] if len(lines[made[v]]) == 1 else _x(keys[v])) for v in keys}

    def texts(self, value, where, count=True):
        """The members of a list that are text, as a list; the others are dropped before anything is counted, and counted. A
        value that is no list is no members."""
        if value is None:
            return []
        if not isinstance(value, list):
            self.note(f"{where}: not a list, left out")
            return []
        kept = [v for v in value if isinstance(v, str)]
        if len(kept) != len(value):
            self.dropped += len(value) - len(kept) if count else 0
            self.note(f"{where}: {len(value) - len(kept)} entries that are no text, dropped")
        return kept

    def entities(self, value, where):
        """A list of entities as a sorted list of forms with no repeat."""
        raw = self.texts(value, where)
        forms = self.forms_of(raw)
        return sorted({forms[v] for v in raw})

    def ids(self, value, pick, where, count=True):
        """(the IDs, the others): a list of technique or mitigation IDs read by `pick` (text.technique or text.mitigation);
        the IDs the skeleton has, sorted, with no repeat; and the shown forms of the others (a wrong form, or an ID the
        skeleton does not have)."""
        raw = self.texts(value, where, count)
        known = self.library.index["techniques" if pick is text.technique else "mitigations"]
        good, others = set(), set()
        for v in raw:
            read = pick(v)
            if read is not None and read in known:
                good.add(read)
            else:
                others.add(read if read is not None else self.form(v))
        return sorted(good), sorted(others)

    def nearest(self, value, kind):
        known = self.library.index["techniques" if kind == "technique" else "mitigations"]
        return difflib.get_close_matches(str(value)[:40], sorted(known), n=3, cutoff=0.5)

    def unknown(self, shown, kind, source):
        """Say an ID the skeleton does not have, once: the row of the first source in plain string order."""
        row = {"subject": shown, "kind": kind, "source": source, "nearest": []}
        old = self.shared.unknown_rows.get(shown)
        if old is None or (source, kind) < (old["source"], old["kind"]):
            self.shared.unknown_rows[shown] = row

    # fields every document has

    def common(self, document):
        """Hash, version, date, incompleteness and the weakest status of a document."""
        ok_hash = _hash_of(document)
        stated = document.get("sha256")
        verified = ok_hash is not None and stated == ok_hash
        if not verified:
            self.default("hash-not-verified", "planned, with the question of the input saying so",
                         f"the hash of the {self.side} plan is absent or is not its own", "a document that carries its own hash")
        version = self.shown(document.get("version"))
        incomplete = document.get("incomplete")
        count = _whole(incomplete) and incomplete >= 0
        if incomplete is not None and not isinstance(incomplete, list) and not count:
            self.note("incomplete: not a list or a number, counted as one")
        standing = self.get(document, "standing")
        weakest = self.get(standing, "weakest")
        return {"sha256": ok_hash, "hash_ok": verified,
                "version": version,
                "as_of": document["as_of"] if _calendar(document.get("as_of")) else None,
                "incomplete": len(incomplete) if isinstance(incomplete, list) else incomplete if count
                else (0 if incomplete is None else 1),
                "weakest": weakest if isinstance(weakest, str) and weakest in STATUSES else None}

    def steps(self, document, label):
        """{form of the ID: the step's fields} for the steps of the document that have a text ID (design 1.3: the ID is held
        in its form, the `x-` one where the screen would withhold it). Two different steps with one form are one: the first
        in plain string order of their fields. `self.written` says which written IDs there are, for an `after_step`."""
        raw = document.get("steps")
        self.written = {}
        if raw is not None and not isinstance(raw, list):
            self.note("steps: not a list, left out")
            return {}
        rows = [step for step in raw or () if isinstance(step, dict) and isinstance(step.get("id"), str)]
        if len(rows) != len(raw or ()):
            self.note(f"steps: {len(raw or ()) - len(rows)} entries that are no step with a text ID, left out")
        forms = self.forms_of(step["id"] for step in rows)
        found = {}
        for step in rows:
            sid = forms[step["id"]]
            self.written[step["id"]] = sid
            row = self.step_row(step, sid, label)
            if sid not in found or json.dumps(row, sort_keys=True) < json.dumps(found[sid], sort_keys=True):
                found[sid] = row
        return found

    def step_row(self, step, sid, label):
        action = step.get("action")
        defaulted = []
        approver = step.get("approver")
        if not (isinstance(approver, str) and approver in ROLES):
            approver = "incident-lead"
            defaulted.append("approver")
        row = {"id": sid, "action": action if isinstance(action, str) and ACTION.fullmatch(action) else "",
               "approver": approver, "labels_defaulted": defaulted}
        if label == "clear":
            target = step.get("target")
            shown, found, _, key = self.line(step.get("title"), f"steps[{sid}].title")
            row.update(target=self.form(target) if isinstance(target, str) else None, title=shown or "", title_key=key,
                       title_withheld=found)
        else:
            subject = step.get("subject")
            row.update(subject=self.form(subject) if isinstance(subject, str) else None)
        return row


def _finish(reader, notes=()):
    if reader.dropped:
        reader.default("non-text-dropped", reader.dropped,
                       "an entry of a list that is no text is no technique, sentence or entity, and is dropped before anything "
                       "is counted", "a document with only text in those lists")
    kept = sorted(reader.notes | set(notes))
    if len(kept) > NOTE_CAP:
        kept = kept[:NOTE_CAP] + [f"{len(kept) - NOTE_CAP} more notes were left out"]
    rows = [{"target": t, "decision": d, "lacks": l, "also": []} for t, d, l in sorted(reader.incomplete)]
    return [reader.defaults[k] for k in sorted(reader.defaults)], rows, kept


def _empty_clear(reader, why):
    reader.note(why)
    reader.lack("handover", "the hand-over could not be read")
    return dict(sha256=None, hash_ok=False, version=None, record_id=None, record_sha256=None, record_confirmed=False,
                as_of=None, severity=reader.rules.severity_unknown, return_to_hunt=True, incomplete=0,
                hardening_sha256=None, weakest=None, attack_version=None, steps={}, claims=[], undetected=[],
                stated=False, unknown_ids=[], monitor=_monitor(reader, None))


def _monitor(reader, assess, exit_=(), watched=(), also=()):
    days, source = reader.rules.monitor_days(reader.get(reader.get(assess, "monitor"), "days", ABSENT))
    if source != "stated":
        reader.default("monitor-days", f"{days} days",
                       "the hand-over states no monitoring period, so the period of the hand-over's own default stands"
                       if source == "default" else
                       "the monitoring period is over 3650 days, and is capped at 3650: it is never read as shorter than stated"
                       if source == "capped" else
                       "the monitoring period is damaged, and is read cautiously: the longer watch is the cautious one",
                       "monitor.days in the hand-over")
    elif days < 30:
        reader.note(f"monitor.days: {days} days, as stated, which is under the default of 30")
    return {"days": days, "days_source": source, "exit": list(exit_), "exit_rows": [], "watched": list(watched),
            "also_watch": list(also)}


def clear(parsed, library, rules, _deferred=None):
    """The hand-over of a parsed `clear-plan/1` (design 1.1, 1.3). Pure; never raises on content; nothing is required."""
    reader = _Reader(library, rules, "clear", deferred=_deferred is not None)
    try:
        found = _clear(reader, parsed)
    except Exception as failure:                    # the last resort: the plan is still made, from nothing
        reader = _Reader(library, rules, "clear", deferred=_deferred is not None)
        found = _empty_clear(reader, f"the hand-over could not be read ({type(failure).__name__})")
    if _deferred is not None:
        _deferred.merge(reader.shared)
    defaults, rows, notes = _finish(reader)
    return ClearSide(**found, defaults=defaults, incomplete_rows=rows, notes=notes)


def _clear(reader, document):
    rules, library = reader.rules, reader.library
    if not isinstance(document, dict):
        return _empty_clear(reader, "the input is not an object, so there is none")
    reader.unknown_keys(document, CLEAR_TOP, "the plan")
    top = reader.common(document)
    record_id, sha = document.get("record_id"), document.get("record_sha256")
    declared = document.get("declaration")
    word = declared.get("severity") if isinstance(declared, dict) else None
    # only an absent declaration, or one with no severity, is the default; one that is there and no object, or a severity
    # that is there and not a word, is damaged and is read as the most cautious
    if "declaration" not in document or (isinstance(declared, dict) and "severity" not in declared):
        severity = rules.severity_default
        reader.default("severity", f"the default, {severity}", "the response plan declares no severity",
                       "declaration.severity in the input")
    elif isinstance(word, str) and word in SEVERITIES:
        severity = word
    else:
        severity = rules.severity_unknown
        reader.default("severity", severity, "the severity is damaged or is not a known word, and is read as the most cautious",
                       "declaration.severity in the input")
    attack = document.get("attack_version")
    attack = attack if isinstance(attack, str) and ATTACK_VERSION.fullmatch(attack) else None
    if attack != library.attack_version:
        reader.default("attack-version", "planned; IDs are still matched exactly",
                       "the ATT&CK version of the input is not the one of this library", "attack_version in the input")
    hunt = document.get("return_to_hunt")
    if not (hunt is None or isinstance(hunt, bool)):
        reader.note("return_to_hunt: not true or false, read as true")
    hardening = reader.get(document, "hardening")
    held = reader.get(hardening, "source_sha256")
    steps = reader.steps(document, "clear")
    handover = document.get("handover")
    if not isinstance(handover, dict):
        if handover is not None:
            reader.note("handover: not an object, left out")
        handover = {}
    assess = handover.get("assess")
    if not isinstance(assess, dict):
        assess = None
        if isinstance(handover.get("assess"), list) and handover["assess"]:
            reader.note("handover.assess: a list, where an object is expected, left out")
    if assess is None or not assess:
        reader.default("no-handover", "an empty hand-over: no claims, the period of 30 days, every technique of handover.harden planned "
                       "as undetected", "the clear plan has no hand-over, or its handover.assess is empty or damaged",
                       "handover.assess in the input")
    reader.unknown_keys(assess, CLEAR_ASSESS, "handover.assess")
    claims, _ = _claims(reader, assess, steps)
    undetected, others, stated = _undetected(reader, assess, handover)
    for name in others:
        reader.unknown(name, "technique", "clear:undetected")
    monitor = _monitor_block(reader, assess)
    unknown = [] if reader.deferred else reader.unknowns()
    if not reader.deferred:
        reader.unreadable_rows()
    return dict(
        sha256=top["sha256"], hash_ok=top["hash_ok"], version=top["version"],
        record_id=reader.shown(record_id),
        record_sha256=sha if isinstance(sha, str) and SHA.fullmatch(sha) else None,
        record_confirmed=document.get("record_confirmed") is True, as_of=top["as_of"], severity=severity,
        return_to_hunt=hunt is True, incomplete=top["incomplete"],
        hardening_sha256=held if isinstance(held, str) and SHA.fullmatch(held) else None, weakest=top["weakest"],
        attack_version=attack, steps=steps, claims=claims, undetected=undetected, stated=stated,
        unknown_ids=sorted(unknown, key=lambda r: (r["source"], r["subject"])), monitor=monitor)


def _claims(reader, assess, steps):
    """(the claims register of the document, the IDs it could not read): sorted by (target, text, after_step, key), the
    first CLAIMS_CAP kept, the others counted. A claim is its source, target, text, after_step and `key`, the hash of the
    whole text, so two texts that are shown alike are two claims."""
    raw = reader.get(assess, "claims")
    if raw is not None and not isinstance(raw, list):
        reader.note("handover.assess.claims: not a list, left out")
        raw = None
    wrong_keys = 0
    pending = []
    for i, row in enumerate(raw or ()):
        if not isinstance(row, dict):
            reader.unreadable("claims", i)
            continue
        shown, withheld, cut, key = reader.line(row.get("claim"), "claims[].claim")
        if shown is None:
            reader.unreadable("claims", i)
            continue
        wrong_keys += sum(1 for k in row if k not in CLEAR_CLAIM)
        pending.append((row, shown, withheld, cut, key))
    if wrong_keys:
        reader.note(f"handover.assess.claims: {wrong_keys} unknown key(s) not read")
    targets = reader.forms_of(r.get("target") for r, *_ in pending if isinstance(r.get("target"), str))
    merged = {}
    for row, shown, withheld, cut, key in pending:
        defaulted = []
        target = row.get("target")
        if isinstance(target, str):
            target = targets[target]
        else:
            target = INCIDENT
            defaulted.append("target")
        after = row.get("after_step")
        if isinstance(after, str) and after in reader.written:
            after_step = reader.written[after]
        else:
            after_step = None
            defaulted.append("after_step")
            if after is not None:
                reader.note("claims[].after_step: names no step of the document, read as the whole plan")
        kind = row.get("kind")
        if kind is not None:
            if not (isinstance(kind, str) and kind in KINDS):
                reader.note("claims[].kind: not a kind word, read as state")
                kind = "state"
        found = {"text": shown, "shown": withheld is None, "withheld": withheld, "cut": cut, "target": target,
                 "after_step": after_step, "kind": kind, "text_key": key, "labels_defaulted": sorted(defaulted),
                 "restore": reader.rules.restores(row.get("claim"))}
        place = (target, shown, after_step or "", key)
        old = merged.get(place)
        if old is None:
            merged[place] = found
        else:
            old["kind"] = _kind(old["kind"], kind)
            old["labels_defaulted"] = sorted(set(old["labels_defaulted"]) | set(defaulted))
    ordered = [merged[k] for k in sorted(merged)]
    reader.cut("claims", len(ordered) - CLAIMS_CAP)
    return ordered[:CLAIMS_CAP], []


def _kind(a, b):
    """Of two kinds stated for one claim, the one that plans more: restore, state, detect, sustain, none."""
    order = ("restore", "state", "detect", "sustain")
    stated = [k for k in (a, b) if k in order]
    return min(stated, key=order.index) if stated else None


def _undetected(reader, assess, handover):
    """(the techniques the skeleton has, the others, whether the document says which): where it does not, every technique
    of handover.harden[].techniques."""
    raw = reader.get(assess, "undetected")
    stated = isinstance(raw, list)
    if stated:
        names = raw
    else:
        reader.default("undetected-not-stated", "every technique the hand-over names is planned as undetected",
                       "the document does not say which techniques have no alert of their own", "handover.assess.undetected")
        names = []
        harden = handover.get("harden")
        for row in harden if isinstance(harden, list) else ():
            if isinstance(row, dict) and isinstance(row.get("techniques"), list):
                names.extend(row["techniques"])
    good, others = reader.ids(names, text.technique, "undetected")
    named = []
    if stated:
        # what the hand-over names is not planned (the list says which are undetected), but an ID that is of a wrong form or
        # that the skeleton does not have is a row all the same, and a non-text entry is counted (design 1.3)
        harden = handover.get("harden")
        for row in harden if isinstance(harden, list) else ():
            if isinstance(row, dict) and isinstance(row.get("techniques"), list):
                named.extend(row["techniques"])
        named = reader.ids(named, text.technique, "undetected")[1]
    # the first TECHNIQUE_CAP of every form kept, in plain string order
    every = sorted(set(good) | set(others))
    if len(every) > TECHNIQUE_CAP:
        reader.cut("techniques", len(every) - TECHNIQUE_CAP)
        kept = set(every[:TECHNIQUE_CAP])
        good, others = [g for g in good if g in kept], [o for o in others if o in kept]
    return good, sorted(set(others) | set(named)), stated


def _monitor_block(reader, assess):
    monitor = reader.get(assess, "monitor")
    if monitor is not None and not isinstance(monitor, dict):
        reader.note("handover.assess.monitor: not an object, left out")
        monitor = None
    reader.unknown_keys(monitor, CLEAR_MONITOR, "handover.assess.monitor")
    exits = {}
    for v in reader.texts(reader.get(monitor, "exit"), "monitor.exit"):
        shown, found, cut, key = reader.line(v, "monitor.exit[]")
        if shown is not None:
            exits[(shown, key)] = cut
        else:
            reader.dropped += 1                     # a blank sentence is no check and no row, but is counted (design 1.3)
    ordered = sorted(exits)
    reader.cut("exit", len(ordered) - ITEM_CAP)
    ordered = ordered[:ITEM_CAP]
    watched = set(reader.entities(reader.get(monitor, "watched"), "monitor.watched"))
    also = set(reader.entities(reader.get(monitor, "also_watch"), "monitor.also_watch")) - watched
    every = sorted(watched | also)
    reader.cut("watched", len(every) - ITEM_CAP)
    kept = set(every[:ITEM_CAP])
    found = _monitor(reader, assess, [t for t, _ in ordered], sorted(watched & kept), sorted(also & kept))
    found["exit_rows"] = [{"text": t, "key": k, "cut": exits[(t, k)]} for t, k in ordered]
    return found


# HARDEN

def _empty_harden(reader, why):
    reader.note(why)
    reader.lack("handover", "the hand-over could not be read")
    return dict(sha256=None, hash_ok=False, version=None, as_of=None, clear_plan_sha256=None, weakest=None,
                incomplete=0, steps={}, measures=[], normalize=[], not_planned=[], if_confirmed=[], unknown_ids=[])


def harden(parsed, library, rules, _deferred=None):
    """The hand-over of a parsed `harden-plan/1` (design 1.2, 1.3). Pure; never raises on content; nothing is required."""
    reader = _Reader(library, rules, "harden", deferred=_deferred is not None)
    try:
        found = _harden(reader, parsed)
    except Exception as failure:
        reader = _Reader(library, rules, "harden", deferred=_deferred is not None)
        found = _empty_harden(reader, f"the hand-over could not be read ({type(failure).__name__})")
    if _deferred is not None:
        _deferred.merge(reader.shared)
    defaults, rows, notes = _finish(reader)
    return HardenSide(**found, defaults=defaults, incomplete_rows=rows, notes=notes)


def _harden(reader, document):
    if not isinstance(document, dict):
        return _empty_harden(reader, "the input is not an object, so there is none")
    reader.unknown_keys(document, HARDEN_TOP, "the plan")
    top = reader.common(document)
    given = reader.get(document, "input")
    sha = reader.get(given, "clear_plan_sha256")
    steps = reader.steps(document, "harden")
    handover = document.get("handover")
    if not isinstance(handover, dict):
        if handover is not None:
            reader.note("handover: not an object, left out")
        handover = {}
    assess = handover.get("assess")
    if not isinstance(assess, list) or not assess:
        reader.default("no-handover", "an empty hand-over: every measure the plan names is planned all the same",
                       "the harden plan has no hand-over, or its handover.assess is empty or damaged",
                       "handover.assess in the input")
    measures = _measures(reader, document, assess if isinstance(assess, list) else [], steps)
    normalize = _normalize(reader, document)
    planned, perhaps = _not_planned(reader, document)
    unknown = [] if reader.deferred else reader.unknowns()
    if not reader.deferred:
        reader.unreadable_rows()
    return dict(
        sha256=top["sha256"], hash_ok=top["hash_ok"], version=top["version"], as_of=top["as_of"],
        clear_plan_sha256=sha if isinstance(sha, str) and SHA.fullmatch(sha) else None, weakest=top["weakest"],
        incomplete=top["incomplete"], steps=steps, measures=measures, normalize=normalize, not_planned=planned,
        if_confirmed=perhaps, unknown_ids=sorted(unknown, key=lambda r: (r["source"], r["subject"])))


def _mitigation(reader, value, source):
    """The ID a mitigation of the input is read as where the skeleton has it, else None (and said, once). A value that is no
    text is no mitigation to name: the caller says its row cannot be read."""
    read = text.mitigation(value)
    if read is not None and read in reader.library.index["mitigations"]:
        return read
    reader.unknown(read if read is not None else reader.form(value), "mitigation", source)
    return None


def _measures(reader, document, assess, steps):
    raw = document.get("measures")
    if raw is not None and not isinstance(raw, list):
        reader.note("measures: not a list, left out")
        raw = None
    merged = {}
    extra = 0
    for i, row in enumerate(raw or ()):
        if not (isinstance(row, dict) and isinstance(row.get("mitigation"), str)):
            reader.unreadable("measures", i)
            continue
        extra += sum(1 for k in row if k not in HARDEN_MEASURE)
        number = _mitigation(reader, row["mitigation"], "harden:assess")
        good, others = reader.ids(row.get("techniques"), text.technique, f"measures[{number}].techniques")
        for name in others:
            reader.unknown(name, "technique", "harden:assess")
        if number is None:
            continue
        into = merged.setdefault(number, {"techniques": set(), "where": set()})
        into["techniques"].update(good)
        into["where"].update(reader.entities(row.get("where"), f"measures[{number}].where"))
    if extra:
        reader.note(f"measures: {extra} unknown key(s) not read")
    named = set()
    for i, row in enumerate(assess):
        if not (isinstance(row, dict) and isinstance(row.get("subject"), str)):
            reader.unreadable("assess", i)
            continue
        number = _mitigation(reader, row["subject"], "harden:assess")
        if number is not None:
            named.add(number)
    for number in sorted(named - set(merged)):
        merged[number] = {"techniques": set(), "where": set()}
        reader.lack(number, "a scope for the measure")
    # the scope of each measure is cut at ENTITY_CAP, then the pairs (measure, entity) in plain string order at the total
    kept, short = {}, {}
    for number in sorted(merged):
        every = sorted(merged[number]["where"])
        kept[number] = every[:ENTITY_CAP]
        short[number] = len(every) - len(kept[number])
        if short[number]:
            reader.note(f"entities of {number}: {short[number]} left out")
            reader.lack(number, f"entities of {number}: {short[number]} left out")
    room, total = TOTAL_ENTITY_CAP, 0
    for number in sorted(kept):
        take = kept[number][:max(0, room)]
        total += len(kept[number]) - len(take)
        short[number] += len(kept[number]) - len(take)
        room -= len(take)
        kept[number] = take
    reader.cut("entities in all", total)
    out = []
    for number in sorted(merged):
        after = f"verify-rollout@{number}"
        # exactly the written ID of a step: a format character or a space at an end makes another ID (design 1.3)
        step = steps.get(reader.written[after]) if after in reader.written else None
        defaulted = []
        if step is None:
            after, approver = None, "incident-lead"
            defaulted.append("approver")
        else:
            approver = step["approver"]
            defaulted += step["labels_defaulted"]
        out.append({"mitigation": number, "name": reader.library.item(f"state:{number}").title,
                    "techniques": sorted(merged[number]["techniques"]), "where": kept[number], "where_cut": short[number],
                    "after_step": after, "approver": approver, "labels_defaulted": sorted(defaulted)})
    return out


def _normalize(reader, document):
    raw = document.get("normalize")
    if raw is not None and not isinstance(raw, list):
        reader.note("normalize: not a list, left out")
        raw = None
    rows, extra = [], 0
    for i, row in enumerate(raw or ()):
        if not (isinstance(row, dict) and isinstance(row.get("action"), str) and isinstance(row.get("target"), str)):
            reader.unreadable("normalize", i)
            continue
        extra += sum(1 for k in row if k not in HARDEN_NORMALIZE)
        rows.append(row)
    if extra:
        reader.note(f"normalize: {extra} unknown key(s) not read")
    # `@` is the separator of the key, so a part whose form holds one takes the `x-` form of its one line
    forms = reader.forms_of([r["action"] for r in rows] + [r["target"] for r in rows])
    part = {v: (_x(reader.key(v)) if "@" in f else f) for v, f in forms.items()}
    best = {}
    for row in rows:
        action, target = part[row["action"]], part[row["target"]]
        key = f"{action}@{target}"
        owner, defaulted = row.get("owner"), []
        if not (isinstance(owner, str) and owner in ROLES):
            owner = "incident-lead"
            defaulted.append("owner")
        due = row.get("due")
        due = due if _calendar(due) else None
        subject, step = row.get("subject"), row.get("clear_step")
        found = {"key": key, "subject": reader.form(subject) if isinstance(subject, str) else None,
                 "clear_step": reader.form(step) if isinstance(step, str) else None,
                 "action": forms[row["action"]], "target": forms[row["target"]], "owner": owner, "due": due,
                 "clear_lifts": row.get("clear_lifts") is True, "labels_defaulted": defaulted}
        # the row of one temporary measure that is kept: the earliest due (none is the earliest), then the owner
        rank = (due is not None, due or "", owner, json.dumps(found, sort_keys=True))
        if key not in best or rank < best[key][0]:
            best[key] = (rank, found)
    ordered = [best[k][1] for k in sorted(best)]
    reader.cut("normalize rows", len(ordered) - NORMALIZE_CAP)
    return ordered[:NORMALIZE_CAP]


def _not_planned(reader, document):
    """(not_planned, if_confirmed): the mitigations HARDEN named and did not plan (an ID of the right form, the skeleton's or
    not), at most ITEM_CAP of both together. A mitigation in both lists is in the first."""
    found = {}
    for name, why in (("not_planned", "not-planned-by-harden"), ("if_confirmed", "only-suspected")):
        raw = document.get(name)
        if raw is not None and not isinstance(raw, list):
            reader.note(f"{name}: not a list, left out")
            continue
        for i, row in enumerate(raw or ()):
            if not (isinstance(row, dict) and isinstance(row.get("mitigation"), str)):
                reader.unreadable(name, i)
                continue
            # an ID of the right form is named whether or not the skeleton has it; one of a wrong form is an unknown ID
            number = text.mitigation(row["mitigation"])
            if number is None:
                reader.unknown(reader.form(row["mitigation"]), "mitigation", "harden:not-planned")
            elif number not in found or why == "not-planned-by-harden":
                found[number] = why
    ordered = sorted(found)
    reader.cut("not planned", len(ordered) - ITEM_CAP)
    kept = ordered[:ITEM_CAP]
    return ([{"mitigation": n, "why": found[n]} for n in kept if found[n] == "not-planned-by-harden"],
            [{"mitigation": n, "why": found[n]} for n in kept if found[n] == "only-suspected"])


# the pair, and both

def pair(clear_side, harden_side, harden_bytes_sha256=None):
    """The word of design 2.7: none, clear-only, harden-only, matched or not-verified. `matched` needs both hashes to
    verify, and either HARDEN's plan names the CLEAR plan by its hash, or CLEAR's own record of the HARDEN file
    (`hardening_sha256`) is the hash of the raw bytes of that file, which the caller passes; HARDEN's document hash is never
    the one CLEAR records."""
    if clear_side is None and harden_side is None:
        return "none"
    if harden_side is None:
        return "clear-only"
    if clear_side is None:
        return "harden-only"
    if clear_side.hash_ok and harden_side.hash_ok and (
            (clear_side.sha256 is not None and harden_side.clear_plan_sha256 == clear_side.sha256)
            or (harden_bytes_sha256 is not None and clear_side.hardening_sha256 == harden_bytes_sha256)):
        return "matched"
    return "not-verified"


def _fit(reader, clear_side, harden_side):
    """The size of the plan (design 1.4.5): the sources other than CLEAR's claims keep their own caps, and the claims of the
    register, in its order, keep the room that is left of PLAN_STEP_CAP steps; the first claim that does
    not fit and every one after it are left out, counted in one row."""
    monitor = clear_side.monitor
    other = (len(clear_side.undetected) + len(monitor["exit_rows"]) + len(set(monitor["watched"]) | set(monitor["also_watch"]))
             + (len(harden_side.measures) + len(harden_side.normalize) if harden_side is not None else 0))
    room, kept = max(0, PLAN_STEP_CAP - other), []
    ordered = clear_side.claims                 # already in the register's order: (target, text, after_step, key)
    for claim in ordered:
        steps = 2 if (claim["kind"] == "restore" or claim["restore"]) else 1
        if steps > room:
            break
        room -= steps
        kept.append(claim)
    if len(kept) < len(ordered):
        reader.cut("plan size", len(ordered) - len(kept), "cap:plan size")
        held = {id(c) for c in kept}
        clear_side._data["claims"] = [c for c in clear_side.claims if id(c) in held]


def read(clear_raw, harden_raw, library, rules, as_of=None, harden_bytes_sha256=None):
    """The `HandOver` of the bytes of the two documents (None for one that is not given). `harden_bytes_sha256` is the
    SHA-256 of the raw bytes of the HARDEN file where the caller holds it (64 lower-case hex digits; anything else is no
    value). BadInput where one cannot be read at all; everything else is read, defaulted and said."""
    shared = _Shared()
    clear_side = clear(parse(clear_raw, CLEAR_SCHEMA), library, rules, shared) if clear_raw is not None else None
    harden_side = harden(parse(harden_raw, HARDEN_SCHEMA), library, rules, shared) if harden_raw is not None else None
    # the rows that cannot be read and the IDs the skeleton does not have are capped over both documents
    whole = _Reader(library, rules, "both", shared)
    unknown = whole.unknowns()
    whole.unreadable_rows()
    for row in unknown:
        side = clear_side if row["source"].startswith("clear:") and clear_side is not None else harden_side or clear_side
        side._data["unknown_ids"] = sorted(side._data["unknown_ids"] + [row], key=lambda r: (r["source"], r["subject"]))
    if clear_side is not None:
        _fit(whole, clear_side, harden_side)
    over, rows, notes_over = _finish(whole)
    bytes_sha = harden_bytes_sha256 if isinstance(harden_bytes_sha256, str) and SHA.fullmatch(harden_bytes_sha256) else None
    word = pair(clear_side, harden_side, bytes_sha)
    given = as_of if _calendar(as_of) else None
    defaults, incomplete, notes = {}, {}, set(notes_over)
    for row in rows:
        incomplete[(row["target"], row["decision"], row["lacks"])] = row
    for side in (clear_side, harden_side):
        for row in side.defaults if side is not None else ():
            old = defaults.get(row["what"])
            if old is None:
                defaults[row["what"]] = row
            elif row["what"] == "non-text-dropped":
                defaults[row["what"]] = {**row, "used": row["used"] + old["used"]}
            elif row["what"] in ("hash-not-verified", "no-handover"):
                # both documents: the row names both, the clear plan first
                defaults[row["what"]] = {**old, "why": f"{old['why']}; {row['why']}"}
        for row in side.incomplete_rows if side is not None else ():
            incomplete[(row["target"], row["decision"], row["lacks"])] = row
        notes |= set(side.notes) if side is not None else set()
    if clear_side is None and harden_side is None:
        defaults["no-input"] = {"what": "no-input", "used": "a plan with the hand-back step alone",
                                "why": "there is neither a response plan nor a hardening plan", "closes": "--from or --harden"}
    if word == "not-verified":
        defaults["pair-not-verified"] = {"what": "pair-not-verified", "used": "planned, with the question of the input saying so",
                                         "why": "neither plan names the other, or a hash does not verify",
                                         "closes": "a hardening plan made from this response plan"}
    if given is None:
        why = ("the --as-of given is not a real date from 2000 to 2999, so it is ignored" if as_of is not None
               else "there is no --as-of, and no input's date is used in its place")
        defaults["no-date"] = {"what": "no-date", "used": "no plan date: no date is counted from a clock or from an input",
                               "why": why, "closes": "--as-of YYYY-MM-DD"}
    ordered = sorted(notes)
    if len(ordered) > NOTE_CAP:
        ordered = ordered[:NOTE_CAP] + [f"{len(ordered) - NOTE_CAP} more notes were left out"]
    return HandOver(clear=clear_side, harden=harden_side, pair=word, as_of=given, harden_bytes_sha256=bytes_sha,
                    defaults=[defaults[k] for k in sorted(defaults)], incomplete_rows=[incomplete[k] for k in sorted(incomplete)],
                    notes=ordered)
