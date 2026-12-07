"""An oracle for a served assess-plan/1, written from docs/design.md alone.

It shares nothing with the planner or the linter: it imports the standard library only, reads the two inputs by its own
reading of design 1.3, and holds the plan to rules A01 to A28 by what a plan says and by what can be reached over
`steps[].after` and `edges[]`. The design's fenced word lists are read from the design file itself, so none is typed twice.

    objections(plan, clear, harden, index=..., as_of=None, min_status="drafted", harden_bytes_sha256=None) -> list[str]

Every line begins with the rule it is about (`A07 ...`) and holds no text of the plan, only ids and short hashes.
`index` is the skeleton's `{"mitigations": {...}, "techniques": {...}}` (the keys are the known IDs).
`expect_incomplete(...)` says whether the inputs give a reason for an incomplete plan (exit 3).
"""
import datetime
import hashlib
import json
import os
import re
import unicodedata

DESIGN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "design.md")

CLAIMS_CAP, ENTITY_CAP, TOTAL_ENTITY_CAP, TECHNIQUE_CAP, NORMALIZE_CAP, ITEM_CAP = 2000, 5000, 20000, 1000, 1000, 200
LINE_CAP = 300
SEVEN = ("command-shape", "fetch-and-run", "obscured", "instruction", "weakens-defence", "grants-access", "wipe")
RANK = ["skeleton", "rejected", "drafted", "reviewed", "tested"]
VERIFY = ("verify-host", "verify-absent", "verify-file-removed", "verify-credential-dead", "verify-rotation",
          "verify-resource")
REQUIRED = {"state": ("observation", "reach"), "restore:claim": ("record", "observation"),
            "detect": ("rule", "telemetry", "reach"), "sustain:watch": ("observation", "reach", "period"),
            "sustain:exit": ("record", "period"), "sustain:temporary": ("record", "observation")}
SEVERITY = ("LOW", "MODERATE", "HIGH", "CRITICAL")  # CLEAR's words (its decisions.md)
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/\\-]{0,199}")
PLACEHOLDER = re.compile(r"\[withheld: ([a-z-]+)\]")


def _design():
    with open(DESIGN, encoding="utf-8") as handle:
        return handle.read()


def _blocks(text):
    out = {}
    for mark, body in re.findall(r"<!-- lint-[a-z]+: ([a-z0-9-]+) -->\n```\n(.*?)\n```", text, re.S):
        out[mark] = body
    return out


_B = _blocks(_design())


def _lines(mark):
    return [line for line in _B[mark].split("\n") if line.strip()]


def _patterns(mark):
    return [re.compile(line) for line in _lines(mark)]


COMMAND = _patterns("command-shape")
CLASSES = [("command-shape", COMMAND)] + [(name, _patterns(name)) for name in SEVEN[1:]]
NO_RESULT = _patterns("no-result-words")
OVERCLAIM = _patterns("detect-overclaim")
RESTORE = _patterns("restore-words")
LOOKALIKE = {chr(int(line.split()[0], 16)): line.split()[1] for line in _lines("look-alikes")}
DASHES = {chr(int(line.split()[0], 16)) for line in _lines("dashes")}
FIXED_ITEMS = {line.split()[0] for line in _lines("fixed-items")}
UNKNOWN_LINES = _lines("unknown-conditions")
SENT_IN_PLACE = _B["in-place"].strip()
SENT_ENDS_WHEN = _B["ends-when"].strip()
SENT_SCOPE_CUT = _B["scope-cut"].strip()
SENT_NO_RESULT = _B["no-result"].strip()
SENT_LESSONS = _B["lessons"].strip()
STOP_ROWS = [tuple(part.strip() for part in line.split("|")) for line in _lines("stop-rows")]


# ---- reading text ------------------------------------------------------------------------------------------------

def _hash(text):
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _surrogate(text):
    return any(0xD800 <= ord(c) <= 0xDFFF for c in text)


def one_line(text):
    """(the one line, whether a format character was taken out of the raw text)."""
    fmt = any(unicodedata.category(c) == "Cf" for c in text)
    # design 1.3, in this order: NFKC; format characters out; white space folded; other control characters out; stripped
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    text = " ".join(text.split())
    text = "".join(c for c in text if unicodedata.category(c) != "Cc")
    return text.strip(), fmt


def folded(text):
    text = unicodedata.normalize("NFKC", text).lower()
    text = "".join(c for c in text if c in "\t\n" or unicodedata.category(c) != "Cc")
    text = "".join("-" if c in DASHES else c for c in text)
    return PLACEHOLDER.sub(" ", text)


def screen(line, fmt=False):
    """The first class of the seven that withholds the text, or None."""
    if fmt or _surrogate(line):
        return "obscured"
    text = folded(line)
    for name, patterns in CLASSES:
        if any(p.search(text) for p in patterns):
            return name
    return None


def has_restore_word(line):
    text = "".join(LOOKALIKE.get(c, c) for c in folded(line))
    return any(p.search(text) for p in RESTORE)


def _id(value, letter):
    """The ID a text reads as (after ASCII spaces and tabs are set aside, upper case), or None."""
    if not isinstance(value, str):
        return None
    probe = value.strip(" \t").upper()
    pattern = r"M[0-9]{4}" if letter == "M" else r"T[0-9]{4}(\.[0-9]{3})?"
    return probe if re.fullmatch(pattern, probe) else None


def _date(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        return None
    try:
        day = datetime.date.fromisoformat(value)
    except ValueError:
        return None
    return day if 2000 <= day.year <= 2999 else None


def _isint(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _list(value):
    return value if isinstance(value, list) else []


def _dict(value):
    return value if isinstance(value, dict) else {}


def canon(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def document_hash(doc):
    body = {k: v for k, v in doc.items() if k != "sha256"}
    try:
        return hashlib.sha256(canon(body).encode("utf-8")).hexdigest()
    except UnicodeEncodeError:
        return None


# ---- the inputs, read by 1.3 -------------------------------------------------------------------------------------

class Names:
    """The form of a name (1.3): its line as written where that is a plain name the screen keeps, else `x-` and 16 hex.
    A name is its line and whether a format character was taken out of it (the screen reads that as obscured)."""

    def __init__(self, raws):
        keys = {self._key(r) for r in raws if isinstance(r, str)}
        lines = {line for line, _ in keys}
        self.map = {}
        for line, fmt in keys:
            ok = NAME.fullmatch(line) and screen(line, fmt) is None and not _collides(line, lines)
            self.map[(line, fmt)] = line if ok else "x-" + _hash(line)[:16]

    @staticmethod
    def _key(raw):
        line, fmt = one_line(raw)
        return line[:LINE_CAP], fmt          # a name is a one-line text, and that is cut at 300 characters

    def __call__(self, raw):
        key = self._key(raw)
        if key in self.map:
            return self.map[key]
        line, fmt = key
        return line if NAME.fullmatch(line) and screen(line, fmt) is None else "x-" + _hash(line)[:16]


def _collides(line, lines):
    """True where the line is itself of the shape of an `x-` form (design 1.3: it takes the `x-` form of its own line)."""
    return re.fullmatch(r"x-[0-9a-f]{16}", line) is not None


class Reading:
    def __init__(self, clear, harden, index, as_of=None, harden_bytes_sha256=None):
        self.clear, self.harden = clear, harden
        self.mitigations = set(_dict(index).get("mitigations", ()))
        self.techniques = set(_dict(index).get("techniques", ()))
        self.as_of = as_of
        self.bytes_sha = harden_bytes_sha256
        self.nontext = 0
        self.unreadable = []          # positions in the order of 1.3
        self.unknown = {}             # shown form -> alternatives
        self.flex = set()             # right-form IDs the skeleton lacks, named in not_planned or if_confirmed
        self.cuts = []                # (what, count)
        self.claims = []              # expected claims
        self.measures = {}            # mitigation -> list of entities (kept forms)
        self.measure_only_assess = set()
        self.notplanned = []          # (mitigation, why)
        self.np_both = set()          # named in both lists; 2.5 makes two claims, the planner may make one
        self.normalize = {}           # key -> (due, owner, target form)
        self.undetected = []
        self.undetected_stated = False
        self.exits = []
        self.days, self.days_default, self.days_capped, self.days_damaged = 30, True, False, False
        self.severity, self.severity_default = "LOW", False
        self.watched = []
        self.also_watch = []
        self.names = Names(self._raw_names())
        self._read()

    # raw names, to settle the forms together
    def _raw_names(self):
        raws = []
        ah = self._assess()
        for row in _list(_dict(ah).get("claims")):
            if isinstance(row, dict):
                raws += [row.get("target"), row.get("after_step")]
        monitor = _dict(_dict(ah).get("monitor"))
        raws += _list(monitor.get("watched")) + _list(monitor.get("also_watch"))
        h = self.harden or {}
        for row in _list(h.get("measures")):
            raws += _list(_dict(row).get("where"))
        for row in _list(h.get("normalize")):
            raws += [_dict(row).get("action"), _dict(row).get("target")]
        for step in _list((self.clear or {}).get("steps")):
            raws.append(_dict(step).get("id"))
        return [r for r in raws if isinstance(r, str)]

    def _assess(self):
        handover = _dict((self.clear or {}).get("handover"))
        assess = handover.get("assess")
        return assess if isinstance(assess, dict) else None

    def text(self, value):
        """A text of an input that is kept (non-text counts as dropped): its one line, or None."""
        if isinstance(value, str):
            return value
        self.nontext += 1
        return None

    def note_id(self, raw, letter, either=False):
        """Read an ID of a list; an unknown or wrong-form one is noted. Returns the known ID or None. A right-form ID
        the skeleton lacks, in a list of mitigations not planned, is `either`: 1.4 calls it a mitigation not planned and
        5.5 an unknown ID, so a plan may say either."""
        if not isinstance(raw, str):
            return None
        good = _id(raw, letter)
        known = self.mitigations if letter == "M" else self.techniques
        if good and good in known:
            return good
        if good and either:
            self.flex.add(good)
            return None
        shown = self.names(raw)
        alts = {shown}
        if good:
            alts.add(good)
        self.unknown.setdefault(good or shown, alts)
        return None

    def _read(self):
        c, h = self.clear, self.harden
        if c is not None:
            self._read_clear(c)
        if h is not None:
            self._read_harden(h)
        self._caps()

    # CLEAR
    def _read_clear(self, c):
        ah = self._assess()
        steps = {}
        for step in _list(c.get("steps")):
            if isinstance(step, dict) and isinstance(step.get("id"), str):
                steps.setdefault(step["id"], step)
        register = {}
        for i, row in enumerate(_list(_dict(ah).get("claims"))):
            if not isinstance(row, dict) or not isinstance(row.get("claim"), str) or row["claim"] == "":
                self.unreadable.append("claims[%d]" % i)
                continue
            line, fmt = one_line(row["claim"])
            target = self.names(row["target"]) if isinstance(row.get("target"), str) else "incident"
            after = row.get("after_step")
            step = steps.get(after) if isinstance(after, str) else None
            after_form = self.names(after) if step is not None else None
            item = "state:claim"
            if step is not None and step.get("action") in VERIFY and isinstance(step.get("title"), str) \
                    and one_line(step["title"])[0] == line:
                raw_target = row["target"] if isinstance(row.get("target"), str) else "incident"
                step_target = step.get("target")
                if not isinstance(step_target, str):
                    item = None         # a step with no target: the design does not say whether it is the claim's
                elif one_line(step_target)[0] == one_line(raw_target)[0]:
                    item = "state:" + step["action"]
                    if step["title"] != row["claim"] or step_target != raw_target:
                        item = None     # equal only once read: the design does not say which reading matches
            restore = row.get("kind") == "restore" or has_restore_word(line)
            key = None if _surrogate(line) else _hash(line)
            ident = ("clear:claims", target, line, after_form, key)
            slot = register.setdefault(ident, {"restore": False, "item": item})
            slot["restore"] = slot["restore"] or restore
            slot["fmt"] = fmt
        for (source, target, line, after_form, key), slot in register.items():
            items = None if slot["item"] is None else [slot["item"]] + (["restore:claim"] if slot["restore"] else [])
            self.claims.append(dict(source=source, target=target, line=line, after=after_form, key=key,
                                    items=items, fmt=slot["fmt"], library="clear", shown=None))
        # undetected, with the harden list of the hand-over as the fallback
        handover = _dict(c.get("handover"))
        techs = []
        for row in _list(handover.get("harden")):
            for raw in _list(_dict(row).get("techniques")):
                good = self.note_id(self.text(raw), "T")
                if good:
                    techs.append(good)
        stated = _dict(ah).get("undetected") if ah is not None else None
        if isinstance(stated, list):
            self.undetected_stated = True
            chosen = [g for g in (self.note_id(self.text(raw), "T") for raw in stated) if g]
        else:
            chosen = techs
        for tech in sorted(set(chosen)):
            self.undetected.append(tech)
        # the monitoring period
        monitor = _dict(_dict(ah).get("monitor"))
        exits = {}
        for raw in _list(monitor.get("exit")):
            raw = self.text(raw)
            if raw is None:
                continue
            line, fmt = one_line(raw)
            if line == "":
                self.nontext += 1               # a blank sentence is dropped with a count (design 1.3)
                continue
            exits.setdefault(_hash(line), (line, fmt))
        for key, (line, fmt) in exits.items():
            self.exits.append(dict(source="clear:exit", target="plan", line=line, after=None, key=key,
                                   items=["sustain:exit"], fmt=fmt, library="clear"))
        watched, also = [], []
        for raw in _list(monitor.get("watched")):
            raw = self.text(raw)
            if raw is not None:
                watched.append(self.names(raw))
        for raw in _list(monitor.get("also_watch")):
            raw = self.text(raw)
            if raw is not None:
                also.append(self.names(raw))
        self.watched = sorted(set(watched))
        self.also_watch = sorted(set(also) - set(watched))
        days = monitor.get("days") if isinstance(monitor, dict) and "days" in monitor else None
        absent = not isinstance(ah, dict) or not isinstance(ah.get("monitor"), dict) or "days" not in monitor
        if absent:
            self.days, self.days_default = 30, True
        elif _isint(days) and days >= 1:
            self.days, self.days_default = min(days, 3650), days > 3650
        else:
            self.days, self.days_default = 90, True
        self.days_capped = _isint(days) and days > 3650 and not absent
        self.days_damaged = not absent and not (_isint(days) and days >= 1)
        # severity
        decl = c.get("declaration")
        if "declaration" not in c or (isinstance(decl, dict) and "severity" not in decl):
            self.severity, self.severity_default = "LOW", True
        elif isinstance(decl, dict) and decl.get("severity") in SEVERITY:
            self.severity, self.severity_default = decl["severity"], False
        else:
            self.severity, self.severity_default = "CRITICAL", True

    # HARDEN
    def _read_harden(self, h):
        for i, row in enumerate(_list(h.get("measures"))):
            raw = _dict(row).get("mitigation")
            if not isinstance(row, dict) or not isinstance(raw, str):
                self.unreadable.append("measures[%d]" % i)
                continue
            for t in _list(row.get("techniques")):
                self.note_id(self.text(t), "T")
            good = self.note_id(raw, "M")
            if good:
                kept = self.measures.setdefault(good, set())
                for entry in _list(row.get("where")):
                    entry = self.text(entry)
                    if entry is not None:
                        kept.add(self.names(entry))
        assess = h.get("handover", {}).get("assess") if isinstance(h.get("handover"), dict) else None
        for i, row in enumerate(assess if isinstance(assess, list) else []):
            raw = _dict(row).get("subject")
            if not isinstance(row, dict) or not isinstance(raw, str):
                self.unreadable.append("assess[%d]" % i)
                continue
            good = self.note_id(raw, "M")
            if good and good not in self.measures:
                self.measures[good] = set()
                self.measure_only_assess.add(good)
        for name, why in (("not_planned", "not-planned-by-harden"), ("if_confirmed", "only-suspected")):
            for i, row in enumerate(_list(h.get(name))):
                raw = _dict(row).get("mitigation")
                if not isinstance(row, dict) or not isinstance(raw, str):
                    self.unreadable.append("%s[%d]" % (name, i))
                    continue
                good = self.note_id(raw, "M", either=True)
                if good and (good, why) not in self.notplanned:
                    self.notplanned.append((good, why))
        whys = {}
        for m, why in self.notplanned:
            whys.setdefault(m, set()).add(why)
        self.np_both = {m for m, w in whys.items() if len(w) > 1}
        rows = {}
        for i, row in enumerate(_list(h.get("normalize"))):
            action, target = _dict(row).get("action"), _dict(row).get("target")
            if not isinstance(row, dict) or not isinstance(action, str) or not isinstance(target, str):
                self.unreadable.append("normalize[%d]" % i)
                continue
            parts = []
            for raw in (action, target):
                part = self.names(raw)
                parts.append(part if "@" not in part else "x-" + _hash(one_line(raw)[0][:LINE_CAP])[:16])
            due = _date(row.get("due"))
            owner = row.get("owner")
            order = (due is not None, due or datetime.date.min, owner if isinstance(owner, str) else "")
            key = "@".join(parts)
            if key not in rows or order < rows[key][0]:
                rows[key] = (order, due, owner, parts[1])
        for key, (order, due, owner, target) in rows.items():
            self.normalize[key] = (due, owner, target)

    def _caps(self):
        # unreadable rows are listed by position in the order of 1.3; the order of the lists is the order read
        order = ["claims", "measures", "assess", "not_planned", "if_confirmed", "normalize"]
        self.unreadable.sort(key=lambda s: (order.index(s.split("[")[0]), int(s.split("[")[1][:-1])))
        if len(self.unreadable) > ITEM_CAP:
            self.cuts.append(("unreadable rows", len(self.unreadable) - ITEM_CAP))
            self.unreadable = self.unreadable[:ITEM_CAP]
        keys = sorted(self.unknown)
        if len(keys) > ITEM_CAP:
            self.cuts.append(("unknown ids", len(keys) - ITEM_CAP))
        self.unknown_kept = keys[:ITEM_CAP]
        both = sorted(set(self.watched) | set(self.also_watch))
        if len(both) > ITEM_CAP:
            self.cuts.append(("watched", len(both) - ITEM_CAP))
        n = len([c for c in self.claims if c["source"] == "clear:claims"])
        if n > CLAIMS_CAP:
            self.cuts.append(("claims", n - CLAIMS_CAP))
        if len(self.undetected) > TECHNIQUE_CAP:
            self.cuts.append(("techniques", len(self.undetected) - TECHNIQUE_CAP))
        if len(self.exits) > ITEM_CAP:
            self.cuts.append(("exit", len(self.exits) - ITEM_CAP))
        if len(self.notplanned) > ITEM_CAP:
            self.cuts.append(("not planned", len(self.notplanned) - ITEM_CAP))
        if len(self.normalize) > NORMALIZE_CAP:
            self.cuts.append(("normalize rows", len(self.normalize) - NORMALIZE_CAP))
        total = 0
        for m, kept in self.measures.items():
            if len(kept) > ENTITY_CAP:
                self.cuts.append(("entities of " + m, len(kept) - ENTITY_CAP))
            total += min(len(kept), ENTITY_CAP)
        if total > TOTAL_ENTITY_CAP:
            self.cuts.append(("entities in all", total - TOTAL_ENTITY_CAP))

    # derived
    def pair(self):
        c, h = self.clear, self.harden
        if c is None and h is None:
            return "none"
        if h is None:
            return "clear-only"
        if c is None:
            return "harden-only"
        ch, hh = self.hash(c), self.hash(h)
        if ch is None or hh is None or ch != c.get("sha256") or hh != h.get("sha256"):
            return "not-verified"
        if _dict(h.get("input")).get("clear_plan_sha256") == ch:
            return "matched"
        record = _dict(c.get("hardening")).get("source_sha256")
        if self.bytes_sha and re.fullmatch(r"[0-9a-f]{64}", self.bytes_sha) and record == self.bytes_sha:
            return "matched"
        return "not-verified"

    @staticmethod
    def hash(doc):
        return document_hash(doc)

    def usable_date(self):
        dates = []
        if self.clear is not None:
            dates.append(_date(self.clear.get("as_of")))
        dates.append(_date(self.as_of))
        dates = [d for d in dates if d]
        return max(dates) if dates else None

    def period_end(self):
        """The date the period ends, or None with no usable date or where it would pass the year 2999 (design 1.3)."""
        day = self.usable_date()
        end = day + datetime.timedelta(days=self.days) if day else None
        return end if end is not None and end.year <= 2999 else None

    def out_of_range(self):
        day = self.usable_date()
        return day is not None and self.period_end() is None

    def expect_incomplete(self):
        """True or False; None where the only candidate is a right-form ID the skeleton lacks in a list of mitigations
        not planned (1.4 and 5.5 differ on whether that is a row of not_assessed that holds the plan back)."""
        reason = bool(self.unreadable or self.unknown or self.cuts or self.measure_only_assess)
        return None if not reason and self.flex else reason

    def default_whats(self):
        out = set()
        c, h = self.clear, self.harden
        if c is None and h is None:
            out.add("no-input")
        for doc in (c, h):
            if doc is not None and not (self.hash(doc) is not None and self.hash(doc) == doc.get("sha256")):
                out.add("hash-not-verified")
        if c is not None and h is not None and self.pair() == "not-verified":
            out.add("pair-not-verified")
        if _date(self.as_of) is None:
            out.add("no-date")
        if c is not None:
            if self.days_default or self.days_capped:
                out.add("monitor-days")
            if self.severity_default:
                out.add("severity")
            if not self.undetected_stated:
                out.add("undetected-not-stated")
            if self.out_of_range():
                out.add("date-out-of-range")
        if self.nontext:
            out.add("non-text-dropped")
        return out


# ---- the plan ----------------------------------------------------------------------------------------------------

class Graph:
    def __init__(self, plan, bad):
        self.parents, self.children, self.nodes = {}, {}, set()
        steps = [s for s in plan.get("steps", []) if isinstance(s, dict)]
        decisions = [d for d in plan.get("decisions", []) if isinstance(d, dict)]
        self.nodes = {s.get("id") for s in steps} | {d.get("id") for d in decisions}
        pairs = set()
        for s in steps:
            for a in s.get("after", []) if isinstance(s.get("after"), list) else []:
                pairs.add((a, s.get("id")))
        for e in plan.get("edges", []) if isinstance(plan.get("edges"), list) else []:
            if isinstance(e, dict):
                pairs.add((e.get("from"), e.get("to")))
        for a, b in pairs:
            if a not in self.nodes or b not in self.nodes:
                bad("A16", "an edge names no step or decision")
                continue
            self.parents.setdefault(b, set()).add(a)
            self.children.setdefault(a, set()).add(b)
        self.cycle = self._cyclic()

    def _cyclic(self):
        indeg = {n: len(self.parents.get(n, ())) for n in self.nodes}
        ready = [n for n, d in indeg.items() if d == 0]
        seen = 0
        while ready:
            n = ready.pop()
            seen += 1
            for ch in self.children.get(n, ()):
                indeg[ch] -= 1
                if indeg[ch] == 0:
                    ready.append(ch)
        return seen != len(self.nodes)

    def back(self, node):
        """Everything that reaches node."""
        seen, todo = set(), [node]
        while todo:
            n = todo.pop()
            for p in self.parents.get(n, ()):
                if p not in seen:
                    seen.add(p)
                    todo.append(p)
        return seen

    def forward(self, node):
        seen, todo = set(), [node]
        while todo:
            n = todo.pop()
            for c in self.children.get(n, ()):
                if c not in seen:
                    seen.add(c)
                    todo.append(c)
        return seen

    def reaches(self, a, b):
        """a is an ancestor of b, looking back from b (cheap where a is a near ancestor)."""
        seen, todo = set(), [b]
        while todo:
            n = todo.pop()
            for p in self.parents.get(n, ()):
                if p == a:
                    return True
                if p not in seen:
                    seen.add(p)
                    todo.append(p)
        return False


def _keys(value):
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, dict):
            for k, x in v.items():
                yield k
                stack.append(x)
        elif isinstance(v, list):
            stack.extend(v)


def _floats(value):
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, float):
            return True
        if isinstance(v, dict):
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)
    return False


def expect_incomplete(clear, harden, index, as_of=None, harden_bytes_sha256=None):
    return Reading(clear, harden, index, as_of, harden_bytes_sha256).expect_incomplete()


def objections(plan, clear=None, harden=None, index=None, as_of=None, min_status="drafted",
               harden_bytes_sha256=None):
    out = []

    def bad(rule, msg):
        out.append("%s %s" % (rule, msg))

    if not isinstance(plan, dict):
        return ["A02 the plan is no object"]
    if clear is not None and not isinstance(clear, dict) or harden is not None and not isinstance(harden, dict):
        return ["A02 an input is no object"]
    rd = Reading(clear, harden, index or {}, as_of, harden_bytes_sha256)
    steps = [s for s in plan.get("steps", []) if isinstance(s, dict)] if isinstance(plan.get("steps"), list) else []
    decisions = [d for d in plan.get("decisions", []) if isinstance(d, dict)] \
        if isinstance(plan.get("decisions"), list) else []
    pclaims = [c for c in plan.get("claims", []) if isinstance(c, dict)] if isinstance(plan.get("claims"), list) else []
    byid = {}
    for s in steps:
        if s.get("id") in byid:
            bad("A02", "a step id twice")
        byid[s.get("id")] = s
    decs = {d.get("id"): d for d in decisions}
    if len(decs) != len(decisions):
        bad("A01", "a decision id twice")
    g = Graph(plan, bad)

    _own(plan, bad)
    _a01(plan, rd, steps, decisions, decs, g, bad)
    expected = _claims(plan, rd, pclaims, steps, byid, bad)
    _steps(plan, rd, steps, byid, decs, g, expected, min_status, bad)
    _techniques(rd, steps, bad)
    _measures(plan, rd, steps, expected, bad)
    _temporary(plan, rd, steps, bad)
    _period(plan, rd, steps, decs, g, bad)
    _not_assessed(plan, rd, pclaims, bad)
    _incomplete(plan, rd, steps, decs, g, bad)
    _defaults(plan, rd, bad)
    _texts(plan, rd, steps, decisions, pclaims, bad)
    _standing(plan, steps, bad)
    _rest(plan, rd, steps, decs, bad)
    return list(dict.fromkeys(out))


def deterministic(*served):
    """A15-free check of determinism: every given serving of one input is the same bytes."""
    return [] if len(set(served)) <= 1 else ["A02 the same input gave different bytes"]


# ---- A27 and the plan's own ---------------------------------------------------------------------------------------

def _own(plan, bad):
    if plan.get("schema") != "assess-plan/1" or plan.get("library") != "assess":
        bad("A02", "the plan is not an assess-plan/1")
    stated = plan.get("sha256")
    if not isinstance(stated, str) or document_hash(plan) != stated:
        bad("A27", "the plan's own hash is not the hash of the rest")
    if _floats(plan):
        bad("A02", "a float in the plan")
    for k in _keys(plan):
        if k in ("result", "standing_of", "passed"):
            bad("A24", "the plan holds a result key")
            break


def _a01(plan, rd, steps, decisions, decs, g, bad):
    inp = decs.get("decision:input")
    if inp is None:
        bad("A01", "no decision:input")
        return
    if inp.get("decider") != "incident-lead" or inp.get("default") != "do not proceed":
        bad("A01", "decision:input has the wrong decider or default")
    if g.cycle:
        bad("A16", "the order has a cycle")
        return
    reach = g.forward("decision:input")
    for n in sorted(g.nodes - reach - {"decision:input"}, key=str):
        bad("A01", "%s is not after decision:input" % _short(n))
    if g.parents.get("decision:input"):
        bad("A01", "decision:input has a predecessor")
    pair = _dict(plan.get("input")).get("pair")
    if pair != rd.pair():
        bad("A01", "pair %s where the inputs give %s" % (_short(pair), rd.pair()))
    for side, doc in (("clear", rd.clear), ("harden", rd.harden)):
        block = _dict(plan.get("input")).get(side)
        if doc is None:
            if block is not None:
                bad("A01", "input %s is stated for no document" % side)
            continue
        if not isinstance(block, dict):
            bad("A01", "input %s is not stated" % side)
            continue
        computed = document_hash(doc)
        if block.get("hash_ok") is not (computed is not None and computed == doc.get("sha256")):
            bad("A01", "input %s hash_ok is wrong" % side)
        if computed is not None and block.get("sha256") not in (computed, doc.get("sha256")):
            bad("A01", "input %s hash is not the document's" % side)
    if rd.clear is not None:
        if _dict(_dict(plan.get("input")).get("clear")).get("record_confirmed") is not (
                rd.clear.get("record_confirmed") is True):
            bad("A01", "record_confirmed is not what the document says")
    if plan.get("as_of") != (as_of_text(rd.as_of)):
        bad("A14", "the plan's date is not the one given")


def as_of_text(value):
    return value if _date(value) else None


def _short(x):
    return "<%s>" % _hash(repr(x))[:10]


# ---- A02, A03, A10, A11, A12, A13: claims and their steps ---------------------------------------------------------

def _candidates(source, line, fmt, claim_key):
    """The texts a plan may show for a claim of CLEAR's words: as it is, cut, or a placeholder."""
    if source not in ("clear:claims", "clear:exit"):
        return [line]
    out = []
    if not fmt and not _surrogate(line) and screen(line, fmt) is None:
        out.append(line)
        if len(line) > LINE_CAP:
            out = [line[:LINE_CAP]]
    else:
        out += ["[withheld: %s]" % name for name in SEVEN]
    if len(line) > LINE_CAP:
        out.append(line[:LINE_CAP])
        out += ["[withheld: %s]" % name for name in SEVEN]
    return out


def _claims(plan, rd, pclaims, steps, byid, bad):
    expected = []
    for c in rd.claims + rd.exits:
        expected.append(dict(c))
    for tech in rd.undetected:
        expected.append(dict(source="clear:undetected", target=tech, after=None, key=None, library="clear",
                             line="A technique with no alert of its own: " + tech, items=["detect:" + tech],
                             fmt=False))
    for who in sorted(set(rd.watched) | set(rd.also_watch)):
        expected.append(dict(source="clear:watched", target=who, after=None, key=None, library="clear",
                             line="The entity is watched for the whole period: " + who, items=["sustain:watch"],
                             fmt=False))
    hsteps = {s.get("id") for s in _list((rd.harden or {}).get("steps")) if isinstance(s, dict)
              and isinstance(s.get("id"), str)}
    for m in sorted(rd.measures):
        after = "verify-rollout@" + m if "verify-rollout@" + m in hsteps else None
        expected.append(dict(source="harden:assess", target=m, after=after, key=None, library="harden",
                             line="The measure holds on everything in its scope, and what it was to stop is stopped.",
                             items=["state:" + m], fmt=False))
    for key in sorted(rd.normalize):
        expected.append(dict(source="harden:normalize", target=key, after=None, key=None, library="harden",
                             line="The temporary measure is in force, owned and dated.",
                             items=["sustain:temporary"], fmt=False))
    for m, why in rd.notplanned:
        expected.append(dict(source="harden:not-planned", target=m, after=None, key=None, library="harden",
                             line="Named and not planned: " + why, items=[], fmt=False))
    # the cut of the claims of CLEAR's own statements: the first CLAIMS_CAP are kept; compared by count
    caps = {"clear:claims": CLAIMS_CAP, "clear:exit": ITEM_CAP, "clear:watched": ITEM_CAP,
            "clear:undetected": TECHNIQUE_CAP, "harden:normalize": NORMALIZE_CAP, "harden:not-planned": ITEM_CAP}
    count = {}
    for e in expected:
        count[e["source"]] = count.get(e["source"], 0) + 1
    over = {src for src, cap in caps.items() if count.get(src, 0) > cap}
    claim_cut = "clear:claims" in over
    pool = {}
    for pc in pclaims:
        pool.setdefault((pc.get("source"), pc.get("target"), pc.get("after_step")), []).append(pc)
    matched = set()
    stepof = {}
    for e in expected:
        cands = pool.get((e["source"], e["target"], e["after"]), [])
        pick = None
        for pc in cands:
            if id(pc) in matched:
                continue
            for text in _candidates(e["source"], e["line"], e.get("fmt"), e["key"]):
                if pc.get("text") != text:
                    continue
                if e["key"] is not None and not _surrogate(e["line"]):
                    want = "c-" + _hash(canon([e["source"], e["target"], text, e["after"], e["key"]]))[:12]
                else:
                    want = pc.get("id")
                if pc.get("id") == want:
                    pick = pc
                    break
            if pick:
                break
        if pick is None:
            if e["source"] in over or (e["source"] == "harden:not-planned" and e["target"] in rd.np_both):
                continue
            bad("A02", "a claim of %s for %s is not in the register" % (e["source"], _short(e["target"])))
            continue
        matched.add(id(pick))
        e["plan"] = pick
        want_items = sorted(e["items"] or [])
        got = []
        for sid in _list(pick.get("steps")):
            s = byid.get(sid)
            if s is None:
                bad("A02", "a claim names a step that does not exist")
                continue
            got.append(s.get("item"))
            if s.get("claim") != pick.get("id"):
                bad("A03", "a step does not name the claim that names it")
        if e["items"] is not None and sorted(i for i in got if i is not None) != want_items:
            bad("A02" if not want_items or not got else "A11", "claim %s has items %s where %s are due"
                % (_short(pick.get("id")), sorted(i for i in got if i), want_items))
        if e["source"] == "harden:not-planned":
            if pick.get("not_assessed") != e["line"].split(": ")[1]:
                bad("A12", "a mitigation not planned is not marked with why")
        shown = pick.get("text")
        e["withheld"] = bool(isinstance(shown, str) and PLACEHOLDER.fullmatch(shown)) or (
            e["source"] in ("clear:claims", "clear:exit") and len(e["line"]) > LINE_CAP)
    # claims no input gives
    for pc in pclaims:
        if id(pc) in matched:
            continue
        if pc.get("not_assessed") == "unknown-id" or pc.get("target") in rd.unknown or pc.get("target") in rd.flex \
                or isinstance(
                pc.get("text"), str) and pc.get("source") in ("harden:assess", "clear:undetected") \
                and any(pc.get("target") in alts for alts in rd.unknown.values()):
            continue
        bad("A02", "a claim of %s for %s no input gives" % (_short(pc.get("source")), _short(pc.get("target"))))
    for src in sorted(over):
        got = len([pc for pc in pclaims if pc.get("source") == src])
        if got != caps[src]:
            bad("A28", "the cut of %s kept %d, not %d" % (src, got, caps[src]))
    if rd.clear is None and rd.harden is None and pclaims:
        bad("A02", "claims with no input")
    return expected


def _steps(plan, rd, steps, byid, decs, g, expected, min_status, bad):
    claims = {c.get("id"): c for c in _list(plan.get("claims")) if isinstance(c, dict)}
    cl = rd.hash(rd.clear) if rd.clear is not None else None
    hh = rd.hash(rd.harden) if rd.harden is not None else None
    wanted = {"clear": (cl, (rd.clear or {}).get("sha256")), "harden": (hh, (rd.harden or {}).get("sha256"))}
    exp_by_plan = {id(e["plan"]): e for e in expected if "plan" in e}
    rank = RANK.index(min_status) if min_status in RANK else RANK.index("drafted")
    rank = max(rank, RANK.index("drafted"))
    for s in steps:
        sid = s.get("id")
        if sid == "hand-back@plan":
            if s.get("item") is not None or s.get("claim") is not None or s.get("scope", {}).get("entities"):
                bad("A03", "the hand-back step holds a check")
            continue
        item = s.get("item")
        claim = claims.get(s.get("claim"))
        if claim is None:
            bad("A02", "check %s is for no claim" % _short(sid))
            continue
        if not isinstance(item, str):
            bad("A03", "check %s has no item" % _short(sid))
            continue
        # A05, A06, A19
        effect, gate = s.get("action_effect"), s.get("gate")
        if effect != "read-only":
            bad("A05", "check %s is not read-only" % _short(sid))
            ok = gate == "two-person" and s.get("second") not in (None, s.get("approver")) \
                and _dict(s.get("scope")).get("environment") == "lab" \
                and "decision:scope:" + str(sid) in g.back(sid) \
                and _dict(decs.get("decision:scope:" + str(sid))).get("default") == "do not proceed"
            if not ok:
                bad("A06", "check %s changes a system without its gates" % _short(sid))
        elif gate != "none" or s.get("second") is not None or s.get("reversible") is not None \
                or _dict(s.get("scope")).get("environment") != "as-agreed":
            bad("A19", "check %s has a gate or a label it does not earn" % _short(sid))
        # A03
        src = _dict(s.get("source"))
        if src.get("library") != claim.get("library") or src.get("source") != claim.get("source"):
            bad("A03", "check %s names another source than its claim" % _short(sid))
        want = wanted.get(claim.get("library"), (None, None))
        if src.get("plan_sha256") not in want:
            bad("A26", "check %s names another plan hash" % _short(sid))
        evid = [e for e in _list(s.get("evidence")) if isinstance(e, dict)]
        ids = [e.get("id") for e in evid]
        if not evid or not any(e.get("required") is True for e in evid):
            bad("A03", "check %s has no required evidence" % _short(sid))
        req = REQUIRED.get(item) or REQUIRED.get(item.split(":")[0] + ":" + item.split(":")[1].split("@")[0]) \
            or (REQUIRED["state"] if item.startswith("state:") else REQUIRED["detect"] if item.startswith("detect:")
                else ())
        for word in req:
            if word not in ids or not any(e.get("id") == word and e.get("required") is True for e in evid):
                bad("A08" if word == "reach" else "A03", "check %s lacks required evidence %s" % (_short(sid), word))
        nb = s.get("not_before")
        if not isinstance(nb, dict):
            bad("A07", "check %s has no not_before" % _short(sid))
        elif "prior-step" not in ids or not any(e.get("id") == "prior-step" and e.get("required") is True for e in evid):
            bad("A07", "check %s has no prior-step evidence" % _short(sid))
        e = exp_by_plan.get(id(claim))
        if e is not None and isinstance(nb, dict):
            lib = e["library"]
            if nb.get("library") != lib or nb.get("step") != e["after"] or nb.get("plan_sha256") not in wanted[lib]:
                bad("A07", "check %s waits for the wrong step or plan" % _short(sid))
        if isinstance(nb, dict) and nb.get("step") is not None and not isinstance(nb.get("step"), str):
            bad("A07", "check %s has a not_before step that is no text" % _short(sid))
        # A09
        if s.get("proves") != "in-place":
            bad("A09", "check %s proves more than in-place" % _short(sid))
        if s.get("proves") == "in-place" and s.get("proves_note") != SENT_IN_PLACE:
            bad("A09", "check %s lacks the in-place sentence" % _short(sid))
        if item.startswith("detect:"):
            for field in ("do", "title", "proves_note", "pass", "fail"):
                text = folded(s.get(field)) if isinstance(s.get(field), str) else ""
                if any(p.search(text) for p in OVERCLAIM):
                    bad("A09", "check %s says a detection works" % _short(sid))
        # A17
        status = "drafted" if item in FIXED_ITEMS else "skeleton"
        if s.get("status") != status:
            bad("A27", "check %s has status %s where the library says %s" % (_short(sid), _short(s.get("status")), status))
        if RANK.index(status) < rank:
            dec = "decision:content:" + item
            if dec not in decs or not g.reaches(dec, sid):
                bad("A17", "check %s has no content decision before it" % _short(sid))
            elif decs[dec].get("default") != "do not proceed":
                bad("A17", "the content decision of %s does not default to do not proceed" % _short(item))
        # A18
        if e is not None and e.get("withheld"):
            dec = "decision:claim:" + str(sid)
            if dec not in decs or not g.reaches(dec, sid):
                bad("A18", "check %s has a withheld text and no claim decision" % _short(sid))
            elif decs[dec].get("default") != "do not proceed":
                bad("A18", "a claim decision does not default to do not proceed")
        # A04, A28 lines
        lines = _list(s.get("unknown"))
        if lines[:len(UNKNOWN_LINES)] != UNKNOWN_LINES:
            bad("A04", "check %s lacks the fixed lines of what leaves an answer open" % _short(sid))
        cut = _dict(s.get("scope")).get("cut")
        if not _isint(cut) or cut < 0:
            bad("A28", "check %s has no cut count" % _short(sid))
        elif cut > 0 and SENT_SCOPE_CUT not in lines:
            bad("A28", "check %s has a cut scope and no scope-cut sentence" % _short(sid))
        if not isinstance(_dict(s.get("scope")).get("entities"), list):
            bad("A03", "check %s has no entities list" % _short(sid))
        elif claim.get("source") in ("clear:claims", "clear:watched", "harden:normalize") and s.get("scope", {}).get(
                "entities") != [claim.get("target")] and claim.get("source") != "harden:normalize":
            bad("A03", "check %s has not the target as its scope" % _short(sid))
        elif claim.get("source") in ("clear:undetected", "clear:exit") and s["scope"]["entities"]:
            bad("A03", "check %s names entities by design it has none" % _short(sid))
        # A20
        cadence = s.get("cadence")
        if item.startswith("state:M"):
            days = 90 if rd.severity in ("LOW", "MODERATE") else 45
            if rd.clear is None:
                days = None
            if not isinstance(cadence, dict) or (days is not None and cadence.get("days") not in (days,)):
                if rd.clear is not None or not isinstance(cadence, dict) or cadence.get("days") not in (90, 45):
                    bad("A20", "check %s has not the cadence of its severity" % _short(sid))
        elif cadence is not None:
            bad("A20", "check %s has a cadence that no rule gives" % _short(sid))
    # severity word: the stricter of the document and what is given
    sev = _dict(plan.get("input")).get("severity")
    if rd.clear is not None and sev != rd.severity:
        if not (rd.severity_default is False and sev == "CRITICAL" and rd.severity in SEVERITY[:3]):
            bad("A20", "the severity is %s where the document gives %s" % (_short(sev), rd.severity))
    if rd.clear is not None and rd.severity in ("HIGH", "CRITICAL") and sev not in ("HIGH", "CRITICAL"):
        bad("A20", "a calm label where the document is severe")


def _techniques(rd, steps, bad):
    want = set(rd.undetected) if rd.clear is not None else set()
    over = len(want) > TECHNIQUE_CAP
    got = {}
    for s in steps:
        if isinstance(s.get("item"), str) and s["item"].startswith("detect:"):
            got[s["item"][7:]] = got.get(s["item"][7:], 0) + 1
    for tech in sorted(want - set(got)):
        if not over:
            bad("A10", "technique %s has no detect check" % tech)
    for tech in sorted(set(got) - want):
        bad("A10", "a detect check for %s that no input gives" % tech)
    if over and len(got) != TECHNIQUE_CAP:
        bad("A28", "the cut of techniques kept %d, not %d" % (len(got), TECHNIQUE_CAP))
    for tech, n in got.items():
        if n > 1:
            bad("A10", "technique %s has %d detect checks" % (tech, n))


def _measures(plan, rd, steps, expected, bad):
    kept = {}
    for s in steps:
        item = s.get("item")
        if isinstance(item, str) and re.fullmatch(r"state:M[0-9]{4}", item):
            kept.setdefault(item[6:], []).append(s)
    for m in sorted(rd.measures):
        got = kept.get(m, [])
        if len(got) != 1:
            bad("A12", "measure %s has %d state checks" % (m, len(got)))
            continue
        s = got[0]
        if s.get("subject") != "plan":
            bad("A12", "measure %s is checked on another subject" % m)
        ents = _dict(s.get("scope")).get("entities")
        cut = _dict(s.get("scope")).get("cut")
        wanted = rd.measures[m]
        if isinstance(ents, list) and _isint(cut):
            if len(ents) + cut != len(wanted):
                bad("A28", "measure %s: kept and cut do not add up to its scope" % m)
            if len(wanted) <= ENTITY_CAP and cut == 0 and set(ents) != wanted:
                bad("A12", "measure %s has not the scope the input gives" % m)
            if not set(ents) <= wanted:
                bad("A12", "measure %s has an entity no input gives" % m)
        if m in rd.measure_only_assess and ents != []:
            bad("A12", "measure %s is named by assess only and has a scope" % m)
    for m in sorted(set(kept) - set(rd.measures)):
        bad("A12", "a state check for measure %s that no input names" % m)
    for m, why in rd.notplanned:
        if m in kept and m not in rd.measures:
            bad("A12", "a measure not planned has a check")


def _temporary(plan, rd, steps, bad):
    got = [s for s in steps if s.get("item") == "sustain:temporary"]
    if len(got) != len(rd.normalize) and len(rd.normalize) <= NORMALIZE_CAP:
        bad("A13", "%d temporary checks where the input has %d temporary measures" % (len(got), len(rd.normalize)))
        return
    targets = sorted(rd.normalize[k][2] for k in rd.normalize)
    if len(rd.normalize) <= NORMALIZE_CAP and sorted(
            (_list(_dict(s.get("scope")).get("entities")) or [None])[0] for s in got) != targets:
        bad("A13", "the temporary checks are not on the targets the input gives")
    for s in got:
        due = s.get("due")
        if due is not None and _date(due) is None:
            bad("A13", "a temporary check has a due that is no date")
    dues = sorted(str(s.get("due")) for s in got)
    want = sorted(str(rd.normalize[k][0]) if rd.normalize[k][0] else "None" for k in rd.normalize)
    if len(got) == len(rd.normalize) <= NORMALIZE_CAP and dues != want:
        bad("A13", "the due dates are not the earliest of each key")


def _period(plan, rd, steps, decs, g, bad):
    period = plan.get("period")
    exits = [s for s in steps if s.get("item") == "sustain:exit"]
    if rd.clear is None:
        if period is not None or exits or "decision:close" in decs:
            bad("A14", "a period with no CLEAR document")
        return
    if not isinstance(period, dict):
        bad("A14", "no monitoring period though a CLEAR document is given")
        return
    if period.get("days") != rd.days:
        bad("A14", "the period is %s days where the inputs give %d" % (_short(period.get("days")), rd.days))
    if rd.days_capped and period.get("days_source") != "capped":
        bad("A14", "a period over 3650 days is not said to be capped")
    if period.get("ends_when") != SENT_ENDS_WHEN:
        bad("A14", "the period's ends_when is not the fixed sentence")
    end = rd.period_end()
    want = end.isoformat() if end else None
    if period.get("not_before") != want:
        bad("A14", "the period's not_before is not the latest usable date plus the days")
    both = sorted(set(rd.watched) | set(rd.also_watch))
    if len(both) <= ITEM_CAP:
        if period.get("watched") != rd.watched:
            bad("A15", "the period's watched list is not the input's")
        if period.get("also_watch") != rd.also_watch:
            bad("A15", "the period's also_watch list is not the input's")
    watch = sorted(_list(_dict(s.get("scope")).get("entities"))[0] for s in steps
                   if s.get("item") == "sustain:watch" and _list(_dict(s.get("scope")).get("entities")))
    if len(both) <= ITEM_CAP and watch != both:
        bad("A15", "the watch checks are not the watched and also_watch entities")
    # A16
    if len(rd.exits) <= ITEM_CAP and len(exits) != len(rd.exits):
        bad("A16", "%d exit checks where the input has %d criteria" % (len(exits), len(rd.exits)))
    close = decs.get("decision:close")
    if close is None:
        bad("A16", "no decision:close")
        return
    if close.get("default") != "keep watching" or close.get("decider") != "incident-lead":
        bad("A16", "decision:close has the wrong default or decider")
    if g.cycle:
        return
    exit_ids = {s.get("id") for s in exits}
    others = {s.get("id") for s in steps} - exit_ids - {"hand-back@plan"}
    for x in sorted(exit_ids, key=str):
        before = g.back(x)
        for o in sorted(others - before, key=str)[:3]:
            bad("A16", "check %s does not precede exit check %s" % (_short(o), _short(x)))
    after_close = g.forward("decision:close")
    if exit_ids - g.back("decision:close"):
        bad("A16", "decision:close does not follow every exit check")
    hb = byid_get(steps, "hand-back@plan")
    if hb is None:
        bad("A16", "no hand-back step")
    else:
        if g.children.get("hand-back@plan"):
            bad("A16", "the hand-back step has a successor")
        missing = g.nodes - g.back("hand-back@plan") - {"hand-back@plan"}
        if missing:
            bad("A16", "%d nodes do not precede the hand-back step" % len(missing))
    handover = _dict(plan.get("handover"))
    if _dict(handover.get("clear")).get("not_before") != period.get("not_before"):
        bad("A14", "the hand-over's not_before is not the period's")
    if sorted(_list(period.get("exit"))) != sorted(exit_ids):
        bad("A16", "the period's exit list is not the exit checks")
    if after_close and "hand-back@plan" not in after_close:
        bad("A16", "the hand-back does not follow decision:close")


def byid_get(steps, sid):
    for s in steps:
        if s.get("id") == sid:
            return s
    return None


def _not_assessed(plan, rd, pclaims, bad):
    rows = [r for r in _list(plan.get("not_assessed")) if isinstance(r, dict)]
    got_unknown = [r for r in rows if r.get("why") == "unknown-id"]
    got_unusable = sorted(r.get("subject") for r in rows if r.get("why") == "unusable-row")
    if got_unusable != sorted(rd.unreadable):
        bad("A02", "the unusable-row rows are not the rows that cannot be read")
    left = list(got_unknown)
    for key in rd.unknown_kept:
        alts = rd.unknown[key]
        hit = next((r for r in left if r.get("subject") in alts), None)
        if hit is None:
            bad("A02", "an unknown id is not in not_assessed")
        else:
            left.remove(hit)
    for r in left:
        if r.get("subject") not in rd.flex:
            bad("A02", "a not_assessed row of an id the input does not give")
    np = [(r.get("subject"), r.get("why")) for r in rows if r.get("why") in ("not-planned-by-harden", "only-suspected")
          and r.get("subject") not in rd.flex and r.get("subject") not in rd.np_both]
    want_np = [x for x in rd.notplanned if x[0] not in rd.np_both]
    for m in sorted(rd.np_both):
        if not any(r.get("subject") == m and r.get("why") in ("not-planned-by-harden", "only-suspected") for r in rows):
            bad("A12", "a mitigation named in both lists of mitigations not planned has no row")
    if len(rd.notplanned) <= ITEM_CAP and not rd.flex and sorted(np) != sorted(want_np):
        bad("A12", "the rows of mitigations not planned are not the input's")
    for r in rows:
        if r.get("why") not in ("changes-a-system", "not-planned-by-harden", "only-suspected", "unknown-id",
                                "unusable-row", "over-the-cap"):
            bad("A02", "a not_assessed row with a why no design gives")
        if r.get("why") == "changes-a-system":
            bad("A05", "a not_assessed row says a check changes a system, in a slice that plans none")


def _incomplete(plan, rd, steps, decs, g, bad):
    rows = [r for r in _list(plan.get("incomplete")) if isinstance(r, dict)]
    if not rows and rd.expect_incomplete():
        bad("A28", "the inputs give a reason for an incomplete plan and the plan says it is whole")
    if rows and rd.expect_incomplete() is False:
        bad("A28", "an incomplete row where the inputs give no reason")
    lacks = [r.get("lacks") for r in rows]
    targets = {r.get("target") for r in rows}
    for pos in rd.unreadable:
        if pos not in targets:
            bad("A28", "a row that cannot be read has no incomplete row")
    for key in rd.unknown_kept:
        if not (rd.unknown[key] & targets):
            bad("A28", "an unknown id has no incomplete row")
    for m in sorted(rd.measure_only_assess):
        if m not in targets:
            bad("A28", "a measure only assess names has no incomplete row")
    for what, n in rd.cuts:
        if rd.flex and what in ("unknown ids", "not planned"):
            continue
        text = "%s: %d left out" % (what, n)
        if text not in lacks:
            bad("A28", "a cut of %s is not said with its count" % what)
    for r in rows:
        dec = decs.get(r.get("decision"))
        if dec is None or dec.get("default") != "do not proceed" or dec.get("decider") != "incident-lead":
            bad("A28", "an incomplete row has no decision, or one that does not default to do not proceed")
            continue
        if g.cycle:
            continue
        reach = g.forward(r.get("decision"))
        if "hand-back@plan" not in reach or ("decision:close" in decs and "decision:close" not in reach):
            bad("A28", "an incomplete row's decision does not stand before decision:close and the hand-back")
        if "decision:input" not in g.back(r.get("decision")):
            bad("A01", "an incomplete row's decision is not after decision:input")
    for m in rd.measure_only_assess:
        step = next((s for s in steps if s.get("item") == "state:" + m), None)
        if step is not None and _dict(step.get("scope")).get("entities") not in ([], None):
            bad("A28", "a measure with no scope has one")
        if not any("scope" in str(lk) for lk in lacks):
            bad("A28", "a measure only assess names has no row asking for its scope")


def _defaults(plan, rd, bad):
    got = [r.get("what") for r in _list(plan.get("defaults")) if isinstance(r, dict)]
    eight = {"no-input", "hash-not-verified", "pair-not-verified", "no-date", "monitor-days", "severity",
             "undetected-not-stated", "non-text-dropped", "date-out-of-range"}
    want = rd.default_whats()
    for w in sorted(want - set(got)):
        bad("A02", "the default %s is not listed where the input gives rise to it" % w)
    for w in sorted((set(got) & eight) - want):
        bad("A02", "the default %s is listed where the input gives no rise to it" % w)


def _texts(plan, rd, steps, decisions, pclaims, bad):
    own = []
    for s in steps:
        for f in ("do", "title", "proves_note"):
            own.append((f, s.get(f)))
        for f in ("pass", "fail"):
            own.append(("own", s.get(f)))
        for e in _list(s.get("evidence")):
            own.append(("own", _dict(e).get("what")))
    for d in decisions:
        own.append(("question", d.get("question")))
        for o in _list(d.get("options")):
            own += [("question", _dict(o).get("answer")), ("question", _dict(o).get("means"))]
            if isinstance(_dict(o).get("answer"), str) and _dict(o)["answer"].strip().lower() in ("pass", "passed"):
                bad("A20", "a decision has an option named pass")
            if not set(_list(_dict(o).get("unblocks"))) <= set(_list(d.get("blocks"))):
                bad("A19", "an option unblocks what the decision does not block")
        if d.get("default") not in [_dict(o).get("answer") for o in _list(d.get("options"))]:
            bad("A19", "a decision's default is not one of its options")
        for o in _list(d.get("options")):
            if _dict(o).get("answer") == d.get("default") and _dict(o).get("unblocks"):
                bad("A19", "the default of a decision unblocks what it blocks")
    for field, text in own:
        if not isinstance(text, str):
            continue
        line, fmt = one_line(text)
        if line != text:
            bad("A22", "an own text of the plan is not one line")
        if field != "own" and (screen(text) in ("command-shape",) or any(p.search(folded(text)) for p in COMMAND)):
            bad("A23", "an own text of the plan holds a command shape")
        t = folded(text)
        if any(p.search(t) for p in NO_RESULT):
            bad("A24", "an own text of the plan states a result")
    for s in steps:
        if s.get("how") is not None and "context" not in plan:
            bad("A23", "a how with no context block")
            bad("A21", "a how with no context block")
        if s.get("window") is not None or s.get("approver_holder") is not None:
            if "context" not in plan:
                bad("A21", "a pack's field with no context block")
    if "context" in plan and plan.get("context") is not None:
        bad("A21", "a context block in a plan made with no pack")
    for pc in pclaims:
        text = pc.get("text")
        if isinstance(text, str) and not PLACEHOLDER.fullmatch(text) and pc.get("source") in (
                "clear:claims", "clear:exit"):
            line, fmt = one_line(text)
            if line != text or screen(text, fmt) is not None:
                bad("A22", "a claim text is shown that the screen withholds")
            if len(text) > LINE_CAP:
                bad("A18", "a claim text over the cap is shown whole")
    # shown names are in their form
    for s in steps:
        names = [s.get("subject")] + _list(_dict(s.get("scope")).get("entities")) + [_dict(s.get("not_before")).get("step")]
        for n in names:
            if isinstance(n, str) and n not in ("plan",) and not n.startswith("x-"):
                if screen(n) is not None or any(p.search(folded(n)) for p in COMMAND) or not NAME.fullmatch(n):
                    if not re.fullmatch(r"[A-Za-z0-9._:@/\\ -]{1,200}", n) or screen(n):
                        bad("A22", "a name of an input is shown that its form would not allow")
                        break
    for pc in pclaims:
        for n in (pc.get("target"), pc.get("after_step")):
            if isinstance(n, str) and screen(n) is not None and not n.startswith("x-"):
                bad("A22", "a claim target or after_step is shown that the screen withholds")


def _standing(plan, steps, bad):
    st = _dict(plan.get("standing"))
    statuses = [s.get("status") for s in steps if s.get("id") != "hand-back@plan"]
    for w in statuses + [st.get("rules"), st.get("weakest")]:
        if isinstance(w, str) and w in RANK and RANK.index(w) > RANK.index("drafted"):
            bad("A27", "a status above drafted rests on no authenticated record")
    known = [w for w in statuses if w in RANK]
    if known and st.get("weakest") != min(known, key=RANK.index):
        bad("A27", "standing.weakest is not the weakest status of the steps")
    counts = {}
    for w in statuses:
        counts[w] = counts.get(w, 0) + 1
    if st.get("counts") != counts:
        bad("A27", "standing.counts is not the count of the steps' statuses")
    if st.get("line") != SENT_NO_RESULT:
        bad("A24", "standing.line is not the no-result sentence")
    for k in ("passed", "pass-stated", "pass"):
        if k in _dict(st.get("counts")):
            bad("A24", "the plan counts a pass")


def _rest(plan, rd, steps, decs, bad):
    stop = [(r.get("when"), r.get("halts"), r.get("then")) for r in _list(plan.get("stop")) if isinstance(r, dict)]
    if stop != STOP_ROWS:
        bad("A25", "stop[] is not the four rows of the design")
    h = _dict(plan.get("handover"))
    if _dict(h.get("lessons")).get("says") != SENT_LESSONS:
        bad("A25", "the lessons block is not the fixed one")
    for s in steps:
        item = s.get("item")
        ref = _dict(s.get("ref"))
        if item is not None and (ref.get("id") != item or not re.fullmatch(r"[0-9a-f]{64}", str(ref.get("item_sha256")))):
            bad("A26", "check %s names no item hash" % _short(s.get("id")))
    harden_steps = [s.get("step") for s in _list(h.get("harden")) if isinstance(s, dict)]
    want = sorted(s.get("id") for s in steps if re.fullmatch(r"state:M[0-9]{4}", str(s.get("item"))))
    if sorted(harden_steps) != want:
        bad("A12", "handover.harden is not the state checks of the measures")
    hunt = sorted(s.get("step") for s in _list(h.get("hunt")) if isinstance(s, dict))
    if hunt != sorted(s.get("id") for s in steps if str(s.get("item")).startswith("detect:")):
        bad("A10", "handover.hunt is not the detect checks")
    if "decision:close" in decs and rd.clear is not None:
        clear_steps = [s for s in steps if str(_dict(s.get("source")).get("source", "")).startswith("clear:")]
        if _dict(h.get("clear")).get("steps") != len(clear_steps):
            bad("A25", "handover.clear.steps is not the number of steps of clear: claims")
