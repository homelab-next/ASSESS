"""The rules and the vocabularies of the plan, read as data (design 1.3, 2.5, 2.6, 3.2, 3.4, 3.5, 4.3, 6.1, 6.3).

The rules A01 to A28 are rows of `rules/order.toml`. A01, A16, A17 and A18 are applied from data, as an order between two
named kinds of step; every other rule is `engine_held` (held by the engine, the reader or the fold), its row keeping the
number, the reason and the risk. Every rule is one of the two and none is both. The words a claim is read by, the fixed
sentences and the fixed rows are in `kinds.toml`; the period and the cadence in `sustain.toml`. A file that fails its
checks is `Rejected` and nothing is planned from it.
"""

import re
import tomllib

from . import checks
from .files import regular
from .model import EVIDENCE, ROLES, SEVERITIES, SOURCES, Rejected
from .text import look_alike, one_line

# the monitoring period was not in the input at all (as against present and damaged)
ABSENT = object()

RULE_KEYS = ("id", "kind", "first", "then", "relate", "when", "why", "risk", "engine_held")
APPLIED_KINDS = ("before",)
RELATES = ("plan", "item", "step")
CONDITIONS = ("below-min-status", "claim-withheld-or-cut")
DECISIONS = ("input", "content", "claim", "scope", "close", "unhandled")
SPECIAL = ("any", "check", "other-check", "sustain:exit")
SENTENCES = ("in-place", "ends-when", "scope-cut", "no-result", "lessons")
VERIFY = ("verify-host", "verify-absent", "verify-file-removed", "verify-credential-dead", "verify-rotation", "verify-resource")
TEXT_CAP = 600
RULE_ID = re.compile(r"A\d\d")
ITEM = re.compile(r"(state|detect|restore|sustain):[A-Za-z0-9][A-Za-z0-9._-]*")
STATE_M, DETECT_T = re.compile(r"M[0-9]{4}"), re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")


def _table(library, name, allowed):
    """One rules file as a table with no key outside `allowed`, else Rejected."""
    raw = regular(library.data_dir / "rules" / name, library.data_dir)
    if raw is None:
        raise Rejected(f"rules: there is no plain file {name}")
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise Rejected(f"rules: {name} is not valid TOML") from None
    for key in sorted(data, key=str):
        if key not in allowed:
            raise Rejected(f"rules: {name} has the unknown key {str(key)[:40]!r}")
    if not isinstance(data.get("author"), str) or not data["author"].strip():
        raise Rejected(f"rules: {name} records no author")
    return data


def _line(value, where, library):
    """One printable line within the cap that the screen and the denied terms pass, else Rejected."""
    if not isinstance(value, str) or not value.strip():
        raise Rejected(f"{where} must be a text")
    if one_line(value, TEXT_CAP) != (value, False):
        raise Rejected(f"{where} must be one printable line within {TEXT_CAP} characters")
    if library.screen.classes(value):
        raise Rejected(f"{where} holds a command shape or another text the screen holds")
    if checks.denied_terms(value, library.denied):
        raise Rejected(f"{where} holds a denied term")
    return value


def _whole(value, low, high):
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


class Rules:
    def __init__(self, library):
        self.sha256 = library.rules_sha256
        self.screen = library.screen
        self._order(library)
        self._kinds(library)
        self._sustain(library)
        self._words(library)
        self._evidence = library._rules["required"]
        self.evidence_words = dict(library._rules["words"])

    # order

    def _order(self, library):
        data = _table(library, "order.toml", ("author", "rule"))
        rows = data.get("rule")
        if not isinstance(rows, list) or not rows:
            raise Rejected("rules: order.toml has no rules")
        out, seen = [], set()
        for i, row in enumerate(rows, 1):
            where = f"rules: order.toml rule {i}"
            if not isinstance(row, dict):
                raise Rejected(f"{where} is not a table")
            for key in sorted(row, key=str):
                if key not in RULE_KEYS:
                    raise Rejected(f"{where} has the unknown key {str(key)[:40]!r}")
            for key in RULE_KEYS:
                if key not in row:
                    raise Rejected(f"{where} has no {key}")
            rid = row["id"]
            if not (isinstance(rid, str) and RULE_ID.fullmatch(rid)) or rid in seen:
                raise Rejected(f"{where}: the id is not an A number, or is used twice")
            seen.add(rid)
            where = f"rules: {rid}"
            if not isinstance(row["engine_held"], bool):
                raise Rejected(f"{where}: engine_held must be true or false")
            if not (isinstance(row["when"], list) and all(c in CONDITIONS for c in row["when"])):
                raise Rejected(f"{where}: when holds a condition that is not known")
            _line(row["why"], f"{where}: why", library)
            _line(row["risk"], f"{where}: risk", library)
            if not row["why"].startswith(rid + ": "):
                raise Rejected(f"{where}: why must begin with the rule's number")
            if row["engine_held"]:
                if (row["kind"], row["first"], row["then"], row["relate"], row["when"]) != ("held", "", "", "", []):
                    raise Rejected(f"{where}: a rule the engine holds is applied from no row of data, and says so")
            else:
                if row["kind"] not in APPLIED_KINDS or row["relate"] not in RELATES:
                    raise Rejected(f"{where}: kind or relate is not a known word")
                for key in ("first", "then"):
                    value = row[key]
                    decision = isinstance(value, str) and value.startswith("decision:") and value[9:] in DECISIONS
                    if not (isinstance(value, str) and (value in SPECIAL or decision)):
                        raise Rejected(f"{where}: {key} names {str(value)[:40]!r}, which is no kind of step the data knows")
            out.append({**row, "when": list(row["when"])})
        every = {f"A{i:02d}" for i in range(1, 29)}
        if seen != every:
            lost = sorted(every - seen)
            raise Rejected("rules: order.toml: every rule from A01 to A28 is one row; "
                           + (f"missing {', '.join(lost)}" if lost else f"not a rule: {', '.join(sorted(seen - every))}"))
        self.order = tuple(sorted(out, key=lambda r: r["id"]))
        self.engine_held = tuple(r["id"] for r in self.order if r["engine_held"])
        self.applied = tuple(r["id"] for r in self.order if not r["engine_held"])

    # the claim words, the fixed sentences and the fixed rows

    def _kinds(self, library):
        data = _table(library, "kinds.toml", ("author", "claim", "unknown", "restore", "sentence", "claim_text", "stop"))
        lines = (data.get("unknown") or {}).get("lines") if isinstance(data.get("unknown"), dict) else None
        if not (isinstance(lines, list) and len(lines) == 7):
            raise Rejected("kinds: kinds.toml must hold the seven lines that leave an answer open")
        self.unknown_lines = tuple(_line(x, f"kinds: unknown line {i}", library) for i, x in enumerate(lines, 1))
        found = data.get("restore")
        if not (isinstance(found, list) and found):
            raise Rejected("kinds: kinds.toml has no restore words")
        words = []
        for i, row in enumerate(found, 1):
            where = f"kinds: restore word {i}"
            if not isinstance(row, dict) or set(row) - {"head", "choices", "tail"} or not isinstance(row.get("head"), str):
                raise Rejected(f"{where} is not a head with choices and a tail")
            choices = row.get("choices")
            if choices is not None and not (isinstance(choices, list) and choices and all(isinstance(c, str) for c in choices)):
                raise Rejected(f"{where}: choices must be a list of texts")
            word = row["head"] + ("|".join(choices) + row.get("tail", "") if choices else "")
            try:
                re.compile(word)
            except re.error:
                raise Rejected(f"{where} does not compile") from None
            words.append(word)
        self.restore_words = tuple(words)
        self._restore = tuple(re.compile(w) for w in words)
        found = data.get("sentence")
        if not (isinstance(found, dict) and set(found) == set(SENTENCES)):
            raise Rejected(f"kinds: the sentences are not exactly {', '.join(SENTENCES)}")
        self.sentences = {name: _line(found[name], f"kinds: sentence {name}", library) for name in SENTENCES}
        found = data.get("claim_text")
        want = ("clear:undetected", "clear:watched", "harden:assess", "harden:normalize", "harden:not-planned")
        if not (isinstance(found, dict) and set(found) == set(want) and set(found) <= set(SOURCES)):
            raise Rejected("kinds: the claim texts are not exactly those of the five sources that have a fixed one")
        self.claim_texts = {name: _line(found[name], f"kinds: claim text {name}", library) for name in want}
        found = data.get("stop")
        if not (isinstance(found, list) and len(found) == 4 and all(
                isinstance(r, dict) and set(r) == {"when", "halts", "then"} for r in found)):
            raise Rejected("kinds: kinds.toml must hold exactly four stop rows, each with when, halts and then")
        self.stop_rows = tuple(tuple(_line(r[k], f"kinds: stop row {i}: {k}", library) for k in ("when", "halts", "then"))
                               for i, r in enumerate(found, 1))

    # the period and the cadence

    def _sustain(self, library):
        data = _table(library, "sustain.toml", ("author", "monitor", "cadence"))
        monitor = data.get("monitor")
        if not (isinstance(monitor, dict) and set(monitor) == {"absent_days", "damaged_days", "least_days", "most_days"}
                and all(_whole(v, 1, 3650) for v in monitor.values())):
            raise Rejected("sustain: sustain.toml: monitor must hold absent_days, damaged_days, least_days and most_days")
        if monitor["absent_days"] != 30 or monitor["damaged_days"] != 90 or monitor["least_days"] != 1 \
                or monitor["most_days"] != 3650:
            raise Rejected("sustain: sustain.toml: the period is 30 days where absent, 90 where damaged, from 1 to 3650 where stated")
        self._monitor = dict(monitor)
        rows = data.get("cadence")
        if not (isinstance(rows, list) and rows):
            raise Rejected("sustain: sustain.toml has no cadence")
        found = []
        for i, row in enumerate(rows, 1):
            if not (isinstance(row, dict) and set(row) == {"items", "days"} and _whole(row["days"], 1, 3650)
                    and isinstance(row["items"], list) and row["items"]
                    and all(isinstance(p, str) and p for p in row["items"])):
                raise Rejected(f"sustain: sustain.toml: cadence {i} is not items and days")
            found.append((tuple(row["items"]), row["days"]))
        self._cadence = tuple(found)

    # roles and severity

    def _words(self, library):
        roles = _table(library, "roles.toml", ("author", "role")).get("role")
        if not isinstance(roles, dict) or tuple(sorted(roles)) != tuple(sorted(ROLES)):
            raise Rejected("roles: roles.toml does not hold exactly the roles")
        for name, row in roles.items():
            if not (isinstance(row, dict) and set(row) == {"title", "decides"}
                    and all(isinstance(v, str) and one_line(v) == (v, False) for v in row.values())):
                raise Rejected(f"roles: roles.toml: {name} must have a title and decides, each one line")
        self.roles = {name: dict(row) for name, row in sorted(roles.items())}
        data = _table(library, "severity.toml", ("author", "words", "default", "unknown", "raises"))
        if tuple(data.get("words", ())) != SEVERITIES or data.get("default") != SEVERITIES[0] \
                or data.get("unknown") != SEVERITIES[-1]:
            raise Rejected("severity: severity.toml does not hold the severity words, LOW as the default and CRITICAL as the unknown")
        raises = data.get("raises")
        if not (isinstance(raises, list) and raises and all(r in SEVERITIES for r in raises)):
            raise Rejected("severity: severity.toml: raises must name severity words")
        self.severity_words, self.severity_default, self.severity_unknown = SEVERITIES, data["default"], data["unknown"]
        self.raises = tuple(raises)

    # what is asked

    def halves(self, severity):
        """Whether a severity word halves what it touches: a raising word, and a word that is not a severity word."""
        return not isinstance(severity, str) or severity not in SEVERITIES or severity in self.raises

    def item_for(self, source, action=None, restore=False, subject=None):
        """The items a claim of a source gets (design 2.5), as IDs. What is not known is the check that is planned, never one
        that is skipped: `state:claim`. A source that needs a subject (`clear:undetected`, `harden:assess`) and is given none
        that is a plain ID has no item to name; `harden:not-planned` has none by design (it is a row of `not_assessed[]`)."""
        if source == "clear:claims":
            first = f"state:{action}" if isinstance(action, str) and action in VERIFY else "state:claim"
            return (first, "restore:claim") if restore is True else (first,)
        if source == "clear:undetected":
            found = subject if isinstance(subject, str) and DETECT_T.fullmatch(subject) else None
            return (f"detect:{found}",) if found else ()
        if source == "clear:exit":
            return ("sustain:exit",)
        if source == "clear:watched":
            return ("sustain:watch",)
        if source == "harden:assess":
            found = subject if isinstance(subject, str) and STATE_M.fullmatch(subject) else None
            return (f"state:{found}",) if found else ()
        if source == "harden:normalize":
            return ("sustain:temporary",)
        if source == "harden:not-planned":
            return ()
        return ("state:claim",)

    def required(self, item_id):
        """The evidence words an item requires (design 2.6), or () for what is no item of this slice."""
        return tuple(self._evidence(item_id)) if isinstance(item_id, str) and ITEM.fullmatch(item_id) else ()

    def restores(self, text):
        """Whether the whole text of a claim holds a restore word (design 2.5): the text as given, never one cut or withheld,
        read through the look-alike letters."""
        said = look_alike(text)
        return any(p.search(said) for p in self._restore)

    def cadence(self, item_id, severity):
        """Days until a check is made again, halved by a raising or unknown severity (at least 1), or None."""
        if not isinstance(item_id, str):
            return None
        for patterns, days in self._cadence:
            if any(item_id == p or (p.endswith("*") and item_id.startswith(p[:-1]) and ITEM.fullmatch(item_id)
                                    and len(item_id) > len(p) - 1) for p in patterns):
                return max(self._monitor["least_days"], days // 2) if self.halves(severity) else days
        return None

    def longest_cadence(self):
        """The longest cadence the rules give any item, before severity halves it."""
        return max(days for _, days in self._cadence)

    def most_days(self):
        """The longest monitoring period a document may state (longer is capped at it)."""
        return self._monitor["most_days"]

    def monitor_days(self, value=ABSENT):
        """(days, source): 30 `default` where the input has none, `stated` for a whole number from 1 to 3650, 3650 `capped` for
        a whole number over it (never read as shorter than stated), else 90 `damaged` (a boolean, a float, a text, `None` and
        a number below 1 are damaged: a longer watch is the cautious one)."""
        if value is ABSENT:
            return self._monitor["absent_days"], "default"
        if _whole(value, self._monitor["least_days"], self._monitor["most_days"]):
            return value, "stated"
        if isinstance(value, int) and not isinstance(value, bool) and value > self._monitor["most_days"]:
            return self._monitor["most_days"], "capped"
        return self._monitor["damaged_days"], "damaged"


def load(library):
    """The rules of the library's data folder."""
    return Rules(library)
