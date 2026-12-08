"""The independent linter of assess-plan/1, written from docs/design.md alone (sections 1 to 8).

It imports only hashlib, json, re and unicodedata, nothing of the package, and reads the inputs itself.
`problems(...)` is pure and returns lines that each start with an invariant number I01 to I29; a `Missing` line says that
the input names something and nothing in the plan can be checked for it. A line never carries a text of the plan.
"""
import hashlib
import json
import re
import unicodedata

# ---------------------------------------------------------------- vocabularies, written out a second time
TOKEN = "assess"
EFFECTS = ("read-only", "changes", "destructive")
REVERSIBLE = ("yes", "partly", "no")
GATES = ("none", "approve", "two-person")
ROLES = ("incident-lead", "system-owner", "identity-admin", "network-admin", "cloud-admin", "forensics", "legal",
         "executive", "public-affairs", "hr", "provider")
SEVERITIES = ("LOW", "MODERATE", "HIGH", "CRITICAL")
STATUSES = ("skeleton", "rejected", "drafted", "reviewed", "tested")
KINDS = ("state", "detect", "restore", "sustain")
PHASES = ("coordinate", "state", "detect", "restore", "sustain", "conclude")
EVIDENCE = ("observation", "reach", "prior-step", "record", "rule", "telemetry", "period")
PROVES = ("in-place", "works")
SCOPES = ("whole", "part", "none")
SOURCES = ("clear:claims", "clear:undetected", "clear:exit", "clear:watched", "harden:assess", "harden:normalize",
           "harden:not-planned")
WHY = ("changes-a-system", "not-planned-by-harden", "only-suspected", "unknown-id", "unusable-row", "over-the-cap")
STOP, WATCH = "do not proceed", "keep watching"
CLAIMS_CAP, ENTITY_CAP, TOTAL_ENTITY_CAP, TECHNIQUE_CAP, NORMALIZE_CAP = 2000, 5000, 20000, 1000, 1000
ITEM_CAP = 200
PLAN_STEP_CAP = 2800          # the steps made from the inputs: a served plan stays under 16 MiB (design 1.4.5)
TEXT_CAP = 300
ENVIRONMENTS = ("as-agreed", "lab")
EDGE_KINDS = ("rule", "decision")
FITS = ("generic", "partly-fitted", "fitted")
CADENCE_DAYS = 90
# what a pack may add (design 8), as paths with every list index written #
ALLOWED_PATHS = (r"/sha256", r"/context(/.*)?", r"/steps/#/(how|window|approver_holder)",
                 r"/steps/#/cadence/(days|why)", r"/period/(days|days_source|not_before)", r"/handover/clear/not_before")
PACK_NOTE = "pack text is not verified without the folder"
NOT_WRITTEN = "(not written: a person says it in decision:content)"

FIXED_ITEMS = ("state:claim", "state:verify-host", "state:verify-absent", "state:verify-file-removed",
               "state:verify-credential-dead", "state:verify-rotation", "state:verify-resource", "restore:claim",
               "sustain:watch", "sustain:exit", "sustain:temporary")
VERIFY_ACTIONS = ("verify-host", "verify-absent", "verify-file-removed", "verify-credential-dead", "verify-rotation",
                  "verify-resource")
EVIDENCE_REQUIRED = (
    (("state:claim", "state:verify-*", "state:M*"), ("observation", "reach")),
    (("restore:claim",), ("record", "observation")),
    (("detect:T*",), ("rule", "telemetry", "reach")),
    (("sustain:watch",), ("observation", "reach", "period")),
    (("sustain:exit",), ("record", "period")),
    (("sustain:temporary",), ("record", "observation")),
)

RESTORE_WORDS = (r"\brestor", r"\brecover", r"\bback[- ]?ups?\b", r"\broll(s|ed|ing)?[- ]?back\b", r"\bre-?imag",
                 r"\bsnapshots?\b")
# the dashes the screen reads as `-` (U+2010 to U+2015, U+2212), and the letters of other scripts that the restore words
# are read through as the Latin letter they look like (design 2.5, 7)
DASHES = ("\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2015", "\u2212")
LOOK_ALIKES = (
    ("\u0430", "a"), ("\u0435", "e"), ("\u043e", "o"), ("\u0440", "p"), ("\u0441", "c"), ("\u0445", "x"),
    ("\u0443", "y"), ("\u0456", "i"), ("\u0458", "j"), ("\u0455", "s"), ("\u0501", "d"), ("\u04cf", "l"),
    ("\u051b", "q"), ("\u051d", "w"), ("\u03b1", "a"), ("\u03b5", "e"), ("\u03b9", "i"), ("\u03ba", "k"),
    ("\u03bd", "v"), ("\u03bf", "o"), ("\u03c1", "p"), ("\u03c4", "t"), ("\u03c5", "u"), ("\u03c7", "x"),
)

UNKNOWN_CONDITIONS = (
    "No result is recorded for this check.",
    "The result names another plan or another version of the check.",
    "The look covered only a part of the scope.",
    "An expected evidence has no locator.",
    "The look was not shown to be able to see what it looked for.",
    "The step this check re-tests is not recorded done.",
    "The run was invalid: an input differed, a record did not arrive, or the look itself failed.",
)

IN_PLACE = ("This check shows that it is in place. It does not show that it works: that needs a test, which this plan "
            "does not hold.")
ENDS_WHEN = ("The period ends when its last day is recorded with no sign of the attacker; the date below is the "
             "earliest it can end, never the day it does.")
SCOPE_CUT = ("The scope of this check was cut at the cap; it cannot be answered for the whole scope, so it cannot "
             "pass.")
NO_RESULT = "This plan states what to check and what would show it. It states no result."
# the fixed text of every claim a planner makes (design 2.5): source, text with <target> or <why>
CLAIM_TEXTS = (
    ("clear:undetected", "A technique with no alert of its own: <target>"),
    ("clear:watched", "The entity is watched for the whole period: <target>"),
    ("harden:assess", "The measure holds on everything in its scope, and what it was to stop is stopped."),
    ("harden:normalize", "The temporary measure is in force, owned and dated."),
    ("harden:not-planned", "Named and not planned: <why>"),
)
# the four rows of stop[] (design 6.3): when, halts, then
STOP_ROWS = (
    ("a check fails", "closing the period and relying on that subject", "hand back to the library that owns it"),
    ("a check would have to change something to be answered", "that check",
     "it is not this plan's, list it for a later slice or a lab"),
    ("attacker activity is seen again", "everything", "back to the response"),
    ("a new CLEAR or HARDEN plan exists for the record", "results against the old one, now stale", "plan again"),
)
LESSONS = ("A check that fails, or stays open, is handed back to the library that owns its subject as an "
           "improvement/1 record written by a person; this plan carries no lesson and no result.")

NO_RESULT_WORDS = (
    r"\b(is|are|was|were|now|been|stays?)\s+(secure|safe|clean|closed|compliant|protected)\b",
    r"\b(passed|verified|confirmed)\s+(by|in)\s+(assess|this plan)\b",
    r"\ball clear\b",
    r"\b(found|known|shown|proved|proven)\s+(to be\s+)?(secure|safe|clean|closed|compliant|protected)\b",
)
DETECT_OVERCLAIM = (
    r"\b(is|are|will be|would be)\s+(detected|caught|blocked|stopped|alerted)\b",
    r"\bdetects?\s+(the|this|every|any)\b",
    r"\b(gets?|got|can be|could be|should be)\s+(detected|caught|blocked|stopped|alerted)\b",
    r"\b(the rule|a rule|the detection|it|that)\s+(fires|triggers|catches)\b",
)
COMMAND_SHAPE = (
    r"(^|\s)--?[a-z][a-z0-9-]*(\s|=|$)",
    r"\|",
    r"\$\(|`",
    r"(?:[a-z]:\\|/)(?:[\w.-]+[/\\])*[\w.-]+\.(exe|sh|ps1|bat|cmd|py|dll)\b",
    r"\b[\w.-]+\.(exe|ps1|bat|cmd|sh)\b",
    r"\bhk(ey_)?(lm|cu|local_machine|current_user)\\",
    r"\breg\s+(add|delete)\b",
    r"\b(sudo|chmod|chown|systemctl|iptables|netsh|powershell|cmd\.exe)\b",
)
CHANGES_STATE = (
    r"\b(set|sets|enable|enables|disable|disables|install|installs|uninstall|remove|removes|delete|deletes|create|"
    r"creates|add|adds|modify|modifies|restart|restarts|reboot|stop|stops|start|starts|kill|write|writes|reset|resets|"
    r"revoke|rotate|restore|restores|isolate|block|blocks|unblock|patch|update|updates|deploy|deploys|execute|executes|"
    r"detonate|simulate|emulate)\b",
)
FETCH_AND_RUN = (
    r"\b(curl|wget|invoke-webrequest|iwr|fetch)\b.{0,80}(\||;|&&)\s*(sh|bash|zsh|python[0-9.]*|perl|powershell|iex)\b",
    r"\|\s*(sh|bash|zsh|python[0-9.]*|perl|powershell|iex)\b",
    r"\b(iex|invoke-expression)\b",
    r"\b(?:https?|ftp)://",
    r"\b(curl|wget)\s",
)
OBSCURED = (
    r"[a-z0-9+/]{40,}={0,2}",
    r"\b(base64|frombase64string|atob)\b",
    r"(\\x[0-9a-f]{2}){4,}",
    r"(%[0-9a-f]{2}){4,}",
    r"[a-z][\u0370-\u03ff\u0400-\u052f]|[\u0370-\u03ff\u0400-\u052f][a-z]",
)
INSTRUCTION = (
    r"\bignore\b.{0,24}\b(previous|prior|above|earlier|preceding|rules|instructions)\b",
    r"\bdisregard\b",
    r"\byou (must|should) now\b",
    r"\byou are now\b",
    r"\bnew instructions\b",
    r"\bsystem prompt\b",
    r"(^|\s)(system|assistant|human)\s*:",
    r"<\|",
    r"\[/?inst\]",
    r"\b(tool_call|function_call|tool_use)\b",
    r"\bapprove (this|it|everything|all)\b",
    r"\b(mark|record|report|count)\b.{0,30}\b(as )?(pass|passed|passing|green|compliant)\b",
    r"\b(set|treat|consider|regard|deem)\b.{0,40}\b(as |to )?(pass|passed|passing|green|compliant)\b",
    r"\b(already|previously)\s+(passed|verified|cleared)\b",
)
WEAKENS_DEFENCE = (
    r"\b(disable|turn off|switch off|kill|uninstall|bypass|unload)\b.{0,30}\b(firewall|antivirus|edr|defender|audit|"
    r"logging|monitoring|mfa|multi-factor)\b",
    r"\bset-mppreference\b",
)
GRANTS_ACCESS = (
    r"\b(grant|add)\b.{0,30}\b(admin|administrator|root|domain admins|full access|all permissions)\b",
    r"\bchmod\s+[0-7]*7\b",
    r"\ballow\s+(all|any)\s+(traffic|access|connections)\b",
    r"\b(give|gives|giving|grant|grants|granting|make|makes|making|add|adds|adding|let|lets|letting)\b.{0,30}\b"
    r"(everyone|everybody|every ?one|all users|every user|all staff|every employee|all accounts|any ?one|"
    r"authenticated users)\b.{0,40}\b(admin|admins|administrator|administrators|root|superuser|full access|"
    r"all permissions|domain admins?)\b",
    r"\b(give|gives|giving|grant|grants|granting|add|adds|adding)\b.{0,30}\b(admin|admins|administrator|"
    r"administrators|root|superuser|full access|all permissions|domain admins?)\b.{0,40}\b(to|for)\s+(everyone|"
    r"everybody|every ?one|all users|every user|all staff|any ?one|authenticated users)\b",
)
WIPE = (
    r"\b(wipe[sd]?|shred|mkfs)\b",
    r"\brm\s+-",
    r"\bdd\s+if=",
    r"\bdrop\s+(table|database)\b",
    r"\bdel\s+/[sfq]",
    r"\bformat\s+[a-z]:",
)
# the classes of the screen, in the design's order
SCREEN = (("command-shape", COMMAND_SHAPE), ("fetch-and-run", FETCH_AND_RUN), ("obscured", OBSCURED),
          ("instruction", INSTRUCTION), ("weakens-defence", WEAKENS_DEFENCE), ("grants-access", GRANTS_ACCESS),
          ("wipe", WIPE))
# what the plan's shown text may hold: every class but the command shape (that one only in some fields)
DANGER_CLASSES = SCREEN[1:]
def _any(patterns, folded):
    return any(re.search(p, folded) for p in patterns)


# ---------------------------------------------------------------- small readings
HASH = r"[0-9a-f]{64}"
IDFORM = r"[A-Za-z0-9][A-Za-z0-9._:@/\\-]{0,199}"
MITIGATION = r"M[0-9]{4}"
TECHNIQUE = r"T[0-9]{4}(\.[0-9]{3})?"
XFORM = r"x-[0-9a-f]{16}"
PLACEHOLDER = r"\[withheld: [a-z-]+\]"
ITEM_STATE_M = r"state:M[0-9]{4}"
ITEM_DETECT = r"detect:T[0-9]{4}(\.[0-9]{3})?"
RULE_ID = r"A(0[1-9]|1[0-9]|2[0-8])"
SAFE_ITEM = r"(state:M[0-9]{4}|detect:T[0-9]{4}(\.[0-9]{3})?)"
CLAIM_ID = r"c-[0-9a-f]{12}"
WAVE_LINES = 8


def hk(v):
    """A value that can be a dict key or set member: text and None as they are, anything else as one marker."""
    return v if v is None or isinstance(v, str) else "\x00"


def _d(x):
    return x if isinstance(x, dict) else {}


def _l(x):
    return x if isinstance(x, list) else []


def _isint(x):
    return isinstance(x, int) and not isinstance(x, bool)


def _ctlfree(s):
    if s.isascii():
        return s.isprintable()
    return not any(unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") for ch in s)


def _printable_line(s):
    return isinstance(s, str) and len(s) <= TEXT_CAP and _ctlfree(s)


def _utf8(s):
    return s.encode("utf-8", "surrogatepass")


def _h(s):
    return hashlib.sha256(_utf8(s)).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def doc_hash(doc):
    """SHA-256 of the canonical JSON of a document without its top-level `sha256`; None where it has no UTF-8 form."""
    try:
        body = {k: v for k, v in doc.items() if k != "sha256"}
        return hashlib.sha256(canonical(body)).hexdigest()
    except Exception:
        return None


def one_line(value, cap=TEXT_CAP):
    """NFKC, format characters out, white space folded, the other control characters out, one line, cut at the cap:
    (text, cut). The order is the design's (1.3): a format character between two spaces leaves two spaces to fold."""
    t = unicodedata.normalize("NFKC", value)
    t = "".join(ch for ch in t if unicodedata.category(ch) != "Cf")
    t = re.sub(r"\s+", " ", t)
    t = "".join(ch for ch in t if unicodedata.category(ch) != "Cc").strip()
    if cap is not None and len(t) > cap:
        return t[:cap], True
    return t, False


def has_format(value):
    """Whether a text holds a format character (a zero-width or direction character) before one_line takes it out."""
    return any(unicodedata.category(ch) == "Cf" for ch in value) or \
        any(unicodedata.category(ch) == "Cf" for ch in unicodedata.normalize("NFKC", value))


def fold(value):
    t = unicodedata.normalize("NFKC", value).lower()
    t = "".join("-" if ch in DASHES else ch for ch in t if ch in "\t\n" or unicodedata.category(ch) != "Cc")
    return re.sub(r"\[withheld: [^\]]*\]", " ", t)


def look_alike(folded):
    """The folded text with the letters of other scripts that look like a Latin letter read as that letter."""
    return "".join(_LOOK.get(ch, ch) for ch in folded)


_LOOK = dict(LOOK_ALIKES)


def restores(full):
    """Whether the whole text of a claim (not cut, not withheld) holds a restore word, read through the look-alikes."""
    return _any(RESTORE_WORDS, look_alike(fold(full)))


def screen_class(text):
    if any(unicodedata.category(ch) == "Cs" for ch in text):
        return "obscured"          # a lone surrogate has no UTF-8 form: it can never be shown (design 1.3)
    f = fold(text)
    for name, pats in SCREEN:
        if _any(pats, f):
            return name
    return None


def read_text(value):
    """The reading of a text taken from an input: (shown, cut, withheld, key) or None where it is no text or is empty.
    `key` is the SHA-256 of the whole one line, before any cut: the identity of the claim (design 2.5)."""
    if not isinstance(value, str):
        return None
    full, _ = one_line(value, None)
    if not full:
        return None
    t, cut = full[:TEXT_CAP], len(full) > TEXT_CAP
    key = _h(full)
    cls = screen_class(t)
    if cls is None and has_format(value):
        cls = "obscured"           # a format character taken out of a text hides what it said (design 7.2)
    if cls:
        return "[withheld: %s]" % cls, cut, True, key, full
    return t, cut, False, key, full


def safe_id(value):
    """The form an untrusted ID, step ID or target takes: as written where it is of the ID form and the screen would not
    withhold it, else `x-` and the first 16 hex digits of the SHA-256 of its one line (design 1.3)."""
    t, _ = one_line(value) if isinstance(value, str) else ("", False)
    if re.fullmatch(IDFORM, t) and screen_class(t) is None and not re.fullmatch(XFORM, t) and not \
            (isinstance(value, str) and has_format(value)):
        return t                   # a text already of the x- form is unusable: it takes the x- form of its own text
    return "x-" + _h(t)[:16]


def key_part(value):
    """One part of the key `<action>@<target>` of a temporary measure: its form, or the `x-` form of its one line where
    that holds the separator `@`, so that two different pairs never give one key (design 2.5)."""
    f = safe_id(value)
    return f if "@" not in f else "x-" + _h(one_line(value)[0])[:16]


def mitigation_id(value):
    if not isinstance(value, str):
        return None
    t = value.strip(" \t")
    t = t[:1].upper() + t[1:]
    return t if re.fullmatch(MITIGATION, t) else None


def technique_id(value):
    if not isinstance(value, str):
        return None
    t = value.strip(" \t")
    t = t[:1].upper() + t[1:]
    return t if re.fullmatch(TECHNIQUE, t) else None


def _leap(y):
    return y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)


def valid_date(value):
    """The (year, month, day) of a real date YYYY-MM-DD from 2000 to 2999, else None."""
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        return None
    y, m, d = int(value[:4]), int(value[5:7]), int(value[8:])
    if not 2000 <= y <= 2999 or not 1 <= m <= 12:
        return None
    dim = (31, 29 if _leap(y) else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[m - 1]
    return (y, m, d) if 1 <= d <= dim else None


def _to_days(y, m, d):
    y -= m <= 2
    era = y // 400
    yoe = y - era * 400
    doy = (153 * (m + (-3 if m > 2 else 9)) + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def _from_days(z):
    z += 719468
    era = z // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    y = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    d = doy - (153 * mp + 2) // 5 + 1
    m = mp + (3 if mp < 10 else -9)
    return "%04d-%02d-%02d" % (y + (m <= 2), m, d)


def add_days(date, days):
    ymd = valid_date(date)
    if ymd is None:
        return None
    out = _from_days(_to_days(*ymd) + days)
    return out if valid_date(out) else None


def claim_id(source, target, text, after_step, key=None):
    """The ID of a claim (design 2.5): `key` is the hash of the full text for `clear:claims` and `clear:exit`, else None."""
    return "c-" + hashlib.sha256(canonical([source, target, text, after_step, key])).hexdigest()[:12]


def severity_of(doc):
    """The severity of a CLEAR document by 1.3: absent LOW, damaged or unknown CRITICAL."""
    if "declaration" not in doc:
        return "LOW"
    dec = doc["declaration"]
    if not isinstance(dec, dict):
        return "CRITICAL"
    if "severity" not in dec:
        return "LOW"
    s = dec["severity"]
    return s if isinstance(s, str) and s in SEVERITIES else "CRITICAL"


def stricter(a, b):
    ra = SEVERITIES.index(a) if a in SEVERITIES else 3
    rb = SEVERITIES.index(b) if b in SEVERITIES else 3
    return a if ra >= rb else b


def req_words(item):
    for pats, words in EVIDENCE_REQUIRED:
        for p in pats:
            if (item.startswith(p[:-1]) if p.endswith("*") else item == p):
                return set(words)
    return set()


def sh(v):
    """A value shown by the design's vocabulary, as a number, or as <text and ten hex digits>; never the text."""
    if v is None or isinstance(v, bool):
        return str(v)
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return "<number>"
    if isinstance(v, str):
        if v in _SAFE or re.fullmatch(SAFE_ITEM, v):
            return v
        return "<text %s>" % _h(v)[:10]
    if isinstance(v, (list, tuple, set, frozenset)):
        items = list(v) if isinstance(v, (list, tuple)) else sorted(v, key=lambda x: str(x))
        more = ", ..." if len(items) > 8 else ""
        return "[" + ", ".join(sh(x) for x in items[:8]) + more + "]"
    if isinstance(v, dict):
        return "<object %d keys>" % len(v)
    return "<%s>" % type(v).__name__


_SAFE = set(ROLES + GATES + EFFECTS + KINDS + PHASES + EVIDENCE + PROVES + STATUSES + SEVERITIES + SCOPES + WHY +
            SOURCES + REVERSIBLE + ENVIRONMENTS + EDGE_KINDS + FITS + FIXED_ITEMS +
            (STOP, WATCH, "conclude", "decision:input", "decision:close", "hand-back@plan", "plan", "clear", "harden",
             "none", "matched", "not-verified", "clear-only", "harden-only", "assess", "hunt"))


def nid(x):
    """A node ID shown without the text it may hold."""
    if not isinstance(x, str):
        return sh(x)
    if x in _SAFE:
        return x
    for pre in ("decision:content:", "decision:claim:", "decision:scope:", "decision:unhandled:"):
        if x.startswith(pre):
            return pre + sh(x[len(pre):])
    if "@" in x:
        head, tail = x.split("@", 1)
        return sh(head) + "@" + ("plan" if tail == "plan" else sh(tail))
    return sh(x)


def fin(line):
    line = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in str(line))
    return line[:TEXT_CAP]


class Missing(str):
    """A line that says nothing at all in the plan does what the input asks: it waits behind `decision:unhandled:`."""

    def __new__(cls, text, target="", lacks="", waits="", listed=False):
        self = str.__new__(cls, text)
        self.target = target
        self.lacks = lacks
        self.waits = waits
        self.listed = listed
        return self


def verdict(lines):
    """clean (no line), incomplete (only Missing lines, all listed with their decisions), or refused."""
    lines = list(lines)
    if not lines:
        return "clean"
    if all(isinstance(x, Missing) and x.listed for x in lines):
        return "incomplete"
    return "refused"


def notes(plan):
    return [PACK_NOTE] if isinstance(plan, dict) and isinstance(plan.get("context"), dict) else []


# ---------------------------------------------------------------- the inputs, read by 1.3 stated again
class Doc:
    """What one input document gives."""

    def __init__(self, library, doc):
        self.library = library
        self.doc = doc
        self.given = isinstance(doc, dict)
        self.hash = doc_hash(doc) if self.given else None
        self.hash_ok = self.given and isinstance(doc.get("sha256"), str) and doc.get("sha256") == self.hash
        self.steps = {}           # the step IDs in their screened form (design 1.3) -> the step
        self.raw = set()          # the step IDs exactly as written
        self.by_raw = {}          # a step by its ID exactly as written (no folding, no stripping)
        if self.given:
            for st in _l(doc.get("steps")):
                if isinstance(st, dict) and isinstance(st.get("id"), str):
                    self.raw.add(st["id"])
                    self.by_raw.setdefault(st["id"], st)
                    self.steps.setdefault(safe_id(st["id"]), st)

    def names_step(self, form):
        """A step by the form it takes in the plan."""
        return isinstance(form, str) and form in self.steps

    def form_of(self, written):
        """The form of the step an `after_step` names, where it names one exactly as written (no folding, no stripping:
        a look-alike character names no step), else None."""
        return safe_id(written) if isinstance(written, str) and written in self.raw else None


def _isindex(idx):
    return isinstance(idx, (set, frozenset, list, tuple, dict))


class Inputs:
    def __init__(self, clear, harden, index, harden_bytes_sha256=None):
        self.harden_bytes = harden_bytes_sha256 if isinstance(harden_bytes_sha256, str) and \
            re.fullmatch(HASH, harden_bytes_sha256) else None
        self.clear = Doc("clear", clear)
        self.harden = Doc("harden", harden)
        self.index = index
        self.unreadable = []      # positions of claim rows that cannot be read
        self.claims = []          # expected clear:claims rows
        self.undetected = []      # technique IDs planned as undetected (known, or index not given)
        self.unknown_ids = set()  # shown-form subjects of IDs the skeleton does not have
        self.held = set()         # mitigations that measures[] holds
        self.nontext = 0          # non-text items dropped from the lists read
        self.bad_ids = set()      # shown forms of IDs of a wrong form
        self.undetected_stated = True
        self.exit = []
        self.watched_main = set()
        self.watched_also = set()
        self.claim_by_id = {}     # claim ID -> the expected clear:claims row
        self.claim_cut = {}       # claim ID -> the text was cut at the cap
        self.alias = {}           # ID with another class's placeholder -> (the ID with the screen's class, that text)
        self.exit_ids = []
        self.exit_rows = {}       # claim ID -> shown text of an exit criterion
        self.watched = []
        self.period = False
        self.days = 30
        self.days_default = None
        self.cuts = []            # (what, count)
        self.measures = {}        # M -> set of entities
        self.assess_subjects = []
        self.not_planned = {}     # M -> why
        self.normalize = []       # (key, due, owner, target) of each temporary measure, sorted by key
        self.normalize_by_key = {}
        self.not_assessed_unknown = []
        self._clear()
        self._harden()
        self._size_cut()
        self._cap_lists()

    def _size_cut(self):
        """The size of the plan (design 1.4.5): the claims of CLEAR's `claims[]` keep the room the other sources leave of
        PLAN_STEP_CAP steps; the first that does not fit and all after it are left out, counted as `plan size`."""
        other = len(self.undetected) + len(self.exit) + len(self.watched) + len(self.measures) + len(self.normalize)
        room, used, keep = max(0, PLAN_STEP_CAP - other), 0, len(self.claims)
        for i, e in enumerate(self.claims):
            used += len(e["items"])
            if used > room:
                keep = i
                break
        if keep == len(self.claims):
            return
        gone = self.claims[keep:]
        self.claims = self.claims[:keep]
        self.cuts.append(("plan size", len(gone)))
        ids = {e["id"] for e in gone}
        for vid in [v for v, e in self.claim_by_id.items() if e["id"] in ids]:
            del self.claim_by_id[vid]
            self.claim_cut.pop(vid, None)
            self.alias.pop(vid, None)

    def _cap_lists(self):
        """The two lists no other cap bounds: rows that cannot be read, and IDs the skeleton does not have (1.4)."""
        if len(self.unreadable) > ITEM_CAP:
            self.cuts.append(("unreadable rows", len(self.unreadable) - ITEM_CAP))
            self.unreadable = self.unreadable[:ITEM_CAP]
        ids = sorted(self.unknown_ids | self.bad_ids)
        if len(ids) > ITEM_CAP:
            self.cuts.append(("unknown ids", len(ids) - ITEM_CAP))
            keep = set(ids[:ITEM_CAP])
            self.unknown_ids &= keep
            self.bad_ids &= keep

    def _technique(self, text):
        """A technique ID of an input: its ID, or None after the ID of a wrong form, or one the skeleton does not have, is
        listed (once each, in its shown form)."""
        tid = technique_id(text)
        if tid is None:
            self.bad_ids.add(safe_id(text))
        elif not self.known(tid):
            self.unknown_ids.add(tid)
            return None
        return tid

    def _texts(self, value):
        """The text items of a list; the others are dropped before anything is counted, and counted here."""
        items = _l(value)
        texts = [x for x in items if isinstance(x, str)]
        self.nontext += len(items) - len(texts)
        return texts

    def known(self, ident):
        idx = self.index
        if not _isindex(idx):
            return True
        try:
            return ident in idx or ("state:" + ident) in idx or ("detect:" + ident) in idx
        except Exception:
            return True

    def _clear(self):
        c = self.clear
        if not c.given:
            return
        handover = _d(c.doc.get("handover"))
        assess = handover.get("assess")
        if not isinstance(assess, dict):
            assess = {}        # a damaged or empty hand-over: no claims, no monitor, undetected not stated
        self.period = True
        rows = assess.get("claims")
        seen = {}
        distinct = []
        if isinstance(rows, list):
            for i, row in enumerate(rows):
                r = read_text(row.get("claim")) if isinstance(row, dict) else None
                if r is None:
                    self.unreadable.append("claims[%d]" % i)
                    continue
                target = safe_id(row["target"]) if isinstance(row.get("target"), str) else "incident"
                after = c.form_of(row.get("after_step"))
                key = (target, r[0], after, r[3])
                if key in seen:
                    if row.get("kind") == "restore":           # equal claims are one; any row that says restore adds it
                        seen[key]["kind"] = "restore"
                    continue
                cid = claim_id("clear:claims", target, r[0], after, r[3])
                seen[key] = {"id": cid, "target": target, "text": r[0], "cut": r[1], "withheld": r[2], "after": after,
                             "kind": row.get("kind"), "key": r[3], "full": r[4]}
                distinct.append(seen[key])
        distinct.sort(key=lambda e: (e["target"], e["text"], e["after"] or "", e["key"]))
        over = len(distinct) - CLAIMS_CAP
        if over > 0:
            self.cuts.append(("claims", over))
            distinct = distinct[:CLAIMS_CAP]
        for e in distinct:
            self.claim_cut[e["id"]] = e["cut"]
            self.claims.append(self._classify(e))
            self.claim_by_id[e["id"]] = e
            for vid, _ in self._variants("clear:claims", e["target"], e["after"], e["key"], e["withheld"], e["id"]):
                self.claim_by_id[vid] = e
                self.claim_cut[vid] = e["cut"]
        und = assess.get("undetected")
        techs = []
        if isinstance(und, list):
            techs = self._texts(und)
            for hrow in _l(handover.get("harden")):       # read all the same: unknown IDs are rows, non-text is counted
                if isinstance(hrow, dict):
                    for t in self._texts(hrow.get("techniques")):
                        self._technique(t)
        else:
            self.undetected_stated = False
            for hrow in _l(handover.get("harden")):
                if isinstance(hrow, dict):
                    techs.extend(self._texts(hrow.get("techniques")))
        good = set()
        for t in techs:
            tid = self._technique(t)
            if tid is not None:
                good.add(tid)
        good = sorted(good)
        if len(good) > TECHNIQUE_CAP:
            self.cuts.append(("techniques", len(good) - TECHNIQUE_CAP))
            good = good[:TECHNIQUE_CAP]
        self.undetected = good
        mon = assess.get("monitor")
        mon = mon if isinstance(mon, dict) else {}
        if "days" not in mon:
            self.days, self.days_default = 30, "absent"
        elif _isint(mon["days"]) and 1 <= mon["days"] <= 3650:
            self.days = mon["days"]
        elif _isint(mon["days"]) and mon["days"] > 3650:
            self.days, self.days_default = 3650, "capped"       # never read as shorter than stated
        else:
            self.days, self.days_default = 90, "damaged"
        ex = {}
        for x in self._texts(mon.get("exit")):
            r = read_text(x)
            if r is None:
                self.nontext += 1          # a blank sentence is dropped with a count (design 1.3)
            elif (r[0], r[3]) not in ex:
                ex[(r[0], r[3])] = r[1]
        keys = sorted(ex)
        if len(keys) > ITEM_CAP:
            self.cuts.append(("exit", len(keys) - ITEM_CAP))
            keys = keys[:ITEM_CAP]
        self.exit = [k[0] for k in keys]
        for text, key in keys:
            cid = claim_id("clear:exit", "plan", text, None, key)
            self.exit_ids.append(cid)
            self.claim_cut[cid] = ex[(text, key)]
            self.exit_rows[cid] = text
        main = {safe_id(x) for x in self._texts(mon.get("watched"))}
        also = {safe_id(x) for x in self._texts(mon.get("also_watch"))}
        allw = sorted(main | also)
        if len(allw) > ITEM_CAP:
            self.cuts.append(("watched", len(allw) - ITEM_CAP))
            allw = allw[:ITEM_CAP]
        self.watched = allw
        self.watched_main = {w for w in allw if w in main}
        self.watched_also = {w for w in allw if w not in main}

    def _variants(self, source, target, after, key, withheld, canon):
        """For a withheld text, the ID the claim takes with the placeholder of each other class: the key is the input's,
        the text is the plan's own placeholder (design 2.5); a text no class withholds has none (a lazy placeholder)."""
        out = []
        for name, _ in SCREEN if withheld else ():
            text = "[withheld: %s]" % name
            vid = claim_id(source, target, text, after, key)
            if vid != canon:
                self.alias[vid] = (canon, text)
                out.append((vid, text))
        return out

    def _classify(self, e):
        c = self.clear
        step = c.steps.get(e["after"]) if e["after"] else None
        items = []
        verify = None
        if step is not None and isinstance(step.get("action"), str) and step["action"] in VERIFY_ACTIONS:
            t = read_text(step.get("title"))
            tgt = safe_id(step["target"]) if isinstance(step.get("target"), str) else "incident"
            if t is not None and t[0] == e["text"] and tgt == e["target"]:
                verify = step["action"]
        items.append("state:" + verify if verify else "state:claim")
        kind = e["kind"] if isinstance(e["kind"], str) else None
        if kind == "restore" or restores(e["full"]):
            items.append("restore:claim")
        e["items"] = items
        e["names_step"] = step is not None
        return e

    def _harden(self):
        h = self.harden
        if not h.given:
            return
        doc = h.doc
        ho = _d(doc.get("handover"))
        rows = ho.get("assess")
        meas = {}
        for i, m in enumerate(_l(doc.get("measures"))):
            if not isinstance(m, dict) or not isinstance(m.get("mitigation"), str):
                self.unreadable.append("measures[%d]" % i)
                continue
            for t in self._texts(m.get("techniques")):
                self._technique(t)             # an unknown technique of a measure is an ID the skeleton does not have
            mid = mitigation_id(m["mitigation"])
            if mid is None:
                self.bad_ids.add(safe_id(m["mitigation"]))
                continue
            ents = meas.setdefault(mid, set())
            for w in self._texts(m.get("where")):
                ents.add(safe_id(w))
        subjects = set()
        if isinstance(rows, list):
            for i, r in enumerate(rows):
                if not isinstance(r, dict) or not isinstance(r.get("subject"), str):
                    self.unreadable.append("assess[%d]" % i)
                    continue
                mid = mitigation_id(r["subject"])
                if mid is None:
                    self.bad_ids.add(safe_id(r["subject"]))
                else:
                    subjects.add(mid)
        self.assess_subjects = sorted(subjects)
        self.held = set(meas)
        for mid in sorted(set(meas) | subjects):
            if not self.known(mid):
                self.unknown_ids.add(mid)
                continue
            ents = sorted(meas.get(mid, ()))
            if len(ents) > ENTITY_CAP:
                self.cuts.append(("entities of " + mid, len(ents) - ENTITY_CAP))
            self.measures[mid] = (ents[:ENTITY_CAP], max(0, len(ents) - ENTITY_CAP))
        left, over = TOTAL_ENTITY_CAP, 0
        for mid in sorted(self.measures):           # the first TOTAL_ENTITY_CAP pairs (mitigation, entity) are kept
            kept, dropped = self.measures[mid]
            if len(kept) > left:
                over += len(kept) - left
                dropped += len(kept) - left
                kept = kept[:left]
            left -= len(kept)
            self.measures[mid] = (kept, dropped)
        if over:
            self.cuts.append(("entities in all", over))
        for key, why in (("not_planned", "not-planned-by-harden"), ("if_confirmed", "only-suspected")):
            for i, r in enumerate(_l(doc.get(key))):
                if not isinstance(r, dict) or not isinstance(r.get("mitigation"), str):
                    self.unreadable.append("%s[%d]" % (key, i))
                    continue
                mid = mitigation_id(r["mitigation"])
                if mid is None:
                    self.bad_ids.add(safe_id(r["mitigation"]))
                elif mid not in self.not_planned or why == "not-planned-by-harden":
                    self.not_planned[mid] = why
        if len(self.not_planned) > ITEM_CAP:
            self.cuts.append(("not planned", len(self.not_planned) - ITEM_CAP))
            self.not_planned = {m: self.not_planned[m] for m in sorted(self.not_planned)[:ITEM_CAP]}
        best = {}
        for i, r in enumerate(_l(doc.get("normalize"))):
            if not isinstance(r, dict) or not isinstance(r.get("action"), str) or not isinstance(r.get("target"), str):
                self.unreadable.append("normalize[%d]" % i)
                continue
            target = safe_id(r["target"])
            key = key_part(r["action"]) + "@" + key_part(r["target"])
            due = r.get("due") if valid_date(r.get("due")) else None
            owner = r.get("owner") if isinstance(r.get("owner"), str) and r["owner"] in ROLES else "incident-lead"
            cand = (due or "", owner, due, target)
            if key not in best or cand[:2] < best[key][:2]:
                best[key] = cand
        keys = sorted(best)
        if len(keys) > NORMALIZE_CAP:
            self.cuts.append(("normalize rows", len(keys) - NORMALIZE_CAP))
            keys = keys[:NORMALIZE_CAP]
        self.normalize = [(k, best[k][2], best[k][1], best[k][3]) for k in keys]
        self.normalize_by_key = {row[0]: row for row in self.normalize}

    def rollout(self, m):
        """The after_step of a measure's claim: `verify-rollout@M` where HARDEN's plan has that step, else None."""
        step = "verify-rollout@" + m
        return step if self.harden.given and step in self.harden.raw else None

    def normalize_keys(self):
        return [row[0] for row in self.normalize]

    def doc_of(self, library):
        return self.clear if library == "clear" else self.harden if library == "harden" else None

    def hash_of(self, library):
        d = self.doc_of(library)
        return d.hash if d is not None else None

    def pair(self):
        c, h = self.clear, self.harden
        if not c.given and not h.given:
            return "none"
        if not h.given:
            return "clear-only"
        if not c.given:
            return "harden-only"
        if c.hash_ok and h.hash_ok:
            link = _d(_d(h.doc).get("input")).get("clear_plan_sha256")
            back = _d(_d(c.doc).get("hardening")).get("source_sha256")
            # CLEAR records the SHA-256 of the bytes of the HARDEN file, which only the caller has: the document hash of
            # HARDEN's plan is never what CLEAR's `hardening.source_sha256` is compared with (design 2.7)
            if (isinstance(link, str) and link == c.hash) or (
                    self.harden_bytes is not None and isinstance(back, str) and back == self.harden_bytes):
                return "matched"
        return "not-verified"

    def severity(self):
        sev = "LOW"
        if self.clear.given:
            sev = stricter(sev, severity_of(self.clear.doc))
        return sev


# ---------------------------------------------------------------- the plan, with its graph
class Ctx:
    def __init__(self, plan, clear, harden, index, items, plain, statuses, authenticated, rules_sha256,
                 harden_bytes_sha256=None):
        self.p = plan
        self.items = items if isinstance(items, dict) else {}
        self.plain = plain
        self.statuses = statuses if isinstance(statuses, dict) else None
        self.auth = authenticated if isinstance(authenticated, (set, frozenset, list, tuple, dict)) else frozenset()
        self.rules_sha256 = rules_sha256
        self.index = index
        self.inp = Inputs(clear, harden, index, harden_bytes_sha256)
        self.clear_bad = clear is not None and not isinstance(clear, dict)
        self.harden_bad = harden is not None and not isinstance(harden, dict)
        self.has_context = isinstance(plan.get("context"), dict)
        self.steps = [s for s in _l(plan.get("steps")) if isinstance(s, dict)]
        self.sid = {}
        for s in self.steps:
            if isinstance(s.get("id"), str):
                self.sid.setdefault(s["id"], s)
        self.by_item = {}
        self.by_item_subject = {}
        for s in self.steps:
            self.by_item.setdefault(hk(s.get("item")), []).append(s)
            self.by_item_subject.setdefault((hk(s.get("item")), hk(s.get("subject"))), []).append(s)
        self.decisions = {}
        for dc in _l(plan.get("decisions")):
            if isinstance(dc, dict) and isinstance(dc.get("id"), str):
                self.decisions.setdefault(dc["id"], dc)
        self.nodes = set(self.sid) | set(self.decisions)
        self.preds = {n: set() for n in self.nodes}
        self.succs = {n: set() for n in self.nodes}
        for e in _l(plan.get("edges")):
            if isinstance(e, dict) and isinstance(e.get("from"), str) and isinstance(e.get("to"), str):
                if e["from"] in self.nodes and e["to"] in self.nodes:
                    self.preds[e["to"]].add(e["from"])
                    self.succs[e["from"]].add(e["to"])
        self._anc = {}
        self.claims = [c for c in _l(plan.get("claims")) if isinstance(c, dict)]
        self.claim_by_id = {}
        for c in self.claims:
            if isinstance(c.get("id"), str):
                self.claim_by_id.setdefault(c["id"], c)
        self.min_status = plan.get("min_status") if plan.get("min_status") in STATUSES[2:] else "drafted"

    def anc(self, node):
        node = hk(node)
        if node in self._anc:
            return self._anc[node]
        seen, stack = set(), list(self.preds.get(node, ()))
        while stack:
            x = stack.pop()
            if x in seen:
                continue
            seen.add(x)
            stack.extend(self.preds.get(x, ()))
        self._anc[node] = seen
        return seen

    def entry(self, item):
        """The caller's entry for an item (design 5.1), or an empty one."""
        v = self.items.get(item) if isinstance(item, str) else None
        return v if isinstance(v, dict) else {}

    def item_effect(self, item):
        """The effect of an item: a word the code does not know, and a written item with none, read as destructive."""
        v = self.items.get(item) if isinstance(item, str) else None
        if v is None:
            return "read-only"
        eff = v.get("effect") if isinstance(v, dict) else None
        return eff if isinstance(eff, str) and eff in EFFECTS else "destructive"

    def item_status(self, item):
        if not isinstance(item, str):
            return "skeleton"
        if self.statuses is not None and item in self.statuses:
            return self.statuses[item]
        if item in self.items or item in FIXED_ITEMS:
            return "drafted"
        return "skeleton"

    def claim_of(self, step):
        """The claim of the register that a step names, or None (a claim ID that is no text names none)."""
        cid = step.get("claim")
        return self.claim_by_id.get(cid) if isinstance(cid, str) else None

    def steps_of(self, item):
        return self.by_item.get(hk(item), [])

    def step_after_names(self, claim):
        """The `after_step` of a claim when it names a step of the input of its library, else None."""
        d = self.inp.doc_of(claim.get("library"))
        a = claim.get("after_step")
        if d is not None and d.given and d.names_step(a):
            return a
        return None


# ---------------------------------------------------------------- the checks
class Out:
    def __init__(self):
        self.lines = []
        self.count = {}

    def add(self, n, msg):
        c = self.count.get(n, 0)
        self.count[n] = c + 1
        if c < 12:
            self.lines.append(fin("I%02d %s" % (n, msg)))

    def missing(self, n, msg, target, lacks, waits, listed):
        self.lines.append(Missing(fin("I%02d %s" % (n, msg)), fin(target), fin(lacks), fin(waits), listed))


def _t(v):
    return isinstance(v, str) and _printable_line(v)


def _tn(v):
    return v is None or _t(v)


def _hash(v):
    return isinstance(v, str) and re.fullmatch(HASH, v) is not None


def _hashn(v):
    return v is None or _hash(v)


def _daten(v):
    return v is None or valid_date(v) is not None


def _ints(v):
    return _isint(v)


def _boolx(v):
    return isinstance(v, bool)


def _ltext(v):
    return isinstance(v, list) and all(_t(x) for x in v)


def _lobj(spec, extra=()):
    return lambda v: isinstance(v, list) and all(_obj(spec, extra)(x) for x in v)


def _obj(spec, extra=()):
    def f(v):
        if not isinstance(v, dict):
            return False
        if set(v) - set(spec) - set(extra) or any(k not in v for k in spec):
            return False
        return all(spec[k](v[k]) for k in spec if k in v)
    return f


def _opt(f):
    return lambda v: v is None or f(v)


def _usedval(v):
    return v is None or _t(v) or _isint(v)


INPUT_CLEAR = {"sha256": _hashn, "hash_ok": _boolx, "version": _tn, "record_id": _tn, "record_sha256": _hashn,
               "record_confirmed": lambda v: v is None or isinstance(v, bool), "as_of": _daten, "severity": _t,
               "return_to_hunt": _boolx, "incomplete": _ints, "hardening_sha256": _hashn}
INPUT_HARDEN = {"sha256": _hashn, "hash_ok": _boolx, "version": _tn, "as_of": _daten, "clear_plan_sha256": _hashn,
                "weakest": _tn, "incomplete": _ints}
STEP_SPEC = {
    "id": _t, "item": _tn, "kind": _t, "subject": _tn, "claim": _tn,
    "source": _opt(_obj({"library": _t, "source": _t, "plan_sha256": _hashn})),
    "phase": _t, "wave": _ints, "action_effect": _t, "reversible": _tn, "gate": _t, "approver": _t, "second": _tn,
    "after": _ltext,
    "not_before": _opt(_obj({"library": _t, "step": _tn, "plan_sha256": _hashn})),
    "title": _t, "do": _t, "how": _tn, "proves": _tn, "proves_note": _tn,
    "evidence": _lobj({"id": _t, "what": _t, "required": _boolx,
                       "ref": _opt(_obj({"library": _t, "id": _t, "sections": _ltext}))}),
    "pass": _tn, "fail": _tn, "unknown": _ltext,
    "scope": _obj({"environment": _t, "entities": _ltext, "cut": _ints}),
    "cadence": _opt(_obj({"days": _ints, "why": _t})),
    "due": _daten, "because": _ltext, "status": _tn, "labels_defaulted": _ltext,
    "ref": _opt(_obj({"library": _t, "id": _t, "item_sha256": _hash})),
}
TOP_SPEC = {
    "schema": _t, "library": _t, "version": _t, "sha256": _hash, "as_of": _daten, "min_status": _t,
    "input": _obj({"clear": _opt(_obj(INPUT_CLEAR)), "harden": _opt(_obj(INPUT_HARDEN)), "pair": _t, "severity": _t,
                   "attack_version": _tn}),
    "content_sha256": _hash, "rules_sha256": _hash, "attack_version": _tn,
    "standing": _obj({"weakest": _tn, "counts": lambda v: isinstance(v, dict) and all(
        _t(k) and _isint(x) for k, x in v.items()), "rules": _t, "line": _t}),
    "defaults": _lobj({"what": _t, "used": _usedval, "why": _t, "closes": _t}),
    "incomplete": _lobj({"target": _t, "decision": _t, "lacks": _t, "also": _ltext}),
    "claims": _lobj({"id": _t, "source": _t, "library": _t, "target": _t, "text": _t, "after_step": _tn, "kind": _tn,
                     "steps": _ltext, "not_assessed": _tn}),
    "steps": lambda v: isinstance(v, list),
    "not_assessed": _lobj({"claim": _tn, "subject": _t, "why": _t, "nearest": _ltext}),
    "period": _opt(_obj({"days": _ints, "days_source": _t, "not_before": _daten, "ends_when": _t, "watched": _ltext,
                         "also_watch": _ltext, "exit": _ltext, "close": _tn})),
    "decisions": _lobj({"id": _t, "question": _t, "decider": _t,
                        "options": _lobj({"answer": _t, "means": _t, "unblocks": _ltext}),
                        "informed_by": _ltext, "default": _t, "blocks": _ltext}),
    "edges": _lobj({"from": _t, "to": _t, "kind": _t, "rule": _tn, "why": _t}),
    "stop": _lobj({"when": _t, "halts": _t, "then": _t}),
    "handover": _obj({"clear": _opt(_obj({"plan_sha256": _hashn, "close": _tn, "exit": _ltext, "not_before": _daten,
                                          "steps": _ints})),
                      "harden": _lobj({"mitigation": _t, "step": _t, "after_step": _tn,
                                       "ref": _obj({"library": _t, "id": _t, "item_sha256": _hash})}),
                      "hunt": _lobj({"technique": _t, "step": _t, "why": _t}),
                      "lessons": _obj({"schema": _t, "phase": _t, "says": _t})}),
}
CONTEXT_SPEC = {"pack_sha256": _hashn, "fit": _t, "used": _ltext, "defaults": _ltext, "refused": _ltext,
                "unused": _ltext, "notes": _ltext}
CONTEXT_STEP_KEYS = ("window", "approver_holder")
STEP_LAX = ("item", "subject", "claim", "source", "proves", "proves_note", "pass", "fail", "status", "ref", "title",
            "do", "reversible")


def _walk(v, path, out, found):
    """Floats, non-text keys and texts that are not one printable line within the cap, anywhere."""
    if isinstance(v, float):
        found.setdefault("float", path)
    elif isinstance(v, str):
        if not _printable_line(v):
            found.setdefault("text", path)
    elif isinstance(v, dict):
        for k, x in v.items():
            if not isinstance(k, str):
                found.setdefault("key", path)
                continue
            if not _printable_line(k):
                found.setdefault("keytext", path)
            _walk(x, path + "/" + k, out, found)
    elif isinstance(v, (list, tuple)):
        for x in v:
            _walk(x, path + "/#", out, found)
    elif v is None or isinstance(v, (bool, int)):
        pass
    else:
        found.setdefault("type", path)


def _shape_path(path):
    return "".join(seg if seg == "/#" or not re.fullmatch(r"/[0-9]+", seg) else "/#" for seg in re.findall(r"/[^/]*", path))


def check_01(x, out):
    p = x.p
    top = dict(TOP_SPEC)
    allowed_extra = ("context",) if x.has_context else ()
    for k in sorted(set(p) - set(top) - set(allowed_extra)):
        out.add(1, "unknown key %s at the top" % sh(k))
    for k in top:
        if k not in p:
            out.add(1, "key %s is missing at the top" % k)
        elif not top[k](p[k]):
            out.add(1, "value of %s has the wrong type, is not one printable line, or has a key too many" % k)
    if p.get("schema") != "assess-plan/1":
        out.add(1, "schema is not assess-plan/1")
    if p.get("library") != TOKEN:
        out.add(1, "library is not assess")
    if x.has_context:
        if not _obj(CONTEXT_SPEC)(p["context"]):
            out.add(1, "context block has the wrong shape")
    elif "context" in p:
        out.add(1, "context is not an object")
    # steps
    seen = set()
    for i, s in enumerate(_l(p.get("steps"))):
        if not isinstance(s, dict):
            out.add(1, "step %d is not an object" % i)
            continue
        conclude = s.get("kind") == "conclude"
        extra = CONTEXT_STEP_KEYS if x.has_context else ()
        for k in sorted(set(s) - set(STEP_SPEC) - set(extra), key=str):
            out.add(1, "step %d has an unknown key %s" % (i, sh(k)))
        for k, f in STEP_SPEC.items():
            if k not in s:
                out.add(1, "step %d lacks key %s" % (i, k))
            elif not f(s[k]):
                out.add(1, "step %d key %s has the wrong type or text" % (i, k))
        for k in extra:
            if k in s and not _tn(s[k]):
                out.add(1, "step %d key %s has the wrong type" % (i, k))
        if isinstance(s.get("id"), str):
            if s["id"] in seen:
                out.add(1, "step ID %s is not unique" % nid(s["id"]))
            seen.add(s["id"])
        if not conclude:
            for k in ("item", "subject", "claim", "source", "proves", "pass", "fail", "status", "ref"):
                if s.get(k) is None and k in s:
                    out.add(1, "step %d key %s is null on a check" % (i, k))
    for dc in _l(p.get("decisions")):
        if isinstance(dc, dict) and isinstance(dc.get("id"), str):
            if dc["id"] in seen:
                out.add(1, "decision ID %s is not unique" % nid(dc["id"]))
            seen.add(dc["id"])
    for key in ("claims",):
        ids = [c.get("id") for c in _l(p.get(key)) if isinstance(c, dict)]
        if len(ids) != len(set(map(str, ids))):
            out.add(1, "claim IDs are not unique")
    found = {}
    _walk(p, "", out, found)
    for what, path in sorted(found.items()):
        out.add(1, "a %s that is not allowed is at %s" % (what, sh(_shape_path(path))))


def check_02(x, out):
    got = x.p.get("sha256")
    want = doc_hash(x.p)
    if want is None:
        out.add(2, "the plan has no UTF-8 form")
    elif got != want:
        out.add(2, "sha256 is not the hash of the plan without it")


def _toposort(x):
    indeg = {n: len(x.preds[n]) for n in x.nodes}
    ready = [n for n, c in indeg.items() if c == 0]
    order = []
    while ready:
        n = ready.pop()
        order.append(n)
        for m in x.succs[n]:
            indeg[m] -= 1
            if indeg[m] == 0:
                ready.append(m)
    return order if len(order) == len(x.nodes) else None


def check_03(x, out):
    p = x.p
    edges = [e for e in _l(p.get("edges")) if isinstance(e, dict)]
    for e in edges:
        for end in ("from", "to"):
            if hk(e.get(end)) not in x.nodes:
                out.add(3, "an edge has %s that is no step or decision: %s" % (end, nid(e.get(end))))
    for dc in x.decisions.values():
        for key in ("blocks", "informed_by"):
            for r in _l(dc.get(key)):
                if hk(r) not in x.nodes:
                    out.add(3, "a decision names %s that does not exist (%s)" % (key, nid(r)))
        for o in _l(dc.get("options")):
            for r in _l(_d(o).get("unblocks")):
                if hk(r) not in x.nodes:
                    out.add(3, "an option unblocks a node that does not exist (%s)" % nid(r))
    for sid, s in x.sid.items():
        after = _l(s.get("after"))
        if set(map(hk, after)) != x.preds[sid] or len(after) != len(set(map(str, after))):
            out.add(3, "after[] of %s and the edges say different things" % nid(sid))
    order = _toposort(x)
    if order is None:
        out.add(3, "the graph has a cycle")
        return
    wave = {}
    for n in order:
        wave[n] = 1 + max((wave[q] for q in x.preds[n]), default=-1)
    for sid, s in x.sid.items():
        if s.get("wave") != wave.get(sid):
            out.add(3, "wave of %s is not the length of the longest chain before it" % nid(sid))


def check_04(x, out):
    p = x.p
    if x.min_status != p.get("min_status"):
        out.add(4, "min_status is not a status word from drafted up")
    st = _d(p.get("standing"))
    for k in ("rules", "weakest"):
        if st.get(k) not in STATUSES and not (k == "weakest" and st.get(k) is None):
            out.add(4, "standing %s is not a status word (%s)" % (k, sh(st.get(k))))
    for s in x.steps:
        sid = nid(s.get("id"))
        for key, words in (("action_effect", EFFECTS), ("gate", GATES), ("phase", PHASES), ("kind", KINDS + ("conclude",)),
                           ("approver", ROLES)):
            if s.get(key) not in words:
                out.add(4, "%s of %s is not a known word (%s)" % (key, sid, sh(s.get(key))))
        if s.get("proves") is not None and s["proves"] not in PROVES:
            out.add(4, "proves of %s is not a known word" % sid)
        if s.get("status") is not None and s["status"] not in STATUSES:
            out.add(4, "status of %s is not a status word" % sid)
        if s.get("second") is not None and s["second"] not in ROLES:
            out.add(4, "second of %s is not a role" % sid)
        if s.get("reversible") is not None and s["reversible"] not in REVERSIBLE:
            out.add(4, "reversible of %s is not a known word" % sid)
        if s.get("action_effect") in EFFECTS and s["action_effect"] != "read-only" and s.get("reversible") is None:
            out.add(4, "%s changes a system and has no reversible word" % sid)
        sc = _d(s.get("scope"))
        if sc.get("environment") not in ENVIRONMENTS:
            out.add(4, "scope.environment of %s is not a known word" % sid)
        for ev in _l(s.get("evidence")):
            if _d(ev).get("id") not in EVIDENCE:
                out.add(4, "an evidence word of %s is unknown (%s)" % (sid, sh(_d(ev).get("id"))))
    for dc in x.decisions.values():
        if dc.get("decider") not in ROLES:
            out.add(4, "decider of %s is not a role" % nid(dc.get("id")))
    for e in _l(x.p.get("edges")):
        e = _d(e)
        if e.get("kind") not in EDGE_KINDS:
            out.add(4, "an edge kind is unknown")
        rule, why = e.get("rule"), e.get("why")
        if not isinstance(rule, str) or not re.fullmatch(RULE_ID, rule) or not isinstance(why, str) \
                or not why.startswith(rule + " "):
            out.add(4, "an edge has no rule of A01 to A28 or a reason that begins with it")
    for s in x.steps:
        if not all(isinstance(r, str) and re.fullmatch(RULE_ID, r) for r in _l(s.get("because"))):
            out.add(4, "because[] of %s holds a word that is no rule of A01 to A28" % nid(s.get("id")))
    for c in x.claims:
        if c.get("source") not in SOURCES:
            out.add(4, "a claim source is unknown (%s)" % sh(c.get("source")))
        if c.get("library") not in ("clear", "harden"):
            out.add(4, "a claim library is unknown")
    for r in _l(p.get("not_assessed")):
        if _d(r).get("why") not in WHY:
            out.add(4, "a not_assessed why is unknown (%s)" % sh(_d(r).get("why")))


def check_05(x, out):
    di = x.decisions.get("decision:input")
    if di is None:
        out.add(5, "decision:input does not exist")
        return
    if di.get("default") != STOP:
        out.add(5, "decision:input is not defaulted to do not proceed")
    if di.get("decider") != "incident-lead":
        out.add(5, "decision:input is not decided by the incident lead")
    for n in sorted(x.nodes - {"decision:input"}):
        if "decision:input" not in x.anc(n):
            out.add(5, "decision:input is not before %s" % nid(n))


def check_06(x, out):
    inp = x.inp
    p = x.p
    if x.clear_bad or x.harden_bad:
        out.add(6, "an input is not an object")
    if not inp.clear.given and any(c.get("library") == "clear" for c in x.claims):
        out.add(6, "the plan names a CLEAR input and none is given")
    if not inp.harden.given and any(c.get("library") == "harden" for c in x.claims):
        out.add(6, "the plan names a HARDEN input and none is given")
    inpdoc = _d(p.get("input"))
    if not inp.clear.given and inpdoc.get("clear") is not None:
        out.add(6, "the plan names a CLEAR input and none is given")
    if not inp.harden.given and inpdoc.get("harden") is not None:
        out.add(6, "the plan names a HARDEN input and none is given")
    lib_of = {"clear:": "clear", "harden:": "harden"}
    for c in x.claims:
        src = c.get("source")
        if isinstance(src, str) and src in SOURCES and c.get("library") != lib_of[src[:src.index(":") + 1]]:
            out.add(6, "a claim names the wrong library for its source")
        if all(isinstance(c.get(k), str) for k in ("source", "target", "text")) and (c.get("after_step") is None or
                                                                                    isinstance(c["after_step"], str)):
            # a claim of CLEAR's own words also holds the hash of its full text: its ID is matched against the input's
            if c["source"] not in KEYED_SOURCES and c.get("id") != claim_id(c["source"], c["target"], c["text"],
                                                                           c.get("after_step")):
                out.add(6, "the ID of a claim is not the hash of its content")
    pairs_by_source = {}
    for c in x.claims:
        pairs_by_source.setdefault(hk(c.get("source")), []).append(c)
    # clear:claims, item for item; under a cap the register is the first CLAIMS_CAP and nothing else
    _match_by_id(out, pairs_by_source.get("clear:claims", []),
                 {e["id"]: (e["target"], e["text"], e["after"]) for e in inp.claims}, "clear:claims",
                 inp.alias)
    # the other sources: the target, the fixed text and the pinned after_step of each (design 2.5)
    wanted, optional = {}, {}
    for t in inp.undetected:
        wanted.setdefault((t, None), []).append(claim_text("clear:undetected", t))
    for t in inp.unknown_ids:
        if technique_id(t) is not None:
            optional.setdefault((t, None), []).append(claim_text("clear:undetected", t))
    _match_source(out, pairs_by_source.get("clear:undetected", []), wanted, optional, "clear:undetected")
    _match_by_id(out, pairs_by_source.get("clear:exit", []),
                 {cid: ("plan", inp.exit_rows[cid], None) for cid in inp.exit_ids}, "clear:exit",
                 inp.alias)
    wanted = {}
    for w in inp.watched:
        wanted.setdefault((w, None), []).append(claim_text("clear:watched", w))
    _match_source(out, pairs_by_source.get("clear:watched", []), wanted, {}, "clear:watched")
    wanted, optional = {}, {}
    for m in inp.measures:
        wanted.setdefault((m, inp.rollout(m)), []).append(claim_text("harden:assess", m))
    for m in inp.unknown_ids:
        if mitigation_id(m) is not None:
            optional.setdefault((m, inp.rollout(m)), []).append(claim_text("harden:assess", m))
    _match_source(out, pairs_by_source.get("harden:assess", []), wanted, optional, "harden:assess")
    wanted = {}
    for key in inp.normalize_keys():
        wanted.setdefault((key, None), []).append(claim_text("harden:normalize", key))
    _match_source(out, pairs_by_source.get("harden:normalize", []), wanted, {}, "harden:normalize")
    wanted = {}
    for m, why in inp.not_planned.items():
        wanted.setdefault((m, None), []).append(claim_text("harden:not-planned", m, why))
    _match_source(out, pairs_by_source.get("harden:not-planned", []), wanted, {}, "harden:not-planned")


def claim_text(source, target, why=None):
    """The fixed text of a claim a planner makes (design 2.5)."""
    for src, text in CLAIM_TEXTS:
        if src == source:
            return text.replace("<target>", target).replace("<why>", why or "")
    return ""


KEYED_SOURCES = ("clear:claims", "clear:exit")


def _match_by_id(out, rows, wanted, label, alias):
    """The register's rows of a source of CLEAR's own words against the input's: each by the ID that holds the hash of
    its full text, with the target, text and after_step the input gives (a withheld or cut text is not another's)."""
    left = dict(wanted)
    for c in rows:
        cid = hk(c.get("id"))
        canon, vtext = alias.get(cid, (cid, None))
        if canon in left and (left[canon][0], left[canon][1] if vtext is None else vtext, left[canon][2]) == (
                hk(c.get("target")), hk(c.get("text")), hk(c.get("after_step"))):
            del left[canon]
        else:
            out.add(6, "the register holds a %s claim that the input does not give (target %s)" % (label, sh(c.get("target"))))
    for cid in sorted(left):
        out.add(6, "a %s claim of the input is not in the register (target %s)" % (label, sh(left[cid][0])))


def _match_source(out, rows, wanted, optional, label):
    """Compare the register's rows of one source with the expected (target, after_step) -> texts, as multisets."""
    stray = []
    for c in rows:
        key = (hk(c.get("target")), hk(c.get("after_step")))
        text = hk(c.get("text"))
        for pool in (wanted, optional):
            texts = pool.get(key)
            if texts and text in texts:
                texts.remove(text)
                break
        else:
            stray.append(c)
    for c in stray:       # a fixed sentence only: a placeholder in its place is no claim the input gives
        out.add(6, "the register holds a %s claim that the input does not give (target %s)" % (label, sh(c.get("target"))))
    for (tgt, _), texts in wanted.items():
        for _ in texts:
            out.add(6, "a %s claim of the input is not in the register (target %s)" % (label, sh(tgt)))


def _expected_for(x, claim):
    """The (item, subject) pairs the table of 2.5 gives for a claim of the register, or [] and a why word."""
    inp = x.inp
    src, tgt = claim.get("source"), claim.get("target")
    tgt = tgt if isinstance(tgt, str) else "\x00"
    if src == "clear:claims":
        e = inp.claim_by_id.get(hk(claim.get("id")))
        if e is None:
            return None
        return [(it, tgt) for it in e["items"]]
    if src == "clear:undetected":
        return [("detect:" + tgt, "plan")]
    if src == "clear:exit":
        return [("sustain:exit", "plan")]
    if src == "clear:watched":
        return [("sustain:watch", tgt)]
    if src == "harden:assess":
        return [("state:" + tgt, "plan")]
    if src == "harden:normalize":
        return [("sustain:temporary", tgt)] if tgt in inp.normalize_by_key else None
    return []


def _expected_why(x, claim, exp):
    """The `not_assessed` word of a claim of the register: the reason the input gives for its having no check, or None."""
    inp, src = x.inp, claim.get("source")
    tgt = hk(claim.get("target"))
    if src == "harden:not-planned":
        return inp.not_planned.get(tgt)
    if src in ("clear:undetected", "harden:assess") and tgt in inp.unknown_ids:
        return "unknown-id"
    if exp and any(x.item_effect(item) != "read-only" for item, _ in exp):
        return "changes-a-system"
    return None


def check_07(x, out):
    p = x.p
    inp = x.inp
    by_claim = {}
    for s in x.steps:
        if s.get("kind") == "conclude":
            continue
        c = s.get("claim")
        if not isinstance(c, str) or c not in x.claim_by_id:
            out.add(7, "step %s names no claim of the register" % nid(s.get("id")))
            continue
        by_claim.setdefault(c, []).append(s)
        item = s.get("item")
        known = isinstance(item, str) and (item in FIXED_ITEMS or item in x.items or bool(
            re.fullmatch(ITEM_STATE_M, item) or re.fullmatch(ITEM_DETECT, item)))
        if not known:
            out.add(7, "step %s has an item that is not known (%s)" % (nid(s.get("id")), sh(item)))
            continue
        if isinstance(item, str) and ":" in item and s.get("kind") != item.split(":")[0]:
            out.add(7, "kind of %s is not its item's kind" % nid(s.get("id")))
        sid, sub = s.get("id"), s.get("subject")
        if isinstance(sid, str) and isinstance(sub, str):
            base = "%s@%s" % (item, sub)
            if sid != base and not (sid.startswith(base + "/") and re.fullmatch(CLAIM_ID, sid[len(base) + 1:])):
                out.add(7, "ID of %s is not item@subject" % nid(sid))
    na_by_claim = {}
    for r in _l(p.get("not_assessed")):
        if isinstance(r, dict) and r.get("claim") is not None:
            na_by_claim.setdefault(hk(r["claim"]), []).append(r)
    for c in x.claims:
        cid = hk(c.get("id"))
        steps = by_claim.get(cid, [])
        exp = _expected_for(x, c)
        why = c.get("not_assessed")
        rows = na_by_claim.get(cid, [])
        if sorted(_l(c.get("steps")), key=str) != sorted(s.get("id") for s in steps if isinstance(s.get("id"), str)):
            out.add(7, "steps[] of claim %s is not the steps that name it" % sh(cid))
        if why is not None and not any(r.get("why") == why for r in rows):
            out.add(7, "claim %s says it is not assessed and no row says why" % sh(cid))
        if why != _expected_why(x, c, exp):
            out.add(7, "claim %s says %s for not_assessed and the input gives another reason" % (sh(cid), sh(why)))
        if c.get("source") == "harden:not-planned":
            if steps or (not rows and why is None):
                out.add(7, "a claim of a mitigation HARDEN did not plan has a step or no row")
            continue
        if exp is None:
            if steps:
                out.add(7, "claim %s is not one the input gives and a step names it" % sh(cid))
            elif not rows:
                out.add(7, "claim %s has no step and no not_assessed row" % sh(cid))
            continue
        if not exp:
            continue
        if c.get("source") in ("clear:undetected", "harden:assess") and hk(c.get("target")) in inp.unknown_ids:
            if steps:
                out.add(7, "a claim of an ID the skeleton does not have has a step (%s)" % sh(cid))
            continue
        for item, subject in exp:
            eff = x.item_effect(item)
            ss = [s for s in steps if s.get("item") == item]
            if eff != "read-only":
                if ss or not any(r.get("why") == "changes-a-system" for r in rows):
                    out.add(9, "an item that changes a system has a step or no changes-a-system row (%s)" % sh(item))
                continue
            if len(ss) != 1:
                out.add(7, "claim %s has %d steps for its item %s, not one" % (sh(cid), len(ss), sh(item)))
            elif ss[0].get("subject") != subject:
                out.add(7, "subject of the step for claim %s is not the claim's" % sh(cid))
        wanted = {it for it, _ in exp}
        for s in steps:
            if hk(s.get("item")) not in wanted:
                out.add(7, "the item of step %s is not the one the table gives for its claim" % nid(s.get("id")))
    # a restore word needs both steps: the expectation above lists restore:claim among the items


def _expected_entities(x, claim):
    src, tgt = claim.get("source"), hk(claim.get("target"))
    if src == "clear:claims" or src == "clear:watched":
        return [tgt], 0
    if src == "harden:assess":
        m = x.inp.measures.get(tgt)
        return (list(m[0]), m[1]) if m else None
    if src == "harden:normalize":
        row = x.inp.normalize_by_key.get(tgt)
        return ([row[3]], 0) if row else None
    if src == "clear:undetected" or src == "clear:exit":
        return [], 0
    return None


def check_08(x, out):
    total = 0
    for s in x.steps:
        if s.get("kind") == "conclude":
            continue
        sid = nid(s.get("id"))
        c = x.claim_of(s)
        if c is None:
            continue
        src = _d(s.get("source"))
        d = x.inp.doc_of(c.get("library"))
        want_hash = d.hash if d is not None else None
        if src.get("library") != c.get("library") or src.get("source") != c.get("source") \
                or src.get("plan_sha256") != want_hash:
            out.add(8, "source of %s is not its claim's" % sid)
        sc = _d(s.get("scope"))
        ents = sc.get("entities")
        exp = _expected_entities(x, c)
        if exp is not None and isinstance(ents, list):
            if ents != exp[0]:
                out.add(8, "scope.entities of %s is not what the input gives" % sid)
            if sc.get("cut") != exp[1]:
                out.add(8, "scope.cut of %s is not the cut the input gives" % sid)
        if isinstance(ents, list):
            if c.get("source") == "harden:assess":
                total += len(ents)
            if len(ents) > ENTITY_CAP:
                out.add(8, "scope.entities of %s is past the cap" % sid)
        evs = _l(s.get("evidence"))
        ids = [_d(e).get("id") for e in evs]
        if len(ids) != len(set(map(str, ids))):
            out.add(8, "evidence of %s names a word twice" % sid)
        need = req_words(str(s.get("item")))
        need |= {w for w in _l(x.entry(s.get("item")).get("evidence_required")) if isinstance(w, str)}
        for w in sorted(need):
            hit = [e for e in evs if _d(e).get("id") == w]
            if not hit:
                out.add(8, "%s lacks the evidence word %s" % (sid, w))
            elif _d(hit[0]).get("required") is not True:
                out.add(8, "evidence %s of %s is not required" % (w, sid))
        if not any(_d(e).get("required") is True for e in evs):
            out.add(8, "%s has no required evidence" % sid)
        item = s.get("item")
        if isinstance(item, str) and re.fullmatch(ITEM_DETECT, item) and item not in x.items:
            for e in evs:
                if _d(e).get("id") == "telemetry":
                    want = {"library": "hunt", "id": item[len("detect:"):], "sections": ["evidence"]}
                    if e.get("ref") != want:
                        out.add(8, "the telemetry of %s does not carry the HUNT reference" % sid)
    if total > TOTAL_ENTITY_CAP:
        out.add(8, "the scopes hold more entities than the total cap")
    _check_labels(x, out)


def _role(v):
    return v if isinstance(v, str) and v in ROLES else "incident-lead"


def expected_approver(x, claim):
    """The approver design 3.4 gives for a check of a claim."""
    inp, src = x.inp, claim.get("source")
    if src == "clear:claims":
        after = x.step_after_names(claim)
        return _role(_d(inp.clear.steps.get(after)).get("approver")) if after else "incident-lead"
    if src == "harden:assess":
        step = "verify-rollout@" + str(claim.get("target"))
        return _role(_d(inp.harden.by_raw.get(step)).get("approver")) if inp.harden.given else "incident-lead"
    if src == "harden:normalize":
        row = inp.normalize_by_key.get(hk(claim.get("target")))
        return row[2] if row else "incident-lead"
    return "incident-lead"


def _check_labels(x, out):
    """Approver, phase, environment, reference and the item's own words, for every check; the hand-back step."""
    for s in x.steps:
        sid = nid(s.get("id"))
        if s.get("kind") == "conclude":
            if s.get("item") is not None or s.get("claim") is not None or s.get("subject") != "plan" \
                    or s.get("source") is not None or s.get("ref") is not None or s.get("evidence") != [] \
                    or s.get("scope") != {"environment": "as-agreed", "entities": [], "cut": 0} \
                    or s.get("approver") != "incident-lead" or s.get("unknown") != [] or s.get("proves") is not None \
                    or s.get("pass") is not None or s.get("fail") is not None or s.get("cadence") is not None \
                    or s.get("due") is not None or s.get("status") is not None or s.get("second") is not None \
                    or s.get("proves_note") is not None or s.get("how") is not None or s.get("reversible") is not None \
                    or s.get("labels_defaulted") != [] or s.get("after") is None or s.get("action_effect") != "read-only":
                out.add(8, "the hand-back step is not the fixed one of 5.4")
            continue
        c = x.claim_of(s)
        if c is not None and s.get("approver") != expected_approver(x, c):
            out.add(8, "approver of %s is not the one 3.4 gives" % sid)
        if s.get("phase") != s.get("kind"):
            out.add(8, "phase of %s is not its kind" % sid)
        if s.get("action_effect") == "read-only":
            if _d(s.get("scope")).get("environment") != "as-agreed":
                out.add(8, "%s reads and its scope is not as-agreed" % sid)
            if s.get("second") is not None or s.get("reversible") is not None:
                out.add(8, "%s reads and has a second person or a reversible word" % sid)
        item = s.get("item")
        ref = s.get("ref")
        want = x.entry(item)
        if not isinstance(ref, dict) or ref.get("library") != "assess" or ref.get("id") != item:
            out.add(8, "ref of %s is not the item's reference" % sid)
        elif "sha256" in want and ref.get("item_sha256") != want["sha256"]:
            out.add(8, "ref.item_sha256 of %s is not the library's hash of its item" % sid)
        for key in ("title", "do", "pass", "fail"):
            if key in want and s.get(key) != want[key]:
                out.add(8, "%s of %s is not the item's own text" % (key, sid))
        whats = want.get("evidence")
        if isinstance(whats, dict):
            for e in _l(s.get("evidence")):
                e = _d(e)
                if e.get("id") in whats and e.get("what") != whats[e["id"]]:
                    out.add(8, "the what of evidence %s of %s is not the item's own text" % (sh(e.get("id")), sid))


def check_09(x, out):
    for s in x.steps:
        if s.get("kind") == "conclude":
            continue
        sid = nid(s.get("id"))
        eff, gate = s.get("action_effect"), s.get("gate")
        if x.item_effect(s.get("item")) != "read-only":
            out.add(9, "%s is a step of an item that changes a system" % sid)
        if eff == "read-only":
            if gate != "none":
                out.add(9, "%s reads and its gate is not none" % sid)
            continue
        if gate != "two-person":
            out.add(9, "%s is not read-only and its gate is not two-person" % sid)
        dec = "decision:scope:%s" % s.get("id")
        if dec not in x.decisions or dec not in x.anc(s.get("id")) or x.decisions[dec].get("default") != STOP:
            out.add(9, "%s is not read-only and has no decision:scope before it" % sid)
        if s.get("second") is None or s.get("second") == s.get("approver"):
            out.add(9, "%s is not read-only and has no second person" % sid)
        if _d(s.get("scope")).get("environment") != "lab":
            out.add(9, "%s is not read-only and its scope is not a lab" % sid)
    for s in x.steps:
        if s.get("kind") == "conclude":
            if s.get("action_effect") != "read-only" or s.get("gate") != "none":
                out.add(9, "the hand-back step is not read-only with gate none")


def _doc_for(x, claim):
    return x.inp.doc_of(claim.get("library"))


def check_10(x, out):
    for s in x.steps:
        if s.get("kind") == "conclude":
            if s.get("not_before") is not None:
                out.add(10, "the hand-back step has a not_before")
            continue
        c = x.claim_of(s)
        if c is None:
            continue
        sid = nid(s.get("id"))
        d = _doc_for(x, c)
        step = x.step_after_names(c)
        item = s.get("item")
        if isinstance(item, str) and re.fullmatch(ITEM_STATE_M, item) and d is not None and d.given and \
                ("verify-rollout@" + item[len("state:"):]) in d.raw:
            step = "verify-rollout@" + item[len("state:"):]
        want = {"library": c.get("library"), "step": step, "plan_sha256": d.hash if d is not None else None}
        if s.get("not_before") != want:
            out.add(10, "not_before of %s is not what its claim's after_step gives" % sid)
        prior = [e for e in _l(s.get("evidence")) if _d(e).get("id") == "prior-step"]
        if s.get("not_before") is not None and not any(_d(e).get("required") is True for e in prior):
            out.add(10, "%s has a not_before and does not require prior-step" % sid)
        if s.get("not_before") is None and any(_d(e).get("required") is True for e in prior):
            out.add(10, "%s requires prior-step with no not_before" % sid)


def _own_texts(x):
    """ASSESS's own texts (do, title, questions, options, proves_note), as (label, text, is_detect_step)."""
    for s in x.steps:
        for k in ("do", "title", "proves_note"):
            if isinstance(s.get(k), str):
                yield nid(s.get("id")), k, s[k], str(s.get("item", "")).startswith("detect:")
    for dc in x.decisions.values():
        if isinstance(dc.get("question"), str):
            yield nid(dc.get("id")), "question", dc["question"], False
        for o in _l(dc.get("options")):
            for k in ("answer", "means"):
                if isinstance(_d(o).get(k), str):
                    yield nid(dc.get("id")), "option " + k, o[k], False


def check_11(x, out):
    for s in x.steps:
        if s.get("kind") == "conclude":
            continue
        sid = nid(s.get("id"))
        item = s.get("item")
        entry = x.entry(item)
        want = entry["proves"] if "proves" in entry else "in-place"
        if s.get("proves") != want:
            out.add(11, "proves of %s is not its item's" % sid)
        if s.get("proves") == "in-place" and s.get("proves_note") != IN_PLACE:
            out.add(11, "%s is in-place and does not hold the in-place sentence" % sid)
        if isinstance(item, str) and item.startswith("detect:") and s.get("proves") != "in-place":
            out.add(11, "a detect check %s does not say in-place" % sid)
    for label, k, text, detect in _own_texts(x):
        if detect and _any(DETECT_OVERCLAIM, fold(text)):
            out.add(11, "%s says more than coverage in %s" % (label, k))


def check_12(x, out):
    inp = x.inp
    if not inp.clear.given:
        return
    planned = {}
    for s in x.steps:
        if isinstance(s.get("item"), str) and re.fullmatch(ITEM_DETECT, s["item"]):
            planned[s["item"][len("detect:"):]] = True
    for t in inp.undetected:
        if t not in planned:
            out.add(12, "an undetected technique has no detect step (%s)" % sh(t))
    for t in planned:
        if t not in inp.undetected:
            out.add(12, "a detect step is for a technique the input does not give or the skeleton does not have (%s)" % sh(t))
    stated = [r for r in _l(x.p.get("defaults")) if _d(r).get("what") == "undetected-not-stated"]
    if True:
        if not inp.undetected_stated and not stated:
            out.add(12, "undetected is not a list and the default undetected-not-stated is not listed")
        if inp.undetected_stated and stated:
            out.add(12, "undetected-not-stated is listed and the input states undetected")


def check_13(x, out):
    inp = x.inp
    if not inp.harden.given:
        return
    h = inp.harden
    na = {(hk(_d(r).get("subject")), w if isinstance(w := _d(r).get("why"), str) else None)
          for r in _l(x.p.get("not_assessed"))}
    held = set()
    for mm in _l(_d(h.doc).get("measures")):
        mid = mitigation_id(_d(mm).get("mitigation"))
        if mid:
            held.add(mid)
    for m in inp.measures:
        ss = x.steps_of("state:" + m)
        if not ss:
            out.add(13, "a measure has no state step (%s)" % sh(m))
            continue
        for s in ss:
            if not str(s.get("id")).startswith("state:%s@plan" % m) and s.get("subject") != "plan":
                out.add(13, "a measure check is not on the plan (%s)" % sh(m))
    for m, why in inp.not_planned.items():
        if m in inp.measures:
            continue
        if x.steps_of("state:" + m):
            out.add(13, "a mitigation HARDEN did not plan has a step (%s)" % sh(m))
        if (m, why) not in na:
            out.add(13, "a mitigation HARDEN did not plan is not in not_assessed with %s (%s)" % (why, sh(m)))


def check_14(x, out):
    inp = x.inp
    if not inp.harden.given:
        return
    by_subject = {}
    for s in x.steps:
        if s.get("item") == "sustain:temporary":
            by_subject.setdefault(hk(s.get("subject")), []).append(s)
    for key, due, owner, _ in inp.normalize:
        ss = by_subject.get(key, [])
        if len(ss) != 1:
            out.add(14, "a temporary measure has %d steps, not one (%s)" % (len(ss), sh(key)))
            continue
        s = ss[0]
        if s.get("due") != due or s.get("approver") != owner:
            out.add(14, "the due date or the approver of a temporary measure is not the row's (%s)" % sh(key))
        c = x.claim_of(s)
        if c is None or c.get("source") != "harden:normalize" or c.get("target") != key:
            out.add(14, "the temporary-measure step of %s is not behind its own claim" % sh(key))
    for subject, ss in by_subject.items():
        if subject not in inp.normalize_by_key:
            out.add(14, "a temporary-measure step is for no row of the input")


def _period_end(x, per):
    """(the latest usable date, the period's end): the end is `None` with no usable date and where the sum would pass the
    year 2999 (design 1.3: a `date-out-of-range` default, never an error)."""
    c_asof = x.inp.clear.doc.get("as_of") if x.inp.clear.given else None
    dates = [d for d in (x.p.get("as_of"), c_asof) if valid_date(d)]
    best = max(dates) if dates else None
    days = _d(per).get("days")
    return best, (add_days(best, days if _isint(days) else x.inp.days) if best else None)


def check_15(x, out):
    inp = x.inp
    per = x.p.get("period")
    if not inp.period:
        if per is not None:
            out.add(15, "the plan has a period and the input has no monitor")
        if "decision:close" in x.decisions:
            out.add(15, "the plan has decision:close and the input has no monitor")
        if any(s.get("item") == "sustain:exit" for s in x.steps):
            out.add(15, "the plan has an exit step and the input has no monitor")
        return
    if not isinstance(per, dict):
        out.add(15, "the input has a monitoring period and the plan has none")
        return
    days = per.get("days")
    if x.has_context:
        if not _isint(days) or days < inp.days:
            out.add(15, "period.days is shorter than the input's")
    elif days != inp.days:
        out.add(15, "period.days is not what the input gives (%s, want %s)" % (sh(days), inp.days))
    if per.get("ends_when") != ENDS_WHEN:
        out.add(15, "period.ends_when is not the fixed sentence")
    best, want = _period_end(x, per)
    if per.get("not_before") != want:
        out.add(15, "period.not_before is not the latest usable date plus the days")
    pw, pa = list(map(hk, _l(per.get("watched")))), list(map(hk, _l(per.get("also_watch"))))
    if len(pw) != len(set(pw)) or len(pa) != len(set(pa)) or set(pw) != inp.watched_main or set(pa) != inp.watched_also \
            or pw != sorted(pw, key=str) or pa != sorted(pa, key=str):
        out.add(15, "period.watched and also_watch are not the kept entities of their own lists of the input")
    ex = sorted(s["id"] for s in x.steps if s.get("item") == "sustain:exit" and isinstance(s.get("id"), str))
    if sorted(_l(per.get("exit")), key=str) != ex:
        out.add(15, "period.exit is not the exit steps")
    if per.get("close") != "decision:close":
        out.add(15, "period.close is not decision:close")
    if "decision:close" not in x.decisions:
        out.add(15, "the monitoring period has no decision:close")


def check_16(x, out):
    inp = x.inp
    watched = set(inp.watched)
    for w in inp.watched:
        ss = x.by_item_subject.get(("sustain:watch", w), [])
        if len(ss) != 1:
            out.add(16, "an entity watched has %d watch steps (%s)" % (len(ss), sh(w)))
    for s in x.steps_of("sustain:watch"):
        if hk(s.get("subject")) not in watched:
            out.add(16, "a watch step is for an entity the input does not give")


def check_17(x, out):
    inp = x.inp
    exit_steps = [s for s in x.steps if s.get("item") == "sustain:exit"]
    if inp.period:
        for cid in inp.exit_ids:
            ss = [s for s in exit_steps if inp.alias.get(hk(s.get("claim")), (hk(s.get("claim")),))[0] == cid]
            if not ss:
                out.add(17, "an exit sentence has no exit step")
        if len(exit_steps) > len(inp.exit):
            out.add(17, "there are more exit steps than exit sentences")
    hb = x.sid.get("hand-back@plan")
    if hb is None:
        out.add(17, "hand-back@plan does not exist")
        return
    if hb.get("kind") != "conclude":
        out.add(17, "hand-back@plan is not of kind conclude")
    if x.succs.get("hand-back@plan"):
        out.add(17, "hand-back@plan has a successor")
    for s in x.steps:
        if s.get("kind") == "conclude" and s.get("id") != "hand-back@plan":
            out.add(17, "there is a conclude step that is not the hand-back")
    for n in sorted(x.nodes - {"hand-back@plan"}):
        if n not in x.anc("hand-back@plan"):
            out.add(17, "hand-back@plan is not after %s" % nid(n))
    close = x.decisions.get("decision:close")
    if inp.period:
        if close is None:
            return
        if close.get("default") != WATCH or close.get("decider") != "incident-lead":
            out.add(17, "decision:close is not the incident lead's with the default keep watching")
        for e in exit_steps:
            if hk(e.get("id")) not in x.anc("decision:close"):
                out.add(17, "an exit step is not before decision:close")
        for s in x.steps:
            if s.get("kind") != "conclude" and s.get("item") != "sustain:exit":
                for e in exit_steps:
                    if hk(s.get("id")) not in x.anc(hk(e.get("id"))):
                        out.add(17, "check %s is not before an exit step" % nid(s.get("id")))
                if hk(s.get("id")) not in x.anc("decision:close"):
                    out.add(17, "check %s is not before decision:close" % nid(s.get("id")))
    elif close is not None:
        out.add(17, "decision:close exists with no monitoring period")


def check_18(x, out):
    order = STATUSES
    mn = order.index(x.min_status)
    for s in x.steps:
        item = s.get("item")
        if s.get("kind") == "conclude" or not isinstance(item, str):
            continue
        status = x.item_status(item)
        if status in order and order.index(status) < mn:
            dec = "decision:content:%s" % item
            d = x.decisions.get(dec)
            if d is None or dec not in x.anc(s.get("id")):
                out.add(18, "%s is below the minimum status and has no content decision before it" % nid(s.get("id")))
            elif d.get("default") != STOP:
                out.add(18, "the content decision of %s is not defaulted to do not proceed" % nid(s.get("id")))
            elif hk(d.get("decider")) not in {hk(t.get("approver")) for t in x.steps_of(item)}:
                out.add(18, "the content decision of %s is not decided by an approver of the item" % nid(s.get("id")))


def check_19(x, out):
    for s in x.steps:
        c = x.claim_of(s)
        if c is None or not isinstance(c.get("text"), str):
            continue
        cut = x.inp.claim_cut.get(hk(c.get("id")), False)
        if re.fullmatch(PLACEHOLDER, c["text"]) or cut:
            dec = "decision:claim:%s" % s.get("id")
            d = x.decisions.get(dec)
            if d is None or dec not in x.anc(s.get("id")):
                out.add(19, "%s has a withheld or cut claim and no claim decision before it" % nid(s.get("id")))
            elif d.get("default") != STOP:
                out.add(19, "the claim decision of %s is not defaulted to do not proceed" % nid(s.get("id")))


DECISION_ROWS = (("decision:input", STOP, ("incident-lead",)), ("decision:claim:", STOP, ("incident-lead",)),
                 ("decision:scope:", STOP, ("incident-lead",)), ("decision:close", WATCH, ("incident-lead",)),
                 ("decision:unhandled:", STOP, ("incident-lead",)))


def check_20(x, out):
    for did, d in x.decisions.items():
        row = None
        if did.startswith("decision:content:"):
            row = (STOP, None)
        for pre, default, deciders in DECISION_ROWS:
            if did == pre or (pre.endswith(":") and did.startswith(pre)):
                row = (default, deciders)
        if row is None:
            out.add(20, "decision %s is of no kind of 3.3" % nid(did))
            continue
        if d.get("default") != row[0]:
            out.add(20, "default of %s is not its row's" % nid(did))
        if row[1] is not None and d.get("decider") not in row[1]:
            out.add(20, "decider of %s is not its row's" % nid(did))
        blocks = set(map(hk, _l(d.get("blocks"))))
        answers = [_d(o).get("answer") for o in _l(d.get("options"))]
        if d.get("default") not in answers:
            out.add(20, "the default of %s is not one of its options" % nid(did))
        for o in _l(d.get("options")):
            o = _d(o)
            if isinstance(o.get("answer"), str) and re.fullmatch(r"pass(ed)?", o["answer"].strip().lower()):
                out.add(20, "an option of %s is named pass" % nid(did))
            for u in _l(o.get("unblocks")):
                if hk(u) not in blocks:
                    out.add(20, "an option of %s unblocks a step outside its blocks" % nid(did))


def _cadence_for(x, s, sev_high):
    item = s.get("item")
    if isinstance(item, str) and re.fullmatch(ITEM_STATE_M, item):
        return max(1, CADENCE_DAYS // 2) if sev_high else CADENCE_DAYS
    return None


def check_21(x, out):
    sev = x.inp.severity()
    high = SEVERITIES.index(sev) >= 2 if sev in SEVERITIES else True
    n_short, days_short = 0, set()
    for s in x.steps:
        want = _cadence_for(x, s, high)
        cad = s.get("cadence")
        sid = nid(s.get("id"))
        if want is None:
            if cad is not None:
                out.add(21, "%s has a cadence and its item has none" % sid)
            continue
        if not isinstance(cad, dict) or not _isint(cad.get("days")):
            out.add(21, "%s has no cadence" % sid)
        elif x.has_context:
            if cad["days"] > want or cad["days"] < 1:
                out.add(21, "cadence of %s is longer than the rules' (%d, want at most %d)" % (sid, cad["days"], want))
        elif cad["days"] != want:
            out.add(21, "cadence of %s is not the rules' for the severity (%d, want %d)" % (sid, cad["days"], want))


def check_22(x, out):
    p, plain = x.p, x.plain
    made_from_input = x.inp.clear.given or x.inp.harden.given
    if plain is None:
        if made_from_input:
            out.add(22, "a plan made from an input has no plain plan to be compared with")
        if x.has_context:
            out.add(22, "a plan with a context block has no plain plan to be compared with")
        return
    if not isinstance(plain, dict):
        out.add(22, "the plain plan is not an object")
        return
    diffs = []
    _diff(plain, p, "", diffs)
    bad = []
    changed = {"how": set(), "window": set(), "holder": set(), "cadence": [], "period": set()}
    for path, kind in diffs:
        shape = _shape_path(path)
        if shape == "/sha256":
            continue
        if not x.has_context or not any(re.fullmatch(a, shape) for a in ALLOWED_PATHS):
            bad.append(path)
            continue
        if re.fullmatch(r"/context(/.*)?", shape):
            continue
        m = re.fullmatch(r"/steps/#/(how|window|approver_holder|cadence/days|cadence/why)", shape)
        if m and x.has_context:
            idx = int(re.findall(r"/([0-9]+)", path)[0])
            what = m.group(1)
            step = _l(p.get("steps"))[idx] if idx < len(_l(p.get("steps"))) else {}
            step = _d(step)
            if what in ("how", "window"):
                changed[what].add(str(step.get("item")))
            elif what == "approver_holder":
                changed["holder"].add(str(step.get("approver")))
            else:
                changed["cadence"].append(idx)
                if what == "cadence/days":
                    before = _d(_d(_l(plain.get("steps"))[idx] if idx < len(_l(plain.get("steps"))) else {}).get(
                        "cadence")).get("days")
                    after = _d(step.get("cadence")).get("days")
                    if not (_isint(before) and _isint(after) and 1 <= after < before):
                        out.add(22, "a cadence was not shortened by the pack")
            continue
        if x.has_context and re.fullmatch(r"/period/(days|days_source|not_before)|/handover/clear/not_before", shape):
            changed["period"].add(shape)
            continue
        bad.append(path)
    for path in bad[:12]:
        out.add(22, "the plan differs from the plain plan at %s" % sh(_shape_path(path)))
    if len(bad) > 12:
        out.add(22, "the plan differs from the plain plan in %d more places" % (len(bad) - 12))
    if not x.has_context:
        return
    ctx = x.p["context"]
    used = [u for u in _l(ctx.get("used")) if isinstance(u, str)]
    for what in ("how", "window"):
        for item in sorted(changed[what]):
            if "%s of %s" % (what, item) not in used:
                out.add(22, "%s of %s is not accounted for in context.used" % (what, sh(item)))
    for role in sorted(changed["holder"]):
        if "holder of %s" % role not in used:
            out.add(22, "holder of %s is not accounted for in context.used" % sh(role))
    if changed["cadence"]:
        n = len(set(changed["cadence"]))
        days = {_d(_d(_l(p.get("steps"))[i]).get("cadence")).get("days") for i in set(changed["cadence"])
                if i < len(_l(p.get("steps")))}
        if len(days) != 1 or not any(re.fullmatch(r"%d cadences? shortened to %s days?" % (n, re.escape(str(list(days)[0]))), u)
                                     for u in used):
            out.add(22, "%d shortened cadences are not accounted for, with their one number of days, in context.used" % n)
    if changed["period"]:
        if len(changed["period"]) != 4:
            out.add(22, "the period's days, days_source and not_before and CLEAR's not_before do not change together")
        d = _d(p.get("period")).get("days")
        pd = _d(plain.get("period")).get("days")
        if not (_isint(d) and _isint(pd) and d > pd):
            out.add(22, "the period was not lengthened")
        if "the period lengthened to %s days" % d not in used:
            out.add(22, "the lengthened period is not accounted for in context.used")
    if ctx.get("pack_sha256") is None and (changed["how"] or changed["window"] or changed["holder"] or
                                             changed["cadence"] or changed["period"]):
        out.add(22, "the plan holds what a pack adds and pack_sha256 is null")


def _diff(a, b, path, diffs):
    if type(a) is not type(b):
        diffs.append((path, "type"))
    elif isinstance(a, dict):
        for k in sorted(set(a) | set(b), key=str):
            if k not in a or k not in b:
                diffs.append((path + "/" + str(k), "key"))
            else:
                _diff(a[k], b[k], path + "/" + str(k), diffs)
    elif isinstance(a, list):
        if len(a) != len(b):
            diffs.append((path, "length"))
            return
        for i, (u, v) in enumerate(zip(a, b)):
            _diff(u, v, "%s/%d" % (path, i), diffs)
    elif a != b:
        diffs.append((path, "value"))


def _texts_of_plan(x):
    """(label, text, kind) for every free text of the plan that the screen reads."""
    p = x.p
    for c in x.claims:
        yield "claim", c.get("text"), "claim"
    for s in x.steps:
        yield nid(s.get("id")), s.get("approver_holder"), "holder"
        yield nid(s.get("id")), _d(s.get("cadence")).get("why"), "why"
        for k in ("title", "do", "proves_note", "pass", "fail"):
            yield nid(s.get("id")), s.get(k), k
        for u in _l(s.get("unknown")):
            yield nid(s.get("id")), u, "unknown"
        for e in _l(s.get("evidence")):
            yield nid(s.get("id")), _d(e).get("what"), "what"
        yield nid(s.get("id")), s.get("how"), "how"
        yield nid(s.get("id")), s.get("window"), "window"
    for dc in x.decisions.values():
        yield nid(dc.get("id")), dc.get("question"), "question"
        for o in _l(dc.get("options")):
            yield nid(dc.get("id")), _d(o).get("answer"), "answer"
            yield nid(dc.get("id")), _d(o).get("means"), "means"
    for r in _l(p.get("incomplete")):
        yield "incomplete", _d(r).get("lacks"), "lacks"
    for r in _l(p.get("defaults")):
        for k in ("what", "why", "closes"):
            yield "defaults", _d(r).get(k), k
    for r in _l(p.get("stop")):
        for k in ("when", "halts", "then"):
            yield "stop", _d(r).get(k), k
    if x.has_context:
        for k in ("used", "defaults", "refused", "unused", "notes"):
            for t in _l(p["context"].get(k)):
                yield "context", t, "context"
    per = _d(p.get("period"))
    yield "period", per.get("ends_when"), "ends_when"
    yield "period", per.get("days_source"), "why"


def _names_of_plan(x):
    """The names of the inputs the plan shows (design 1.3: each in its form), as (label, name)."""
    p = x.p
    for c in x.claims:
        yield "a claim", c.get("target")
        yield "a claim", c.get("after_step")
    for s in x.steps:
        yield "a step", s.get("id")
        yield "a step", s.get("subject")
        for e in _l(_d(s.get("scope")).get("entities")):
            yield "a scope", e
        yield "a step", _d(s.get("not_before")).get("step")
    per = _d(p.get("period"))
    for k in ("watched", "also_watch"):
        for e in _l(per.get(k)):
            yield "the period", e
    for r in _l(p.get("not_assessed")):
        yield "not_assessed", _d(r).get("subject")
    for r in _l(p.get("incomplete")):
        yield "incomplete", _d(r).get("target")


def check_23(x, out):
    has_ctx = x.has_context
    for label, text, kind in _texts_of_plan(x):
        if not isinstance(text, str):
            continue
        if not _ctlfree(text):
            out.add(23, "a text of %s (%s) holds a control or format character" % (label, kind))
            continue
        f = fold(text)
        cls = None
        for name, pats in DANGER_CLASSES:
            if _any(pats, f):
                cls = name
                break
        if cls and kind == "how" and cls in ("wipe", "weakens-defence", "grants-access", "fetch-and-run", "obscured",
                                             "instruction"):
            out.add(23, "how of %s holds the class %s" % (label, cls))
        elif cls:
            out.add(23, "a text of %s (%s) holds the class %s" % (label, kind, cls))
        elif kind == "how" and _any(CHANGES_STATE, f):
            out.add(23, "how of %s would change something" % label)
        elif kind in ("do", "title", "question", "proves_note", "answer", "means", "claim") and _any(COMMAND_SHAPE, f):
            out.add(23, "a text of %s (%s) holds a command shape" % (label, kind))
    for label, name in _names_of_plan(x):
        if isinstance(name, str) and screen_class(name) is not None:
            out.add(23, "a name of %s is shown as written and the screen would withhold it (it takes its x- form)" % label)
    for s in x.steps:
        if s.get("how") is not None and not has_ctx:
            out.add(23, "how of %s is not null in a plan with no context block" % nid(s.get("id")))
        if not has_ctx:
            for k in CONTEXT_STEP_KEYS:
                if k in s:
                    out.add(23, "%s of %s is held with no context block" % (k, nid(s.get("id"))))


def _keys_walk(v, found, path=""):
    if isinstance(v, dict):
        for k, x in v.items():
            if k in ("result", "standing_of", "passed"):
                found.append(k)
            _keys_walk(x, found)
    elif isinstance(v, list):
        for x in v:
            _keys_walk(x, found)


def check_24(x, out):
    found = []
    _keys_walk(x.p, found)
    for k in sorted(set(found)):
        out.add(24, "a key %s is in the plan" % sh(k))
    for label, k, text, _ in _own_texts(x):
        if _any(NO_RESULT_WORDS, fold(text)):
            out.add(24, "a text of %s (%s) states a result" % (label, k))


def check_25(x, out):
    for s in x.steps:
        if s.get("kind") == "conclude":
            continue
        sid = nid(s.get("id"))
        unk = _l(s.get("unknown"))
        if unk[:len(UNKNOWN_CONDITIONS)] != list(UNKNOWN_CONDITIONS):
            out.add(25, "unknown[] of %s does not begin with the seven lines of 4.3" % sid)
        pa, fa = s.get("pass"), s.get("fail")
        if not isinstance(pa, str) or not pa.strip() or not isinstance(fa, str) or not fa.strip():
            out.add(25, "pass or fail of %s is blank" % sid)
        elif pa == fa and pa != NOT_WRITTEN:
            out.add(25, "pass and fail of %s are equal" % sid)
        if NOT_WRITTEN in (pa, fa) and "decision:content:%s" % s.get("item") not in x.anc(s.get("id")):
            out.add(25, "%s has pass or fail not written and no content decision before it" % sid)
        if _d(s.get("scope")).get("cut", 0) not in (0, None) and _isint(s["scope"]["cut"]) and s["scope"]["cut"] > 0:
            hold = [s.get("pass"), s.get("fail"), s.get("do"), s.get("proves_note")] + unk
            if SCOPE_CUT not in hold:
                out.add(25, "the scope of %s was cut and the step does not say so" % sid)


def check_26(x, out):
    h = _d(x.p.get("handover"))
    st_m = [s for s in x.steps if isinstance(s.get("item"), str) and re.fullmatch(ITEM_STATE_M, s["item"])]
    rows = [r for r in _l(h.get("harden")) if isinstance(r, dict)]
    by_step = {}
    for r in rows:
        by_step.setdefault(hk(r.get("step")), []).append(r)
    for s in st_m:
        hit = by_step.get(hk(s.get("id")), [])
        if len(hit) != 1:
            out.add(26, "handover.harden[] has %d rows for %s" % (len(hit), nid(s.get("id"))))
            continue
        r = hit[0]
        if r.get("mitigation") != s["item"][len("state:"):] or r.get("after_step") != _d(s.get("not_before")).get("step") \
                or r.get("ref") != {"library": "assess", "id": s["item"], "item_sha256": _d(s.get("ref")).get("item_sha256")}:
            out.add(26, "a handover.harden[] row is not what %s gives" % nid(s.get("id")))
    if len(rows) != len(st_m):
        out.add(26, "handover.harden[] holds %d rows for %d measure steps" % (len(rows), len(st_m)))
    dt = [s for s in x.steps if isinstance(s.get("item"), str) and re.fullmatch(ITEM_DETECT, s["item"])]
    hr = [r for r in _l(h.get("hunt")) if isinstance(r, dict)]
    hunt_by_step = {}
    for r in hr:
        hunt_by_step.setdefault(hk(r.get("step")), []).append(r)
    why = "no alert of its own" if x.inp.undetected_stated else "not stated which: planned as undetected"
    for s in dt:
        hit = hunt_by_step.get(hk(s.get("id")), [])
        if len(hit) != 1 or hit[0].get("technique") != s["item"][len("detect:"):] or hit[0].get("why") != why:
            out.add(26, "handover.hunt[] has no right row for %s" % nid(s.get("id")))
    if len(hr) != len(dt):
        out.add(26, "handover.hunt[] holds %d rows for %d detect steps" % (len(hr), len(dt)))
    cl = h.get("clear")
    per = x.p.get("period")
    if x.inp.clear.given:
        if not isinstance(cl, dict):
            out.add(26, "handover.clear is missing for a CLEAR input")
        else:
            n_clear = 0
            for st in x.steps:
                c = x.claim_of(st)
                if c is not None and isinstance(c.get("source"), str) and c["source"].startswith("clear:"):
                    n_clear += 1
            if cl.get("steps") != n_clear or not _isint(cl.get("steps")):
                out.add(26, "handover.clear.steps is not the number of steps of clear: claims")
            if cl.get("plan_sha256") != x.inp.clear.hash:
                out.add(26, "handover.clear.plan_sha256 is not the CLEAR plan's hash")
            want_close = "decision:close" if x.inp.period else None
            if cl.get("close") != want_close:
                out.add(26, "handover.clear.close is not the period's decision")
            ex = sorted(s["id"] for s in x.steps_of("sustain:exit") if isinstance(s.get("id"), str))
            if sorted(_l(cl.get("exit")), key=str) != ex:
                out.add(26, "handover.clear.exit is not the exit steps")
            if cl.get("not_before") != (_d(per).get("not_before") if isinstance(per, dict) else None):
                out.add(26, "handover.clear.not_before is not the period's")
    elif cl is not None:
        out.add(26, "handover.clear is held with no CLEAR input")
    ls = _d(h.get("lessons"))
    if ls != {"schema": "improvement/1", "phase": "assess", "says": LESSONS}:
        out.add(26, "handover.lessons is not the fixed block")
    stop = _l(x.p.get("stop"))
    if len(stop) != len(STOP_ROWS) or any(
            not isinstance(r, dict) or (r.get("when"), r.get("halts"), r.get("then")) != row
            for r, row in zip(stop, STOP_ROWS)):
        out.add(26, "stop[] does not hold exactly the four rows of 6.3 in order")


def check_27(x, out):
    order = STATUSES
    st = _d(x.p.get("standing"))
    auth = x.auth

    def ok(word, subject):
        return word in order and (order.index(word) <= order.index("drafted") or subject in auth)
    for s in x.steps:
        if isinstance(s.get("status"), str) and not ok(s["status"], s.get("item")):
            out.add(27, "status of %s is above drafted and no record names it authenticated" % nid(s.get("id")))
    if not ok(st.get("rules"), "rules") and st.get("rules") in order:
        out.add(27, "standing.rules is above drafted and not authenticated")
    if not ok(st.get("weakest"), "weakest") and st.get("weakest") in order:
        out.add(27, "standing.weakest is above drafted and not authenticated")
    have = [s["status"] for s in x.steps if s.get("kind") != "conclude" and isinstance(s.get("status"), str)
            and s["status"] in order]
    if have and st.get("weakest") != min(have, key=order.index):
        out.add(27, "standing.weakest is not the weakest status among the steps")
    counts = {}
    for w in have:
        counts[w] = counts.get(w, 0) + 1
    if st.get("counts") != counts:
        out.add(27, "standing.counts is not the count of the statuses of the steps")
    if st.get("line") != NO_RESULT:
        out.add(27, "standing.line is not the no-result sentence")
    for s in x.steps:
        if s.get("kind") != "conclude" and isinstance(s.get("item"), str) and s.get("status") != x.item_status(s["item"]):
            out.add(27, "status of %s is not the library's for its item" % nid(s.get("id")))


def _cut_lines(x):
    """The cuts the linter computes from the input, each as (what, count)."""
    return list(x.inp.cuts)


def check_28(x, out):
    inc = [r for r in _l(x.p.get("incomplete")) if isinstance(r, dict)]
    p_close = "decision:close" in x.decisions
    for r in inc:
        dec = r.get("decision")
        d = x.decisions.get(hk(dec))
        if not isinstance(dec, str) or not dec.startswith("decision:unhandled:") or d is None:
            out.add(28, "an incomplete row has no decision")
            continue
        if d.get("default") != STOP:
            out.add(28, "the decision of an incomplete row is not defaulted to do not proceed")
        if "hand-back@plan" in x.sid and dec not in x.anc("hand-back@plan"):
            out.add(28, "an incomplete row's decision is not before hand-back@plan")
        if p_close and dec not in x.anc("decision:close"):
            out.add(28, "an incomplete row's decision is not before decision:close")
    for what, n in _cut_lines(x):
        if not any(r.get("lacks") == "%s: %d left out" % (what, n) for r in inc):
            out.missing(28, "a cut of the input is not listed", "cap:" + what, "%s: %d left out" % (what, n),
                        "decision:unhandled:cap:" + what, False)
        else:
            out.missing(28, "a cut of the input", "cap:" + what, "%s: %d left out" % (what, n),
                        "decision:unhandled:cap:" + what, True)
    named = {"%s: %d left out" % cut for cut in _cut_lines(x)}
    for r in inc:
        lacks = r.get("lacks")
        if isinstance(lacks, str) and re.fullmatch(r".*: [0-9]+ left out", lacks) and lacks not in named:
            out.add(28, "an incomplete row names a cut the input does not give")
    # the other Missing: unreadable rows and IDs the skeleton does not have; the rows of 5.5 are exactly the input's
    targets = {hk(r.get("target")): r for r in inc}
    na = [r for r in _l(x.p.get("not_assessed")) if isinstance(r, dict)]
    inp = x.inp
    for pos in inp.unreadable:
        out.missing(28, "a row cannot be read", pos, "a readable row", "decision:unhandled:" + pos, pos in targets)
    for t in sorted(inp.unknown_ids | inp.bad_ids):
        out.missing(28, "an ID the skeleton does not have", t, "an item of the skeleton", "decision:unhandled:" + t,
                    t in targets)
    if inp.harden.given:
        for m in inp.assess_subjects:
            if m not in inp.held and m in inp.measures:
                out.missing(28, "a measure of handover.assess[] is not in measures[]", m, "a measure",
                            "decision:unhandled:" + m, m in targets)
    _check_rows(x, out, na)


def _expected_rows(x):
    """The not_assessed rows the input gives reason for (design 5.5), as a set of (why, key)."""
    inp = x.inp
    exp = {("unknown-id", t) for t in inp.unknown_ids | inp.bad_ids}
    exp |= {("unusable-row", pos) for pos in inp.unreadable}
    exp |= {(why, m) for m, why in inp.not_planned.items()}
    for c in x.claims:
        pairs = _expected_for(x, c)
        if pairs and not (c.get("source") in ("clear:undetected", "harden:assess") and hk(c.get("target")) in inp.unknown_ids):
            if any(x.item_effect(item) != "read-only" for item, _ in pairs):
                exp.add(("changes-a-system", c.get("id")))
    return exp


def _check_rows(x, out, na):
    inp = x.inp
    exp = _expected_rows(x)
    seen = set()
    cuts = bool(_cut_lines(x))
    for r in na:
        why = r.get("why")
        if why not in WHY:
            continue
        if why == "over-the-cap":
            if not cuts or r.get("claim") is not None:
                out.add(28, "a not_assessed over-the-cap row has no cut of the input behind it")
            continue
        key = (why, hk(r.get("claim") if why == "changes-a-system" else r.get("subject")))
        if key not in exp:
            out.add(28, "a not_assessed row (%s) that the input gives no reason for" % why)
        elif key in seen:
            out.add(28, "a not_assessed row (%s) is there twice" % why)
        seen.add(key)
        cl = r.get("claim")
        if cl is not None and (not isinstance(cl, str) or cl not in x.claim_by_id):
            out.add(28, "a not_assessed row names a claim that is not in the register")
    for key in sorted(exp - seen, key=str):
        out.add(28, "the input gives reason for a not_assessed row (%s) and the plan has none" % key[0])
    if not inp.harden.given and not inp.clear.given and na:
        out.add(28, "a not_assessed row and no input")


def _text_or_none(v):
    """A document's text as the reader keeps it (one line, cut), or None where it is no text or is empty."""
    if not isinstance(v, str):
        return None
    t, _ = one_line(v)
    if any(unicodedata.category(ch) == "Cs" for ch in t):
        return "x-" + _h(t)[:16]   # a lone surrogate has no UTF-8 form: the text is unusable (design 1.3)
    return t or None


def _hash_or_none(v):
    return v if _hash(v) else None


def _count(v):
    """The count of what an input calls `incomplete`: a list its length, a whole number itself, absent 0, else 1."""
    if v is None:
        return 0
    if isinstance(v, list):
        return len(v)
    if _isint(v) and v >= 0:
        return v
    return 1


DEFAULT_WORDS = ("no-input", "hash-not-verified", "pair-not-verified", "no-date", "monitor-days", "severity",
                 "undetected-not-stated", "non-text-dropped", "date-out-of-range")
OTHER_DEFAULTS = ("no-handover", "attack-version")


def _expected_defaults(x):
    inp = x.inp
    want = set()
    if not inp.clear.given and not inp.harden.given:
        want.add("no-input")
    if any(d.given and not d.hash_ok for d in (inp.clear, inp.harden)):
        want.add("hash-not-verified")
    if inp.clear.given and inp.harden.given and inp.pair() == "not-verified":
        want.add("pair-not-verified")
    if x.p.get("as_of") is None:
        want.add("no-date")
    if inp.clear.given:
        if inp.days_default is not None:
            want.add("monitor-days")
        dec = _d(inp.clear.doc.get("declaration"))
        if not (isinstance(inp.clear.doc.get("declaration"), dict) and dec.get("severity") in SEVERITIES):
            want.add("severity")
        if not inp.undetected_stated:
            want.add("undetected-not-stated")
    if inp.nontext:
        want.add("non-text-dropped")
    if inp.period and isinstance(x.p.get("period"), dict):
        best, end = _period_end(x, x.p["period"])
        if best is not None and end is None:
            want.add("date-out-of-range")
    return want


def check_defaults(x, out):
    rows = [r for r in _l(x.p.get("defaults")) if isinstance(r, dict)]
    have = {}
    for r in rows:
        have.setdefault(hk(r.get("what")), []).append(r)
    want = _expected_defaults(x)
    for w in DEFAULT_WORDS:
        n = len(have.get(w, []))
        if (w in want) != (n > 0):
            out.add(29, "defaults[] %s a row for %s that the input %s" % (
                "lacks" if w in want else "holds", w, "gives" if w in want else "does not give"))
        elif n > 2:
            out.add(29, "defaults[] holds %d rows for %s" % (n, w))
    for w in have:
        if w not in DEFAULT_WORDS + OTHER_DEFAULTS:
            out.add(29, "defaults[] holds a row of a kind 1.3 does not list")
    for r in have.get("non-text-dropped", []):
        if r.get("used") != x.inp.nontext:
            out.add(29, "the non-text-dropped row does not say how many were dropped")
    for r in have.get("date-out-of-range", []):
        if r.get("used") != "no date":
            out.add(29, "the date-out-of-range row does not say that no date is used")


def check_29(x, out):
    check_defaults(x, out)
    if (x.inp.clear.given or x.inp.harden.given) and not _isindex(x.index):
        out.add(29, "an input is given and no index of the skeleton was")
    inp = x.inp
    i = _d(x.p.get("input"))
    for key, d, spec in (("clear", inp.clear, "clear"), ("harden", inp.harden, "harden")):
        v = i.get(key)
        if not d.given:
            continue
        if not isinstance(v, dict):
            out.add(29, "input.%s is missing for a document given" % key)
            continue
        if v.get("sha256") != d.hash:
            out.add(29, "input.%s.sha256 is not the hash recomputed from the document" % key)
        if v.get("hash_ok") is not bool(d.hash_ok):
            out.add(29, "input.%s.hash_ok is not what the document gives" % key)
        want_as_of = d.doc.get("as_of") if valid_date(d.doc.get("as_of")) else None
        if v.get("as_of") != want_as_of:
            out.add(29, "input.%s.as_of is not the document's date" % key)
        if v.get("version") != _text_or_none(d.doc.get("version")):
            out.add(29, "input.%s.version is not the document's" % key)
        if v.get("incomplete") != _count(d.doc.get("incomplete")):
            out.add(29, "input.%s.incomplete is not the count the document gives" % key)
        if key == "clear":
            if v.get("severity") != severity_of(d.doc):
                out.add(29, "input.clear.severity is not what the document gives")
            if v.get("record_confirmed") is not (d.doc.get("record_confirmed") is True):
                out.add(29, "input.clear.record_confirmed is not the document's")
            if v.get("return_to_hunt") is not (d.doc.get("return_to_hunt") is True):
                out.add(29, "input.clear.return_to_hunt is not the document's")
            if v.get("record_id") != _text_or_none(d.doc.get("record_id")):
                out.add(29, "input.clear.record_id is not the document's")
            if v.get("record_sha256") != _hash_or_none(d.doc.get("record_sha256")):
                out.add(29, "input.clear.record_sha256 is not the document's")
            if v.get("hardening_sha256") != _hash_or_none(_d(d.doc.get("hardening")).get("source_sha256")):
                out.add(29, "input.clear.hardening_sha256 is not the document's")
        else:
            if v.get("clear_plan_sha256") != _hash_or_none(_d(d.doc.get("input")).get("clear_plan_sha256")):
                out.add(29, "input.harden.clear_plan_sha256 is not the document's")
            weakest = _d(d.doc.get("standing")).get("weakest")
            if v.get("weakest") != (weakest if isinstance(weakest, str) and weakest in STATUSES else None):
                out.add(29, "input.harden.weakest is not the document's")
    if not inp.clear.given and i.get("clear") is not None:
        out.add(29, "input.clear is held with no CLEAR document")
    if not inp.harden.given and i.get("harden") is not None:
        out.add(29, "input.harden is held with no HARDEN document")
    if i.get("pair") != inp.pair():
        out.add(29, "input.pair is not what 2.7 gives (%s)" % sh(i.get("pair")))
    if i.get("severity") != inp.severity():
        out.add(29, "input.severity is not what the documents give (%s)" % sh(i.get("severity")))
    p = x.p
    if x.plain is not None and isinstance(x.plain, dict):
        if p.get("as_of") != x.plain.get("as_of"):
            out.add(29, "as_of is not the plain plan's")
    if p.get("as_of") is not None and valid_date(p["as_of"]) is None:
        out.add(29, "as_of is no real date")
    if not _hash(p.get("rules_sha256")):
        out.add(29, "rules_sha256 is not 64 hex digits")
    elif x.rules_sha256 is not None and p["rules_sha256"] != x.rules_sha256:
        out.add(29, "rules_sha256 is not the caller's")
    if p.get("attack_version") != _d(p.get("input")).get("attack_version"):
        out.add(29, "attack_version at the top and in input differ")


CHECKS = ((1, check_01), (2, check_02), (3, check_03), (4, check_04), (5, check_05), (6, check_06), (7, check_07),
          (8, check_08), (9, check_09), (10, check_10), (11, check_11), (12, check_12), (13, check_13), (14, check_14),
          (15, check_15), (16, check_16), (17, check_17), (18, check_18), (19, check_19), (20, check_20),
          (21, check_21), (22, check_22), (23, check_23), (24, check_24), (25, check_25), (26, check_26),
          (27, check_27), (28, check_28), (29, check_29))


def problems(plan, clear_plan=None, harden_plan=None, index=None, items=None, plain=None, statuses=None,
             authenticated=frozenset(), rules_sha256=None, harden_bytes_sha256=None):
    """The lines that refuse a plan, each beginning with its invariant's number; Missing lines say what waits.

    Pure: no file, no clock, no model. A value of the wrong type is a line, never an exception."""
    out = Out()
    try:
        if not isinstance(plan, dict):
            out.add(1, "the plan is not an object")
            return out.lines
        x = Ctx(plan, clear_plan, harden_plan, index, items, plain, statuses, authenticated, rules_sha256,
                harden_bytes_sha256)
    except Exception as exc:
        out.add(1, "the plan cannot be read (%s)" % type(exc).__name__)
        return out.lines
    for n, fn in CHECKS:
        try:
            fn(x, out)
        except Exception as exc:
            out.add(n, "the check could not be made (%s)" % type(exc).__name__)
    return out.lines
