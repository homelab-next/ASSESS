"""A written item and what is checked about it. A file that fails is `rejected` and is not served (design 2.3).

The mechanical checks cannot tell a description from an instruction: that is the review's criterion. They catch what is
plainly wrong: an unknown key, a text over its cap, a product name, a command line, a word that changes something in a check
that says it only reads, evidence short of what the kind requires, pass and fail that say the same.
"""

import re
import tomllib
import unicodedata
from pathlib import Path

from .files import DATA, folder, regular
from .model import EFFECTS, EVIDENCE, PROVES, REVERSIBLE
from .text import fold, shape_text

FILE_CAP = 100_000
KEYS = ("author", "kind", "subject", "claim", "proves", "effect", "reversible", "evidence", "platform", "unknown",
        "cadence_days", "csf", "source", "test")
EVIDENCE_KEYS = ("id", "what", "required", "hunt")
PLATFORM_KEYS = ("procedure", "pass", "fail", "scope")
SOURCE_KEYS = ("name", "author", "licence", "url", "note")
# a `detect` item names a test of a third party by its ID and a 40-digit commit, and says nothing of what the test holds
TEST_KEYS = ("id", "commit")
CAPS = {"author": 100, "claim": 300, "what": 300, "procedure": 600, "pass": 400, "fail": 400, "scope": 300, "unknown": 300,
        "source": 200, "reference": 60}
LISTS = {"evidence": 12, "unknown": 12, "csf": 20, "source": 12, "test": 12, "hunt": 20}
REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]*")
URL = re.compile(r"https://[a-z0-9][a-z0-9.-]*(?:/[A-Za-z0-9._~%/-]*)?")
CSF = re.compile(r"[A-Z]{2}\.[A-Z]{2}(?:-[0-9]{2})?")
COMMIT = re.compile(r"[0-9a-f]{40}")
# what ASSESS's own text may not say (design 5.3): a result, and a detection that is more than deployed
NO_RESULT = (r"\b(is|are|was|were|now|been|stays?)\s+(secure|safe|clean|closed|compliant|protected)\b",
             r"\b(passed|verified|confirmed)\s+(by|in)\s+(assess|this plan)\b",
             r"\ball clear\b",
             r"\b(found|known|shown|proved|proven)\s+(to be\s+)?(secure|safe|clean|closed|compliant|protected)\b")
DETECT_OVERCLAIM = (r"\b(is|are|will be|would be)\s+(detected|caught|blocked|stopped|alerted)\b",
                    r"\bdetects?\s+(the|this|every|any)\b",
                    r"\b(gets?|got|can be|could be|should be)\s+(detected|caught|blocked|stopped|alerted)\b",
                    r"\b(the rule|a rule|the detection|it|that)\s+(fires|triggers|catches)\b")


def load(path):
    """(the parsed file, None) or (None, why not). A link is not followed."""
    path = Path(path)
    try:
        if path.is_symlink() or not path.is_file():
            return None, "the file is not a plain file"
        if path.stat().st_size > FILE_CAP:
            return None, "the file is too large"
        return tomllib.loads(path.read_bytes().decode("utf-8")), None
    except (ValueError, RecursionError):
        return None, "the file is not valid TOML"
    except OSError:
        return None, "the file cannot be read"


def denied_terms(text, terms):
    """The denied terms the text holds, as whole words in any case."""
    said = fold(text)
    return [t for t in terms if re.search(r"(?<![a-z0-9])" + re.escape(t) + r"(?![a-z0-9])", said)]


def default_rules():
    """The package's own required-evidence rule and fixed unknown lines, for a caller that gives none."""
    from .library import Library
    return Library()._rules


def _text(value, name, cap, out, where, screen, denied, how=False, detect=False):
    """One text: a string, one printable line, within its cap, with no class of the screen, no denied term, and none of
    the words an ASSESS text may not say."""
    if not isinstance(value, str) or not value.strip():
        out.append(f"{where}: {name} must be a text")
        return
    if any(unicodedata.category(c) in ("Cc", "Cf", "Cs") for c in value):
        out.append(f"{where}: {name} holds a control or hidden character" if not any(c in "\r\n" for c in value)
                   else f"{where}: {name} must be one line")
        return
    if len(value) > cap:
        out.append(f"{where}: {name} is over {cap} characters")
    for cls in screen.classes(value, "how" if how else "input"):
        if cls == "command-shape":
            out.append(f"{where}: {name} holds a command shape")
        elif cls == "changes-state":
            out.append(f"{where}: {name} holds a word that changes something, in a check that says it only reads")
        else:
            out.append(f"{where}: {name} holds {cls}")
    for term in denied_terms(value, denied):
        out.append(f"{where}: {name} holds the denied term {term!r}")
    said = shape_text(value)
    if any(re.search(p, said) for p in NO_RESULT):
        out.append(f"{where}: {name} says a result, which a check never does")
    if detect and any(re.search(p, said) for p in DETECT_OVERCLAIM):
        out.append(f"{where}: {name} says more than that a detection is in place")


def _unknown(table, allowed, where, out):
    for key in sorted(table, key=str):
        if key not in allowed:
            out.append(f"{where}: unknown key {str(key)[:40]!r}")


def _list(value, name, out, where):
    if not isinstance(value, list):
        out.append(f"{where}: {name} must be a list")
        return []
    if len(value) > LISTS[name]:
        out.append(f"{where}: {name} holds more than {LISTS[name]} rows")
    return value[:LISTS[name]]


def item_problems(data, item_id, index, denied, screen, rules=None):
    """What is wrong with a written item, one line each; [] for a sound one.

    index: the skeleton index (platforms of an ATT&CK subject); rules: the library's reading of the evidence and unknown
    rules (the package's own where none is given)."""
    if not isinstance(data, dict):
        return ["the file is not a table"]
    rules = rules or default_rules()
    out = []
    kind, _, subject = item_id.partition(":")
    _unknown(data, KEYS, "file", out)
    if "author" not in data:
        out.append("file: author is required")
    else:
        _text(data["author"], "author", CAPS["author"], out, "file", screen, [])
    for key, want in (("kind", kind), ("subject", subject)):
        if key in data and data[key] != want:
            out.append(f"file: {key} is not the file's ({want})")
    detect = kind == "detect"
    _text(data.get("claim"), "claim", CAPS["claim"], out, "file", screen, denied, detect=detect) if "claim" in data \
        else out.append("file: claim is required")
    proves = data.get("proves", "in-place")
    if proves not in PROVES:
        out.append(f"file: proves must be one of {', '.join(PROVES)}")
    effect = data.get("effect", "read-only")
    if effect not in EFFECTS:
        out.append(f"file: effect must be one of {', '.join(EFFECTS)}")
    reversible = data.get("reversible")
    if reversible is not None and reversible not in REVERSIBLE:
        out.append(f"file: reversible must be one of {', '.join(REVERSIBLE)}")
    if "cadence_days" in data:
        days = data["cadence_days"]
        if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= 3650:
            out.append("file: cadence_days must be a whole number from 1 to 3650")
    refs = _list(data.get("csf", []), "csf", out, "file") if "csf" in data else []
    if any(not isinstance(r, str) or not CSF.fullmatch(r) for r in refs):
        out.append("file: csf must hold CSF 2.0 IDs only")
    for extra in _list(data.get("unknown", []), "unknown", out, "file") if "unknown" in data else []:
        _text(extra, "unknown", CAPS["unknown"], out, "unknown", screen, denied)
        if isinstance(extra, str) and fold(extra) in {fold(line) for line in rules["unknown"]}:
            out.append("unknown: a line repeats one of the fixed list, which an item only adds to")
    # evidence
    rows = _list(data.get("evidence"), "evidence", out, "file") if "evidence" in data else []
    if "evidence" not in data:
        out.append("file: at least one evidence is required")
    seen = {}
    for i, row in enumerate(rows, 1):
        where = f"evidence {i}"
        if not isinstance(row, dict):
            out.append(f"{where}: must be a table")
            continue
        _unknown(row, EVIDENCE_KEYS, where, out)
        word = row.get("id")
        if word not in EVIDENCE:
            out.append(f"{where}: id is not an evidence word")
        elif word in seen:
            out.append(f"{where}: {word} is listed twice")
        if "what" not in row:
            out.append(f"{where}: what is required")
        else:
            _text(row["what"], "what", CAPS["what"], out, where, screen, denied)
        if not isinstance(row.get("required"), bool):
            out.append(f"{where}: required must be true or false")
        if isinstance(word, str):
            seen[word] = row.get("required") is True
        hunt = _list(row.get("hunt", []), "hunt", out, where) if "hunt" in row else []
        if any(not isinstance(h, str) or len(h) > CAPS["reference"] or not REFERENCE.fullmatch(h) for h in hunt):
            out.append(f"{where}: hunt must be a short list of HUNT evidence module IDs")
    if rows and not any(v for v in seen.values()):
        out.append("file: no evidence has required = true")
    for word in rules["required"](item_id):
        if not seen.get(word):
            out.append(f"file: {word} must be listed with required = true, as every {kind} check of this kind requires")
    # platforms
    platforms = data.get("platform")
    listed = None
    entry = None
    if kind == "state" and subject in index.get("mitigations", {}):
        entry = index["mitigations"][subject]
    elif kind == "detect" and subject in index.get("techniques", {}):
        entry = index["techniques"][subject]
    if entry is not None:
        listed = {str(p).casefold() for p in entry.get("platforms", []) if isinstance(p, str)} or {"any"}
    if not isinstance(platforms, dict) or not platforms:
        out.append("file: at least one platform table is required, with procedure, pass, fail and scope")
        platforms = {}
    for name in sorted(platforms, key=str):
        row, where = platforms[name], f"platform {str(name)[:30]}"
        valid = listed if listed is not None else {"any"}
        if str(name) not in valid:
            out.append(f"{where}: {item_id} does not list this platform")
        if not isinstance(row, dict):
            out.append(f"{where}: must be a table")
            continue
        _unknown(row, PLATFORM_KEYS, where, out)
        for key in ("procedure", "pass", "fail"):
            if key not in row:
                out.append(f"{where}: {key} is required")
        if effect != "read-only" and "scope" not in row:
            out.append(f"{where}: scope is required for a check that is not read-only")
        for key in PLATFORM_KEYS:
            if key in row:
                _text(row[key], key, CAPS[key], out, where, screen, denied, how=(key == "procedure" and effect == "read-only"),
                      detect=detect)
        if isinstance(row.get("pass"), str) and isinstance(row.get("fail"), str) and fold(row["pass"]) == fold(row["fail"]):
            out.append(f"{where}: pass and fail say the same")
    if detect and effect == "read-only" and proves == "works":
        out.append("file: a read-only detect check proves in-place: reading that a detection is deployed does not show it works")
    if effect != "read-only":
        if reversible is None:
            out.append("file: reversible is required for a check that is not read-only")
        if proves != "works":
            out.append("file: a check that is not read-only has proves = works")
    # sources and the named test
    for i, row in enumerate(_list(data.get("source", []), "source", out, "file") if "source" in data else [], 1):
        where = f"source {i}"
        if not isinstance(row, dict):
            out.append(f"{where}: must be a table")
            continue
        _unknown(row, SOURCE_KEYS, where, out)
        for key, value in sorted(row.items(), key=lambda kv: str(kv[0])):
            if key in SOURCE_KEYS:
                if key == "url":
                    if not (isinstance(value, str) and len(value) <= CAPS["source"] and URL.fullmatch(value)):
                        out.append(f"{where}: url must be a plain https address of letters, digits and . - _ ~ / % only")
                else:
                    _text(value, key, CAPS["source"], out, where, screen, denied)
    tests = data.get("test", [])
    if "test" in data and not detect:
        out.append("file: only a detect item may name a test")
    elif "test" in data:
        for i, row in enumerate(_list(tests, "test", out, "file"), 1):
            where = f"test {i}"
            if not isinstance(row, dict):
                out.append(f"{where}: must be a table")
                continue
            _unknown(row, TEST_KEYS, where, out)
            if not (isinstance(row.get("id"), str) and len(row["id"]) <= CAPS["reference"] and REFERENCE.fullmatch(row["id"])):
                out.append(f"{where}: id must be the test's ID and nothing else")
            if not (isinstance(row.get("commit"), str) and COMMIT.fullmatch(row["commit"])):
                out.append(f"{where}: commit must be 40 hexadecimal digits")
    return list(dict.fromkeys(out))
