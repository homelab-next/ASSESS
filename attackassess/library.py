"""The library by ID: the generated skeleton index, any written item, and the hashes a review names.

An item is `<kind>:<subject>`: `state:M1032`, `detect:T1053.005`, or one of the eleven fixed items. A file that is a link
is never followed, so a data folder cannot lead the reader outside itself. A written item that fails its checks is not
served: its skeleton is, with the reason in `problems`.
"""

import difflib
import hashlib
import json
import re
import tomllib
from pathlib import Path

from . import build, checks, contract, danger, skeleton
from .files import DATA, FILE_CAP, folder, linked as files_linked, regular
from .model import EVIDENCE, SECTIONS, Rejected

# the eleven items that belong to no ATT&CK ID (design 2.2): a test holds this table and the design's block together
FIXED = {
    "state:claim": "a statement of a response module, tested as it reads",
    "state:verify-host": "CLEAR's verify-host: nothing of the incident is on the device",
    "state:verify-absent": "CLEAR's verify-absent: the planted item is gone",
    "state:verify-file-removed": "CLEAR's verify-file-removed: the file is gone",
    "state:verify-credential-dead": "CLEAR's verify-credential-dead: the old credential is refused",
    "state:verify-rotation": "CLEAR's verify-rotation: the changed secrets are the ones in use",
    "state:verify-resource": "CLEAR's verify-resource: the hosted resource is as it should be",
    "restore:claim": "a statement that a restore was done and read",
    "sustain:watch": "an entity watched for the whole monitoring period",
    "sustain:exit": "one exit criterion of the monitoring period",
    "sustain:temporary": "a temporary measure: its state, its owner and its date",
}
STATE_ID = re.compile(r"state:(M[0-9]{4})")
DETECT_ID = re.compile(r"detect:(T[0-9]{4}(?:\.[0-9]{3})?)")
FILE_ID = re.compile(r"(state|detect|restore|sustain)\.([A-Za-z0-9][A-Za-z0-9.-]*)\.toml")
PER_PLATFORM = ("procedure", "pass", "fail", "scope")
NOT_WRITTEN = "(not written: a person says it in decision:content)"


class UnknownId(KeyError):
    """An ID the library does not have; the text is the ID as given."""


class UnknownSection(ValueError):
    """A section the library does not have; the text names the valid ones."""


class UnknownPlatform(ValueError):
    """A platform the item does not list; the text names the valid ones."""


def file_name(item_id):
    """`state.M1032.toml` for `state:M1032`."""
    return item_id.replace(":", ".", 1) + ".toml"


def _toml(raw):
    try:
        found = tomllib.loads(raw.decode("utf-8")) if raw is not None else {}
    except (ValueError, RecursionError):
        return None
    return found


def _line(value):
    return value.replace("\n", " ") if isinstance(value, str) else ""


class Item:
    """One item: its skeleton, what is written for it, and what is wrong with that."""

    def __init__(self, item_id, kind, subject, title, platforms, entry, written, problems, text, rules):
        self.id, self.kind, self.subject, self.title = item_id, kind, subject, title
        self.platforms = platforms
        self.index_entry = entry
        self.written, self.problems = written, list(problems)
        self._rules = rules
        # line endings are no part of what was written: a checkout with CRLF names the same hash
        text = text.replace("\r\n", "\n").replace("\r", "\n") if isinstance(text, str) else text
        self.sha256 = contract.sha256({"index": entry, "written": text, "rules": rules["hash"].get(kind)})

    @property
    def served(self):
        """What is written, where it passes its checks; else None and the skeleton is all there is."""
        return None if self.problems else self.written

    @property
    def effect(self):
        value = (self.served or {}).get("effect", "read-only")
        return value if isinstance(value, str) else "read-only"

    @property
    def proves(self):
        value = (self.served or {}).get("proves", "in-place")
        return value if isinstance(value, str) else "in-place"

    @property
    def evidence(self):
        """[{id, what, required, ref}]: the skeleton's required words, or the written item's own list."""
        words = self._rules["words"]
        served = self.served
        if served is not None and isinstance(served.get("evidence"), list):
            out = []
            for row in served["evidence"]:
                hunt = row.get("hunt") if isinstance(row.get("hunt"), list) else []
                out.append({"id": row.get("id"), "what": _line(row.get("what")), "required": row.get("required") is True,
                            "ref": {"library": "hunt", "modules": sorted(str(h) for h in hunt), "sections": ["evidence"]}
                            if hunt else None})
            return out
        out = []
        for word in self._rules["required"](self.id):
            ref = None
            if word == "telemetry" and self.kind == "detect":
                ref = {"library": "hunt", "id": self.subject, "sections": ["evidence"]}
            out.append({"id": word, "what": words.get(word, ""), "required": True, "ref": ref})
        return out

    @property
    def unknown(self):
        extra = (self.served or {}).get("unknown", [])
        return list(self._rules["unknown"]) + [_line(x) for x in extra if isinstance(x, str)] \
            if isinstance(extra, list) else list(self._rules["unknown"])

    def _platform(self, platform):
        if platform is None:
            return None
        folded = str(platform).casefold()
        if folded not in self.platforms:
            raise UnknownPlatform(f"{self.id} does not list that platform; valid: {', '.join(self.platforms)}")
        return folded

    def _written_platform(self, platform):
        found = (self.served or {}).get("platform", {})
        found = found.get(platform) if isinstance(found, dict) else None
        if found is None and platform == "any":
            return None
        return found if isinstance(found, dict) else None

    def _claim(self):
        served = self.served
        if served is not None and isinstance(served.get("claim"), str) and served["claim"].strip():
            return served["claim"]
        if self.id in FIXED:
            return FIXED[self.id][:1].upper() + FIXED[self.id][1:] + "."
        sentence = self._rules["claim"].get(self.kind, "")
        return f"{sentence} ATT&CK name (data): {self.title}"

    def section(self, name, platform=None):
        """(the text, the sections that have none): the text is "" where there is nothing to say."""
        if name not in SECTIONS:
            raise UnknownSection(f"no section {str(name)[:40]!r}; valid: {', '.join(SECTIONS)}")
        platform = self._platform(platform)
        if name == "claim":
            return self._claim(), []
        if name == "proves":
            return self.proves, []
        if name == "evidence":
            lines = [f"{e['id']} ({'required' if e['required'] else 'optional'}): {e['what']}" for e in self.evidence]
            return "\n".join(lines), []
        if name == "unknown":
            return "\n".join(self.unknown), []
        served = self.served
        if served is None:
            return "", [name]
        if name in PER_PLATFORM:
            if platform is not None:
                text = (self._written_platform(platform) or {}).get(name, "")
                return (text, []) if isinstance(text, str) and text else ("", [name])
            blocks = [f"## {p}\n{(self._written_platform(p) or {}).get(name, '')}" for p in self.platforms
                      if isinstance((self._written_platform(p) or {}).get(name), str)
                      and (self._written_platform(p) or {}).get(name)]
            return ("\n\n".join(blocks), []) if blocks else ("", [name])
        if name == "cadence":
            days = served.get("cadence_days")
            return (str(days), []) if isinstance(days, int) and not isinstance(days, bool) else ("", [name])
        if name == "csf":
            refs = served.get("csf")
            return ("\n".join(str(r) for r in refs), []) if isinstance(refs, list) and refs else ("", [name])
        rows = served.get("source", [])
        texts = [" ".join(f"{k}: {v}" for k, v in sorted(row.items()) if k != "url") for row in rows if isinstance(row, dict)] \
            if isinstance(rows, list) else []
        return ("\n".join(texts), []) if texts else ("", [name])

    @property
    def missing(self):
        """The sections the item has nothing for, on every platform."""
        return tuple(name for name in SECTIONS if self.section(name)[1])


class Library:
    def __init__(self, data_dir=None):
        self.data_dir = Path(data_dir) if data_dir is not None else DATA
        self.problems, self.notes = [], []
        meta = _json(regular(self.data_dir / "attack" / "_meta.json", self.data_dir))
        self.attack_version = meta.get("attack_version") if isinstance(meta, dict) else None
        if not isinstance(meta, dict):
            self.problems.append("attack: _meta.json cannot be read")
        found = _json(regular(self.data_dir / "attack" / "index.json", self.data_dir))
        if not (isinstance(found, dict) and isinstance(found.get("mitigations"), dict)
                and isinstance(found.get("techniques"), dict)):
            self.problems.append("attack: index.json cannot be read")
            found = {"mitigations": {}, "techniques": {}}
        if (self.data_dir / "rules").is_symlink():
            raise Rejected("rules: the folder is a link, which is not followed, so the library is not loaded")
        self.screen = danger.load(self.data_dir)
        wrong = skeleton.problems(found, self.screen) if not self.problems else []
        if wrong:
            more = f" (and {len(wrong) - 3} more)" if len(wrong) > 3 else ""
            raise Rejected("the skeleton index fails its checks, so the library is not loaded: " + "; ".join(wrong[:3]) + more)
        if isinstance(meta, dict) and meta.get("sha256") != build.PIN:
            self.notes.append("attack: the index is not of the pinned ATT&CK file (re-pinned or edited)")
        self.index = {"mitigations": {k: v for k, v in found["mitigations"].items() if isinstance(v, dict)},
                      "techniques": {k: v for k, v in found["techniques"].items() if isinstance(v, dict)}}
        self.rules = {}
        for path in folder(self.data_dir / "rules", self.data_dir):
            raw = regular(path, self.data_dir)
            if raw is not None and path.suffix == ".toml":
                self.rules[path.name] = raw
        self.denied = _denied(self.rules.get("denied.toml"))
        self._rules = self._read_rules()
        author = (_toml(self.rules.get("kinds.toml")) or {}).get("author")
        self.rules_author = author if isinstance(author, str) else None
        self._link_problems()
        self._items = {}
        self.rules_sha256 = self._rules_hash()
        self._written = self._read_written()
        for item_id in self._all_ids():
            self._items[item_id] = self._item(item_id)
        self.content_sha256 = contract.sha256({"attack_version": self.attack_version,
                                               "items": {i: it.sha256 for i, it in self._items.items()}})

    def _link_problems(self):
        """A folder or a file of the data folder that is a link is never followed; check says so."""
        for sub in ("attack", "rules", "items", "records"):
            path = self.data_dir / sub
            if path.is_symlink() or (path.exists() and files_linked(path, self.data_dir)):
                self.problems.append(f"{sub}: the folder is a link, which is not followed")
            elif path.is_dir():
                self.problems += [f"{sub}: {entry.name[:60]}: the file is a link, which is not followed"
                                  for entry in sorted(path.iterdir()) if entry.is_symlink()]

    def _read_rules(self):
        evidence = _toml(self.rules.get("evidence.toml")) or {}
        kinds = _toml(self.rules.get("kinds.toml")) or {}
        words = evidence.get("words") if isinstance(evidence.get("words"), dict) else {}
        words = {k: v for k, v in words.items() if k in EVIDENCE and isinstance(v, str)}
        rows = [r for r in evidence.get("required", []) if isinstance(r, dict)] if isinstance(
            evidence.get("required"), list) else []
        required = [(tuple(r["items"]), tuple(r["words"])) for r in rows
                    if isinstance(r.get("items"), list) and isinstance(r.get("words"), list)]

        def need(item_id):
            for patterns, found in required:
                if any(item_id == p or (p.endswith("*") and item_id.startswith(p[:-1])) for p in patterns
                       if isinstance(p, str)):
                    return found
            return ()
        claim = kinds.get("claim") if isinstance(kinds.get("claim"), dict) else {}
        unknown = (kinds.get("unknown") or {}).get("lines", []) if isinstance(kinds.get("unknown"), dict) else []
        unknown = [u for u in unknown if isinstance(u, str)]
        hashes = {kind: {"claim": claim.get(kind), "unknown": unknown, "required": [
            [list(p), list(w)] for p, w in required if any(x.startswith(kind + ":") for x in p)],
            "words": {k: words[k] for k in sorted(words)}} for kind in ("state", "detect", "restore", "sustain")}
        return {"words": words, "required": need, "claim": claim, "unknown": unknown, "hash": hashes}

    def _rules_hash(self):
        """The one hash of the rules and the written items (design 9): the SHA-256 of the canonical JSON of {path: parsed
        content} over every .toml file under `rules/` and `items/`, the path relative to the data folder. A file that is
        not valid TOML counts by the hash of its bytes, so a change to it is still a change."""
        found = {}
        for sub in ("rules", "items"):
            for path in folder(self.data_dir / sub, self.data_dir):
                raw = regular(path, self.data_dir)
                if raw is None or path.suffix != ".toml":
                    continue
                parsed = _toml(raw)
                found[f"{sub}/{path.name}"] = parsed if parsed is not None else {"unreadable": hashlib.sha256(raw).hexdigest()}
        return contract.sha256(found)

    def _all_ids(self):
        ids = {f"state:{m}" for m in self.index["mitigations"] if skeleton.MITIGATION.fullmatch(m)}
        ids |= {f"detect:{t}" for t in self.index["techniques"] if skeleton.TECHNIQUE.fullmatch(t)}
        ids |= set(FIXED)
        return sorted(ids)

    def _read_written(self):
        """{ID: (parsed, problems, text)} for every file of items/ that names an ID of the library; a file that does not
        is a problem of the library, never served."""
        found = {}
        ids = set(self._all_ids())
        for path in folder(self.data_dir / "items", self.data_dir):
            match = FILE_ID.fullmatch(path.name)
            item_id = f"{match[1]}:{match[2]}" if match else None
            if item_id not in ids:
                self.problems.append(f"items: {path.name[:60]}: the file's name is not an ID of the library")
                continue
            raw = regular(path, self.data_dir)
            if raw is None:
                self.problems.append(f"items: {path.name[:60]}: the file is not a plain file, or is too large")
                continue
            text = raw.decode("utf-8", "replace")
            if len(raw) > checks.FILE_CAP:
                found[item_id] = (None, ["the file is too large"], text)
                continue
            data = _toml(raw)
            if data is None:
                found[item_id] = (None, ["the file is not valid TOML"], text)
                continue
            found[item_id] = (data, [], text)
        return found

    def _entry(self, item_id):
        if item_id.startswith("state:") and item_id[6:] in self.index["mitigations"]:
            return self.index["mitigations"][item_id[6:]]
        if item_id.startswith("detect:") and item_id[7:] in self.index["techniques"]:
            return self.index["techniques"][item_id[7:]]
        return None

    def _item(self, item_id):
        kind, subject = item_id.split(":", 1)
        entry = self._entry(item_id)
        if entry is not None:
            title = entry.get("name") if isinstance(entry.get("name"), str) else ""
            platforms = tuple(sorted({str(p).casefold() for p in entry.get("platforms", []) if isinstance(p, str)})) or ("any",)
        else:
            title, platforms = FIXED[item_id], ("any",)
        written, problems, text = self._written.get(item_id, (None, [], None))
        if written is not None:
            problems = checks.item_problems(written, item_id, self.index, self.denied, self.screen, self._rules)
        return Item(item_id, kind, subject, title, platforms, entry, written, problems, text, self._rules)

    def records(self, item_id):
        """The records of an item (or "rules") as {kind: [entries]}: `[[review]]` tables, in file order. A file that cannot
        be read gives no record, which is the cautious reading."""
        name = "rules.toml" if item_id == "rules" else file_name(item_id)
        found = _toml(regular(self.data_dir / "records" / name, self.data_dir))
        if not isinstance(found, dict):
            return {}
        return {kind: [row for row in rows if isinstance(row, dict)] for kind, rows in found.items()
                if isinstance(rows, list)}

    def ids(self):
        return tuple(self._items)

    def item(self, item_id):
        try:
            return self._items[item_id]
        except (KeyError, TypeError):
            raise UnknownId(str(item_id)[:40]) from None

    def nearest(self, text, n=3):
        return difflib.get_close_matches(str(text)[:40], self._items, n=n, cutoff=0.5)


def _json(raw):
    try:
        return json.loads(raw.decode("utf-8")) if raw is not None else None
    except (ValueError, RecursionError):
        return None


def _denied(raw):
    if raw is None:
        raw = (Path(__file__).resolve().parent / "data" / "rules" / "denied.toml").read_bytes()
    found = _toml(raw) or {}
    terms = found.get("terms", []) if isinstance(found, dict) else []
    return [t.casefold() for t in terms if isinstance(t, str) and t]
