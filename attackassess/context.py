"""The private overlay (design 8): what an organisation knows that the public library cannot.

`--context DIR`, else `FAMILY_PRIVATE_DIR`; the flag wins and `--context ""` is no folder. ASSESS opens one file,
`assess/binding.toml` of that folder, follows no link (every name is opened with O_NOFOLLOW and its kind is asked of the open
file), and writes nothing. The top level of the folder is only looked at, to say which of its parts this slice does not read.
Without a folder every output is byte for byte what it is with none.

A pack can only add caution (A21): it may show how and when a check is done (`how`, `window`), name who holds a role
(`approver_holder`), shorten a cadence and lengthen the monitoring period. It adds no step, edge or decision and changes no
gate, status, scope, order or text. A key that would relax anything refuses that item and changes nothing else. Text from a
pack is untrusted: one printable line, screened. A command is allowed in `how` only; a `how` that holds any other class of
design 7 (a word that changes something included) is left out and named under `context.refused`, and the plan is served.

Nothing is required: a folder with no binding, one that cannot be read, or one with a fault in an item gives the plain plan
with a note, never a refusal. No clock is read and no path is repeated in anything made here.
"""

import errno
import hashlib
import json
import os
import re
import stat
import tomllib
from pathlib import Path

from . import plan
from .model import ROLES
from .text import hides_format, one_line

FILE_CAP = 200_000       # bytes of binding.toml
DEPTH_CAP = 32
ITEM_CAP = 200           # items of one kind
TEXT_CAP = 300           # characters of one text
RELAXING = ("gate", "status", "action_effect", "effect", "result", "pass", "skip", "default", "required", "not_before")
KEYS = {"check": ("how", "window"), "role": ("holder",), "sustain": ("cadence_days", "monitor_days")}
FITS = ("generic", "partly-fitted", "fitted")
# the parts of the family's pack that this slice does not read: the name, and whether it is a folder
UNUSED = (("context.toml", False), ("acceptances.toml", False), ("proposals", True))
ITEM = re.compile(r"(state|detect|restore|sustain):[A-Za-z0-9][A-Za-z0-9._-]*")
PRIVATE_NOTE = "private: this plan holds text from your private folder; keep it out of any public place"
DAYS_SOURCE = "lengthened by the private context"


class Pack:
    """What was read of a folder. `how`, `window` and `holders` map an item or a role to one line of text; `cadence_days` and
    `monitor_days` are whole numbers or None. `sha256` is the hash of the bytes of `binding.toml` where it was read and was
    TOML; `fit` is completed when the pack is laid over a plan."""

    def __init__(self):
        self.how, self.window, self.holders = {}, {}, {}
        self.cadence_days = self.monitor_days = None
        self.sha256 = None
        self.fit = "generic"
        self.used, self.defaults, self.refused, self.unused, self.notes = [], [], [], [], []

    def block(self):
        """The `context` block of a plan this pack makes (design 5.4, 8): every list sorted, each text one line."""
        return {"pack_sha256": self.sha256, "fit": self.fit, "used": sorted(set(self.used)),
                "defaults": sorted(set(self.defaults)), "refused": sorted(set(self.refused)),
                "unused": sorted(set(self.unused)), "notes": sorted(set(self.notes))}


def find(flag, environ):
    """The context folder: the flag, else FAMILY_PRIVATE_DIR, else None. A flag that is given and empty (`--context ""`) says
    there is none and is never replaced by the variable. Whether the folder is there is for `read` to say."""
    if flag is not None:
        return Path(flag) if isinstance(flag, str) and flag else None
    given = environ.get("FAMILY_PRIVATE_DIR")
    return Path(given) if isinstance(given, str) and given else None


def _opened(make):
    """What `make` opens, or None where the name is not there, is a link, or is not what was asked for."""
    try:
        return make()
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOENT, errno.ENOTDIR, errno.ENXIO):
            return None
        raise


def _open_dir(name, parent=None):
    """A descriptor of a directory opened without following a link, from the open directory `parent` where one is given."""
    if parent is None:
        return _opened(lambda: os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC))
    return _opened(lambda: os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent))


def _open_plain(name, parent):
    """A descriptor of a file opened for reading without following a link, from the open directory `parent`."""
    return _opened(lambda: os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent))


def _read_file(name, parent):
    """The bytes of a regular file that is not a link, at most FILE_CAP + 1 of them; None where it is not one. The kind is
    asked of the open file, so no link swapped in between a check and the open is read."""
    fd = _open_plain(name, parent)
    if fd is None:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read(FILE_CAP + 1)
    finally:
        os.close(fd)


def _present(name, parent):
    """Whether `name` is there in the open directory (a link counts: it is listed, never followed)."""
    try:
        os.lstat(name, dir_fd=parent)
        return True
    except OSError:
        return False


def _depth(value, level=0):
    if level > DEPTH_CAP:
        return level
    if isinstance(value, dict):
        return max([_depth(v, level + 1) for v in value.values()] + [level + 1])
    if isinstance(value, list):
        return max([_depth(v, level + 1) for v in value] + [level + 1])
    return level


def _text(value, screen, pack, what, in_how=False):
    """One line, or None where the text is left out (the reason is stated under `refused`, a cut under `notes`). Every class of
    design 7 withholds a text; in `how` alone a command shape is allowed."""
    if not isinstance(value, str) or not value.strip():
        pack.refused.append(f"{what}: it is no text, so it is left out")
        return None
    line, cut = one_line(value, TEXT_CAP)
    if cut:
        pack.notes.append(f"{what}: the text is cut at {TEXT_CAP} characters")
    classes = screen.classes(line, field="how" if in_how else "input", hidden=hides_format(value))
    held = [c for c in classes if not (in_how and c == "command-shape")]
    if held:
        pack.refused.append(f"{what}: withheld by the screen ({held[0]})")
        return None
    return line


def _relaxing(item, pack, what):
    keys = [k for k in RELAXING if k in item]
    if keys:
        pack.refused.append(f"{what}: the key {keys[0]} would relax a rule, so the item is refused")
    return bool(keys)


def _table(data, name):
    found = data.get(name, {})
    return found if isinstance(found, dict) else {}


def _capped(rows, pack, kind):
    """The first ITEM_CAP rows; what is past the cap is counted in a note, never dropped without a word."""
    if len(rows) > ITEM_CAP:
        pack.notes.append(f"{len(rows) - ITEM_CAP} {kind} item(s) past the cap of {ITEM_CAP} are left out")
    return rows[:ITEM_CAP]


def read(folder, library, screen=None):
    """The Pack of a context folder. Never raises for what is wrong or missing: the plain plan is what is then made."""
    pack = Pack()
    root = Path(folder)
    top = _open_dir(root)
    if top is None:
        pack.notes.append("the context folder is not a folder, or is a link: nothing is read")
        return pack
    try:
        for name, is_folder in UNUSED:
            if _present(name, top):
                pack.unused.append(f"{name}: not read in this slice")
        here = _open_dir("assess", top)
        if here is None:
            pack.notes.append("assess is a link, which is not read through" if _present("assess", top)
                              and stat.S_ISLNK(os.lstat("assess", dir_fd=top).st_mode)
                              else "the folder has no assess/ part: the plan is the plain one")
            return pack
        try:
            try:
                raw = _read_file("binding.toml", here)
            except OSError:
                raw = None
            if raw is None:
                pack.notes.append("assess/binding.toml is not there, is a link or is no plain file: the plan is the plain one")
                return pack
        finally:
            os.close(here)
    finally:
        os.close(top)
    if len(raw) > FILE_CAP:
        pack.notes.append(f"assess/binding.toml is over {FILE_CAP} bytes and is left out")
        return pack
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        pack.notes.append("assess/binding.toml is not valid TOML in UTF-8 and is left out")
        return pack
    if _depth(data) > DEPTH_CAP:
        pack.notes.append(f"assess/binding.toml is nested over {DEPTH_CAP} levels and is left out")
        return pack
    pack.sha256 = hashlib.sha256(raw).hexdigest()
    _checks(data, library, screen or library.screen, pack)
    _roles(data, screen or library.screen, pack)
    _sustain(data, library, pack)
    return pack


def _checks(data, library, screen, pack):
    known = set(library.ids())
    for item_id, item in _capped(sorted(_table(data, "check").items(), key=lambda kv: str(kv[0])), pack, "check"):
        what = f"check {item_id}" if isinstance(item_id, str) and ITEM.fullmatch(item_id) else "a check item"
        if not (isinstance(item_id, str) and item_id in known):
            pack.refused.append(f"{what}: no item has this ID, so the item is left out")
            continue
        if not isinstance(item, dict):
            pack.refused.append(f"{what}: the item is no table")
            continue
        if _relaxing(item, pack, what):
            continue
        if any(k not in KEYS["check"] for k in item):
            pack.notes.append(f"{what}: a key this slice does not know is ignored")
        if "how" in item:
            said = _text(item["how"], screen, pack, f"how of {item_id}", in_how=True)
            if said:
                pack.how[item_id] = said
        if "window" in item:
            said = _text(item["window"], screen, pack, f"window of {item_id}")
            if said:
                pack.window[item_id] = said


def _roles(data, screen, pack):
    for role, item in _capped(sorted(_table(data, "role").items(), key=lambda kv: str(kv[0])), pack, "role"):
        what = f"role {role}" if role in ROLES else "a role item"
        if role not in ROLES:
            pack.refused.append(f"{what}: it is no role of the plan, so the item is left out")
        elif not isinstance(item, dict):
            pack.refused.append(f"{what}: the item is no table")
        elif not _relaxing(item, pack, what):
            said = _text(item.get("holder"), screen, pack, f"holder of {role}")
            if said:
                pack.holders[role] = said


def _sustain(data, library, pack):
    item = data.get("sustain")
    if item is None:
        return
    if not isinstance(item, dict):
        pack.refused.append("sustain: the item is no table")
        return
    if _relaxing(item, pack, "sustain"):
        return
    rules = _rules(library)
    days = item.get("cadence_days")
    if days is not None:
        if type(days) is not int or days < 1:
            pack.refused.append("cadence_days: it is not a whole number of days from 1")
        elif days > rules.longest_cadence():
            pack.refused.append(f"cadence_days: {days} days is longer than the rules' {rules.longest_cadence()}, "
                                "which a pack may not do")
        else:
            pack.cadence_days = days
    days = item.get("monitor_days")
    if days is not None:
        most, usual = rules.most_days(), rules.monitor_days()[0]
        if type(days) is not int or days < 1 or days > most:
            pack.refused.append(f"monitor_days: it is not a whole number of days from 1 to {most}")
        elif days < usual:
            pack.refused.append(f"monitor_days: {days} days is shorter than the rules' {usual}, which a pack may not do")
        else:
            pack.monitor_days = days


_RULES = {}


def _rules(library):
    key = (str(library.data_dir), library.content_sha256)
    if key not in _RULES:
        from . import rules as rule_files
        _RULES[key] = rule_files.load(library)
    return _RULES[key]


# ---------------------------------------------------------------- laying a pack over a plan

def lay(made, pack):
    """The plan with the pack laid over it: pure, and only ever more cautious (A21). Adds `how` and `window` to the steps of an
    item the pack names, `approver_holder` where it names the role, a shorter cadence, a longer period and the `context` block.
    It adds no step, edge or decision, and changes nothing else (design 8)."""
    found = json.loads(json.dumps(made))
    used, defaults, refused, notes = [], [], list(pack.refused), list(pack.notes)
    steps = found["steps"]
    items = sorted({s["item"] for s in steps if s["item"] is not None})
    for item in items:
        if item in pack.how or item in pack.window:
            for s in steps:
                if s["item"] == item:
                    if item in pack.how:
                        s["how"] = pack.how[item]
                    if item in pack.window:
                        s["window"] = pack.window[item]
            used += [f"how of {item}"] if item in pack.how else []
            used += [f"window of {item}"] if item in pack.window else []
    notes += [f"how of {i}: no check of the plan has this item" for i in sorted(pack.how) if i not in items]
    notes += [f"window of {i}: no check of the plan has this item" for i in sorted(pack.window) if i not in items]
    for role in sorted(pack.holders):
        held = [s for s in steps if s["approver"] == role]
        for s in held:
            s["approver_holder"] = pack.holders[role]
        if held:
            used.append(f"holder of {role}")
        else:
            notes.append(f"holder of {role}: no check of the plan has this approver")
    shortened = []
    if pack.cadence_days is not None:
        for s in steps:
            if s["cadence"] is not None and pack.cadence_days < s["cadence"]["days"]:
                s["cadence"] = {"days": pack.cadence_days,
                                "why": f"checked again every {pack.cadence_days} days; shortened by the private context"}
                shortened.append(s["id"])
        if shortened:
            used.append(f"{len(shortened)} cadence{'' if len(shortened) == 1 else 's'} shortened to {pack.cadence_days} days")
        else:
            notes.append(f"cadence_days: no cadence of the plan is longer than {pack.cadence_days} days, so none is changed")
    lengthened = False
    if pack.monitor_days is not None:
        period = found["period"]
        if period is None:
            notes.append("monitor_days: the plan has no monitoring period, so none is lengthened")
        elif pack.monitor_days < period["days"]:
            refused.append(f"monitor_days: {pack.monitor_days} days is shorter than the plan's {period['days']}, "
                           "which a pack may not do")
        elif pack.monitor_days == period["days"]:
            notes.append(f"monitor_days: the plan's period is already {period['days']} days, so it is not changed")
        else:
            if period["not_before"] is not None:
                period["not_before"] = plan.date_after(period["not_before"], pack.monitor_days - period["days"])
                if found["handover"].get("clear") is not None:
                    found["handover"]["clear"]["not_before"] = period["not_before"]
            period["days"], period["days_source"] = pack.monitor_days, DAYS_SOURCE
            used.append(f"the period lengthened to {pack.monitor_days} days")
            lengthened = True
    applied = bool(used)
    said = sum(1 for i in items if i in pack.how)
    if items and said < len(items):
        defaults.append(f"how: not said here for {len(items) - said} of {len(items)} items (null)")
    if not any("holder of" in u for u in used):
        defaults.append("approver_holder: the role's title only")
    if not shortened:
        defaults.append("cadence: the rules'")
    if not lengthened:
        defaults.append("period: the plan's")
    block = {"pack_sha256": pack.sha256 if applied else None,
             "fit": ("fitted" if items and said == len(items) and all(i in pack.window for i in items)
                     else "partly-fitted" if applied else "generic"),
             "used": sorted(set(used)), "defaults": sorted(set(defaults)), "refused": sorted(set(refused)),
             "unused": sorted(set(pack.unused)), "notes": sorted(set(notes))}
    if block["pack_sha256"] is not None:
        block["notes"] = sorted(set(block["notes"] + [PRIVATE_NOTE]))
    found["context"] = block
    pack.fit, pack.used, pack.defaults, pack.refused, pack.notes = block["fit"], block["used"], block["defaults"], \
        block["refused"], block["notes"]
    return plan.seal(found)
