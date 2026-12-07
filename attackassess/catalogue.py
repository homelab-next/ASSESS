"""ASSESS's items as a library-catalogue/1 snapshot, for another library to match its tasks against.

One item per ID: its title, the sections it has something in, the status of each platform, a hash of what the item is made
of, the effect of carrying the check out, and what it proves. It holds no section's text and reads no folder but the data
folder, so nothing private can reach it. Nothing in it comes from the clock or the machine: the same data folder gives the
same bytes. An item that fails its checks is left out, and the command exits 3.
"""

import re
import sys

from . import __version__, contract, status
from .model import EFFECTS, SECTIONS

SCHEMA = "library-catalogue/1"
_DATE = re.compile(r"(\d{4})-(\d{2})-(\d{2})")


def _real_day(text):
    """Whether the text is a day of the calendar (the proleptic Gregorian one), not only shaped like one."""
    found = _DATE.fullmatch(text) if isinstance(text, str) else None
    if not found:
        return False
    year, month, day = (int(g) for g in found.groups())
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    last = (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[month - 1] if 1 <= month <= 12 else 0
    return year >= 1 and 1 <= day <= last


def action_effect(item):
    """The effect of carrying the check out: its own word, and `destructive` for a word the code does not know."""
    return item.effect if item.effect in EFFECTS else "destructive"


def rejected(library):
    """The IDs of the items that fail their checks."""
    return [i for i in library.ids() if library.item(i).problems]


def _item(library, item_id):
    item = library.item(item_id)
    return {"id": item_id, "kind": item.kind, "title": item.title,
            "sections": [name for name in SECTIONS if not item.section(name)[1]],
            "status": status.words_of(item, library.records(item_id)),
            # the hash a review or a result names, so a record can be joined to its item
            "sha256": item.sha256, "action_effect": action_effect(item), "proves": item.proves}


def build(library, date=None):
    """The snapshot. date: the day the snapshot says it was taken; left out when none is given. content_sha256 is of
    everything else but that date."""
    if date is not None and not _real_day(date):
        raise ValueError("a date is a real day, YYYY-MM-DD")
    bad = set(rejected(library))
    items = [_item(library, i) for i in library.ids() if i not in bad]
    found = {"schema": SCHEMA, "library": contract.TOKEN, "version": __version__, "items": items, "vocab": {}}
    found["content_sha256"] = contract.sha256(found)
    if date is not None:
        found["taken"] = date
    return found


def run(library, args, emit):
    """The catalogue command: exit 3 where an item is left out."""
    try:
        found = build(library, args.date)
    except ValueError as error:
        print(f"assessplan: {error}", file=sys.stderr)
        return 2
    emit(found)
    left = rejected(library)
    if left:
        print(f"assessplan: items rejected and left out, run check: {', '.join(left)}", file=sys.stderr)
        return 3
    return 0
