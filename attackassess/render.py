"""The text of an answer, for a person: the same facts the JSON answer holds, one line first that says how far to trust them."""

from . import status
from .model import SECTIONS


def status_line(item, records, platform=None):
    words = status.words_of(item, records)
    if platform:
        return f"status: {words[platform]} ({platform})"
    return "status: " + ", ".join(f"{p}={w}" for p, w in words.items())


def whole(item, platform=None):
    """(every section that has something to say, headed; the sections that have none)."""
    blocks, missing = [], []
    for name in SECTIONS:
        text, absent = item.section(name, platform)
        if absent:
            missing += absent
        else:
            blocks.append(f"## {name}\n{text}")
    return "\n\n".join(blocks), missing


def get_text(item, records, platform, text, missing):
    out = [status_line(item, records, platform)]
    for problem in item.problems[:3]:
        out.append(f"note: the written file fails its checks, so the skeleton is served: {problem}")
    out.append(text if text else f"nothing is written yet for: {', '.join(missing)}")
    return "\n".join(out)


def list_text(library, found):
    return "\n".join(f"{item_id} {library.item(item_id).title}" for item_id in found)


def gaps_text(library, found, by_kind):
    lines = [f"{kind}: {count}" for kind, count in by_kind.items()]
    return "\n".join(lines + [f"{item_id} {library.item(item_id).title}" for item_id in found])
