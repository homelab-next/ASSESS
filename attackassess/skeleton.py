"""The skeleton index checked on load: what the library serves as ATT&CK data is a fixed shape of fixed words.

The index is hash-pinned public reference data, so a name is stored as MITRE wrote it and the input screen does not
withhold it. What is checked here is that nothing else has been put into the file: every ID is of its shape, every name is
one printable line that holds no instruction, no fetch and no hidden letters, and every platform and tactic is a word of
a fixed vocabulary. A file that fails is refused whole.
"""

import re

from .text import one_line

MITIGATION = re.compile(r"M[0-9]{4}")
TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
PLATFORMS = ("Containers", "ESXi", "IaaS", "Identity Provider", "Linux", "Network Devices", "Office Suite", "PRE", "SaaS",
             "Windows", "macOS")
TACTICS = ("collection", "command-and-control", "credential-access", "defense-impairment", "discovery", "execution",
           "exfiltration", "impact", "initial-access", "lateral-movement", "persistence", "privilege-escalation",
           "reconnaissance", "resource-development", "stealth")
NAME_CAP = 300
# a name of a technique may be a program or an action (PowerShell, Disk Wipe); these classes are no part of a name
REFUSED_IN_A_NAME = ("fetch-and-run", "obscured", "instruction", "grants-access")
ENTRY_KEYS = {"mitigations": {"name", "platforms", "techniques"}, "techniques": {"name", "platforms", "tactics", "mitigations"}}
SHAPE = {"mitigations": MITIGATION, "techniques": TECHNIQUE}
OTHER = {"mitigations": "techniques", "techniques": "mitigations"}


def _short(value):
    return repr(str(value)[:30])


def _words(entry, key, vocabulary, where, out):
    found = entry.get(key)
    if not isinstance(found, list) or any(not isinstance(w, str) or w not in vocabulary for w in found):
        out.append(f"{where}: {key} must be a list of words of the fixed list")
    elif found != sorted(set(found)):
        out.append(f"{where}: {key} must be sorted and without a repeat")


def problems(found, screen):
    """What is wrong with a parsed index, one line each; [] for a sound one. No line holds more than 30 characters of the
    text that is wrong."""
    out = []
    if not isinstance(found, dict) or set(found) != {"mitigations", "techniques"}:
        return ["the index must hold mitigations and techniques and nothing else"]
    for group, entries in found.items():
        if not isinstance(entries, dict):
            out.append(f"{group}: must be a table")
            continue
        for number, entry in entries.items():
            where = f"{group} {_short(number)}"
            if not isinstance(number, str) or not SHAPE[group].fullmatch(number):
                out.append(f"{where}: not an ID of its shape")
                continue
            if not isinstance(entry, dict):
                out.append(f"{where}: must be a table")
                continue
            if set(entry) != ENTRY_KEYS[group]:
                out.append(f"{where}: its keys are not the fixed ones")
            name = entry.get("name")
            if not isinstance(name, str) or not name or one_line(name, NAME_CAP) != (name, False):
                out.append(f"{where}: the name must be one printable line")
            else:
                held = [c for c in screen.classes(name) if c in REFUSED_IN_A_NAME]
                if held:
                    out.append(f"{where}: the name holds {held[0]}")
            _words(entry, "platforms", PLATFORMS, where, out)
            if group == "techniques":
                _words(entry, "tactics", TACTICS, where, out)
            other = OTHER[group]
            key = "techniques" if group == "mitigations" else "mitigations"
            refs = entry.get(key)
            if not isinstance(refs, list) or any(
                    not isinstance(r, str) or not SHAPE[other].fullmatch(r) or r not in found.get(other, {}) for r in refs):
                out.append(f"{where}: {key} must be a list of IDs the index has")
    return out
