"""Generate the skeleton index of every ATT&CK mitigation and technique from MITRE's STIX file, given by path.

    python3 -m attackassess.build --source FILE [--out DIR] [--repin]

Nothing is downloaded: a person fetches the pinned file. The input is data only: it is parsed as JSON, never run. Names
and IDs are kept and no description of MITRE's is: none can reach a step. A file whose SHA-256 is not the pinned one is
refused, and nothing is written, unless --repin is given; that prints the new hash, to put in PIN.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

from . import skeleton
from .text import one_line

# the SHA-256 of the pinned file (ATT&CK 20.1), the one HUNT and HARDEN pin
PIN = "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5"
# where the file is published: a text only, never fetched by anything here
URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json"
DEFAULT_OUT = Path(__file__).resolve().parent / "data" / "attack"

MITIGATION, TECHNIQUE = skeleton.MITIGATION, skeleton.TECHNIQUE
PLATFORM = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._/-]{0,39}")
TACTIC = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")


def _live(obj):
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def _external_id(obj):
    for ref in obj.get("external_references", []):
        if str(ref.get("source_name", "")).startswith("mitre") and ref.get("external_id"):
            return ref["external_id"]
    return None


def _id(obj, shape, what):
    value = _external_id(obj)
    if not isinstance(value, str) or not shape.fullmatch(value):
        raise ValueError(f"not a {what} ID: {str(value)[:40]!r}")
    return value


def _word(value, shape, what):
    if not isinstance(value, str) or not shape.fullmatch(value):
        raise ValueError(f"not a plain {what}: {str(value)[:40]!r}")
    return value


def index(bundle):
    """{"mitigations": {ID: {name, platforms, techniques}}, "techniques": {ID: {name, platforms, tactics, mitigations}}}.

    Live means not revoked and not deprecated, for the mitigation, the technique and the relationship. Every list is
    sorted. A name is kept as MITRE wrote it, as one printable line: the file is the pinned public one and the library
    checks what it loads (`skeleton`); the input screen is for text that came from elsewhere."""
    objects = bundle["objects"]
    by_id = {o["id"]: o for o in objects}

    def name(obj):
        return one_line(obj.get("name"), 300)[0]

    techniques = {}
    for obj in objects:
        if obj["type"] == "attack-pattern" and _live(obj):
            number = _id(obj, TECHNIQUE, "technique")
            techniques[obj["id"]] = (number, {
                "name": name(obj),
                "platforms": sorted({_word(p, PLATFORM, "platform") for p in obj.get("x_mitre_platforms", [])}),
                "tactics": sorted({_word(p["phase_name"], TACTIC, "tactic") for p in obj.get("kill_chain_phases", [])
                                   if p.get("kill_chain_name") == "mitre-attack"}),
                "mitigations": set()})
    mitigations = {}
    for obj in objects:
        if obj["type"] == "course-of-action" and _live(obj):
            number = _id(obj, MITIGATION, "mitigation")
            mitigations[obj["id"]] = (number, {"name": name(obj), "platforms": set(), "techniques": set()})
    for rel in objects:
        if rel["type"] != "relationship" or rel.get("relationship_type") != "mitigates" or not _live(rel):
            continue
        source, target = mitigations.get(rel["source_ref"]), techniques.get(rel["target_ref"])
        if source is None or target is None or by_id.get(rel["source_ref"]) is None:
            continue
        source[1]["techniques"].add(target[0])
        source[1]["platforms"] |= set(target[1]["platforms"])
        target[1]["mitigations"].add(source[0])
    out = {"mitigations": {}, "techniques": {}}
    for number, entry in sorted(mitigations.values(), key=lambda pair: pair[0]):
        out["mitigations"][number] = {"name": entry["name"], "platforms": sorted(entry["platforms"]),
                                      "techniques": sorted(entry["techniques"])}
    for number, entry in sorted(techniques.values(), key=lambda pair: pair[0]):
        out["techniques"][number] = {**entry, "mitigations": sorted(entry["mitigations"])}
    return out


def meta(bundle, data, found):
    version = next((o.get("x_mitre_version") for o in bundle["objects"] if o["type"] == "x-mitre-collection"), None)
    copyright_line = next((o["definition"]["statement"] for o in bundle["objects"]
                           if o["type"] == "marking-definition" and "statement" in o.get("definition", {})), None)
    return {"attack_version": version, "copyright": copyright_line,
            "mitigations": len(found["mitigations"]), "techniques": len(found["techniques"]),
            "pairs": sum(len(m["techniques"]) for m in found["mitigations"].values()),
            "sha256": hashlib.sha256(data).hexdigest(), "source_url": URL}


def _dump(path, value):
    path.write_bytes((json.dumps(value, ensure_ascii=False, indent=1, sort_keys=True) + "\n").encode("utf-8"))


def write(found, meta, outdir):
    """Write index.json and _meta.json."""
    for number in found["mitigations"]:
        if not MITIGATION.fullmatch(str(number)):
            raise ValueError(f"not a mitigation ID: {str(number)[:40]!r}")
    for number in found["techniques"]:
        if not TECHNIQUE.fullmatch(str(number)):
            raise ValueError(f"not a technique ID: {str(number)[:40]!r}")
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    _dump(outdir / "index.json", found)
    _dump(outdir / "_meta.json", meta)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python3 -m attackassess.build", description=__doc__.splitlines()[0])
    parser.add_argument("--source", required=True, help="the STIX file, fetched by a person")
    parser.add_argument("--out", help="the folder for the index (the package's own by default)")
    parser.add_argument("--repin", action="store_true", help="accept a file that is not the pinned one, and print its hash")
    args = parser.parse_args(argv)
    try:
        data = Path(args.source).read_bytes()
    except OSError:
        print("assessplan build: the source file cannot be read", file=sys.stderr)
        return 2
    digest = hashlib.sha256(data).hexdigest()
    if digest != PIN and not args.repin:
        print("assessplan build: the file is not the pinned one; nothing was written (--repin accepts another)",
              file=sys.stderr)
        return 1
    try:
        bundle = json.loads(data.decode("utf-8"))
        found = index(bundle)
        described = meta(bundle, data, found)
        out = args.out or DEFAULT_OUT
        write(found, described, out)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        print(f"assessplan build: the file cannot be used: {type(error).__name__}", file=sys.stderr)
        return 2
    if args.repin and digest != PIN:
        print(f"sha256 {digest}")
    print(f"{len(found['mitigations'])} mitigations, {len(found['techniques'])} techniques, ATT&CK {described['attack_version']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
