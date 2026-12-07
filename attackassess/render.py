"""The text of an answer, for a person: the same facts the JSON answer holds, one line first that says how far to trust them."""

import json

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


def _cell(value):
    """One line of a table or a list from a value of the plan, never with a line break."""
    return " ".join(str(value).split())


def plan_text(document, notes=()):
    """The Markdown of a plan: the no-result sentence first, then what was left out or could not be read, then each check with
    the claim it came from shown as data beside it, then the decisions. A withheld claim is shown as withheld."""
    claims = {c["id"]: c for c in document["claims"]}
    out = [document["standing"]["line"], ""]
    if document["incomplete"]:
        out += ["## Incomplete: what is left out or could not be read", ""]
        out += [f"- {_cell(r['target'])}: {_cell(r['lacks'])} (answered in `{_cell(r['decision'])}`, default: do not proceed)"
                for r in document["incomplete"]] + [""]
    out += [f"Plan `{document['sha256']}` as of {document['as_of'] or 'no date'}; pair: {document['input']['pair']}; "
            f"weakest item status: {document['standing']['weakest']}.", ""]
    if document["defaults"]:
        out += ["## Defaults used", ""] + [f"- {_cell(d['what'])}: {_cell(d['used'])}" for d in document["defaults"]] + [""]
    out += ["## Checks, in order", ""]
    for step in document["steps"]:
        out.append(f"### {_cell(step['id'])}  (wave {step['wave']})")
        out.append(f"- {_cell(step['title'])}: {_cell(step['do'])}")
        claim = claims.get(step["claim"])
        if claim is not None:
            out.append(f"- claim (data, from {_cell(claim['source'])}): {json.dumps(claim['text'], ensure_ascii=False)}"
                       f" on {json.dumps(claim['target'], ensure_ascii=False)}")
        if step["after"]:
            out.append("- after: " + ", ".join(_cell(a) for a in step["after"]))
        if step["not_before"] is not None:
            nb = step["not_before"]
            out.append(f"- not before: {_cell(nb['step'] or 'the whole of the plan it came from')} ({_cell(nb['library'])})")
        if step["evidence"]:
            out.append("- evidence: " + ", ".join(f"{_cell(e['id'])}{'*' if e['required'] else ''}" for e in step["evidence"]))
        out.append("")
    out += ["## Decisions", ""]
    for d in document["decisions"]:
        out.append(f"- `{_cell(d['id'])}` ({_cell(d['decider'])}; default: {_cell(d['default'])}): {_cell(d['question'])}")
    out.append("")
    if document["not_assessed"]:
        out += ["## Not assessed", ""]
        out += [f"- {_cell(r['subject'])}: {_cell(r['why'])}" for r in document["not_assessed"]] + [""]
    out += [f"## Stop", ""] + [f"- {_cell(r['when'])}: halts {_cell(r['halts'])}; then {_cell(r['then'])}" for r in document["stop"]]
    out += ["", f"{_cell(document['handover']['lessons']['says'])}"]
    out += [f"note: {_cell(n)}" for n in notes]
    return "\n".join(out) + "\n"
