"""The assessplan command: get one item or one part of it, list items, list those with nothing written, check the written
files, print the hash a review names, write the catalogue, say what the library emits.

With --json a command prints one library-answer/1 (or the catalogue or describe document) and nothing else; a command line
that cannot be read is then answered with the error unknown-argument. ASSESS only reads: nothing is written, run or fetched.

Exit 0; 1 for a failed check; 2 for input it does not know; 3 for a document printed with something left out.
"""

import argparse
import json
import os
import re
import sys
import traceback

from pathlib import Path

from . import context, contract, files, handback, improvement, render, results, serve, standing, status, text
from .library import Library, UnknownId, UnknownPlatform, UnknownSection
from .intake import MAX_BYTES
from .model import KINDS, SECTIONS, STATUSES, BadInput, Rejected

PLAN_BYTES = 16 * 1024 * 1024

COMMANDS = ("get", "list", "gaps", "hash", "check", "catalogue", "describe", "plan", "lint", "handover", "result", "scenarios",
            "fold", "handback", "improvement")
NOTE_CAP = 3
# the result files one fold reads: no executor writes more than a file for each check, and a plan holds under 3,000
RECORD_CAP = 5000


# the answers; the MCP server answers with these too

def get_answer(item, records, section, platform, body, missing, private=False, cut=False):
    data = {"id": item.id, "title": item.title, "kind": item.kind, "section": section, "platform": platform, "text": body,
            "missing": missing, "sha256": item.sha256}
    words = {p: w for p, w in status.words_of(item, records).items() if platform is None or p == platform}
    notes = [f"the written file fails its checks, so the skeleton is served: {p}" for p in item.problems[:NOTE_CAP]]
    return contract.answer("get", data, trust=contract.trust(words, "platform", render.status_line(item, records, platform)),
                           notes=notes, private=private, cut=cut)


def list_answer(library, found, platform=None, limit=None, private=False):
    items = []
    for item_id in found[:limit]:
        item = library.item(item_id)
        words = status.words_of(item, library.records(item_id))
        items.append({"id": item_id, "kind": item.kind, "title": item.title,
                      "status": {p: w for p, w in words.items() if platform is None or p == platform}})
    more = len(found) - len(items)
    return contract.answer("list", {"total": len(found), "items": items, "more": more}, cut=more > 0, private=private)


def counts_by_kind(library, found):
    return {kind: sum(1 for i in found if library.item(i).kind == kind) for kind in KINDS}


def gaps_answer(library, found, limit=None, private=False):
    items = [{"id": i, "kind": library.item(i).kind, "title": library.item(i).title} for i in found[:limit]]
    more = len(found) - len(items)
    return contract.answer("gaps", {"total": len(found), "by_kind": counts_by_kind(library, found), "items": items,
                                    "more": more}, cut=more > 0, private=private)


def one_of(value, reading, what):
    """What a filter names, read as its ID shape; ValueError where it is none."""
    found = reading(value)
    if found is None:
        raise ValueError(f"not {what} ID: {str(value)[:40]!r}")
    return found


def listed(library, kind=None, technique=None, mitigation=None, wanted=None, platform=None):
    """The IDs of the items that match every filter given."""
    if kind is not None and kind not in KINDS:
        raise ValueError(f"unknown kind {str(kind)[:30]!r}; valid: {', '.join(KINDS)}")
    if wanted is not None and wanted not in STATUSES:
        raise ValueError(f"unknown status {str(wanted)[:30]!r}; valid: {', '.join(STATUSES)}")
    folded = platform.casefold() if platform is not None else None
    if folded is not None:
        known = sorted({p for i in library.ids() for p in library.item(i).platforms})
        if folded not in known:
            raise UnknownPlatform(f"no item lists that platform; valid: {', '.join(known)}")
    keep = None
    if technique is not None:
        number = one_of(technique, text.technique, "a technique")
        entry = library.index["techniques"].get(number)
        keep = {f"detect:{number}"} | {f"state:{m}" for m in (entry or {}).get("mitigations", [])}
    if mitigation is not None:
        number = one_of(mitigation, text.mitigation, "a mitigation")
        keep = (keep if keep is not None else {f"state:{number}"}) & {f"state:{number}"}
    found = []
    for item_id in library.ids():
        item = library.item(item_id)
        if keep is not None and item_id not in keep:
            continue
        if kind is not None and item.kind != kind:
            continue
        if folded is not None and folded not in item.platforms:
            continue
        if wanted is not None:
            words = status.words_of(item, library.records(item_id))
            if wanted not in [w for p, w in words.items() if folded is None or p == folded]:
                continue
        found.append(item_id)
    return found


def unwritten(library):
    """The IDs of the items at `skeleton` on every platform: nothing is written for them, or what is written fails."""
    return [i for i in library.ids() if library.item(i).served is None]


def problems_of(library):
    """["<ID>: what is wrong", ...] over every written file; never a path."""
    found = []
    for item_id in library.ids():
        found += [f"{item_id}: {p}" for p in library.item(item_id).problems]
    return found + list(library.problems)


def record_lines(library):
    """(problems, notes) about the review records: a record that names a hash matching nothing is a problem; one that
    matches is a note that nothing authenticates it, so it counts for nothing (a review is a claim written in a file)."""
    problems, notes = [], []
    for subject in ("rules",) + library.ids():
        current = library.rules_sha256 if subject == "rules" else library.item(subject).sha256
        for kind, rows in library.records(subject).items():
            for row in rows:
                if row.get("sha256") != current:
                    problems.append(f"records: {subject}: a {kind} names a hash that matches nothing here "
                                    f"(`hash {subject}` prints the one to name)")
                else:
                    notes.append(f"records: {subject}: a {kind} of the current hash is ignored: no record is "
                                 "authenticated in this slice, so nothing is reviewed")
    return problems, sorted(set(notes))


def hash_answer(library, item_id, private=False):
    """The hash a review names: of an item, or of `rules` (the plan's `rules_sha256`)."""
    if item_id == "rules":
        return contract.answer("hash", {"id": "rules", "sha256": library.rules_sha256}, private=private)
    item = library.item(item_id)
    return contract.answer("hash", {"id": item.id, "sha256": item.sha256}, private=private)


def check_answer(library, private=False):
    """(the answer, the exit code) of a check over every written file and record."""
    problems = problems_of(library)
    found, notes = record_lines(library)
    notes = sorted(set(notes) | set(library.notes))
    problems += found
    if problems:
        return contract.failure("check", "rejected", "a written file fails its checks", problems=problems, notes=notes,
                                private=private), 1
    written = sum(library.item(i).written is not None for i in library.ids())
    return contract.answer("check", {"problems": [], "items": len(library.ids()), "written": written}, notes=notes,
                           private=private), 0


# the commands

def read(library, args):
    """(the item, the platform in lower case or None, the missing sections, the text) of a get."""
    item = library.item(args.id)
    platform = args.platform.casefold() if args.platform is not None else None
    if args.section is not None:
        body, missing = item.section(args.section, platform)
    else:
        item.section("claim", platform)      # raises UnknownPlatform with the valid ones
        body, missing = render.whole(item, platform)
    return item, platform, missing, body


def run_get(library, args, private):
    item, platform, missing, body = read(library, args)
    records = library.records(item.id)
    if args.json:
        return get_answer(item, records, args.section, platform, body, missing, private), 0
    print(render.get_text(item, records, platform, body, missing))
    return None, 0


def run_list(library, args, private):
    found = listed(library, args.kind, args.technique, args.mitigation, args.status, args.platform)
    if args.json:
        return list_answer(library, found, args.platform.casefold() if args.platform else None, private=private), 0
    if found:
        print(render.list_text(library, found))
    return None, 0


def run_gaps(library, args, private):
    found = unwritten(library)
    if args.json:
        return gaps_answer(library, found, private=private), 0
    print(render.gaps_text(library, found, counts_by_kind(library, found)))
    return None, 0


def run_hash(library, args, private):
    if args.json:
        return hash_answer(library, args.id, private), 0
    print(f'sha256 = "{library.rules_sha256 if args.id == "rules" else library.item(args.id).sha256}"')
    return None, 0


def run_check(library, args, private):
    document, code = check_answer(library, private)
    if args.json:
        return document, code
    problems = document.get("error", {}).get("problems", [])
    print("\n".join(problems) or "clean")
    for note in document["notes"]:
        print(f"note: {note}")
    return None, code


def read_file(path, what, limit=MAX_BYTES):
    """The bytes of an input file (at most `limit` and one more, so a longer one is seen as over it), or BadInput saying which
    input could not be read (never the path). An input file is read up to 16 MB, a plan file up to 16 MiB (design 1.3)."""
    if path is None:
        return None
    try:
        with open(path, "rb") as handle:
            raw = handle.read(limit + 1)
    except (OSError, ValueError):
        raise BadInput(f"{what} cannot be read") from None
    return raw


def inputs_of(args):
    return read_file(getattr(args, "source", None), "the --from file"), read_file(getattr(args, "harden", None), "the --harden file")


def refused(command, lines, wants, private=True):
    """A refusal prints its lines: exit 1."""
    if wants:
        emit(contract.failure(command, "rejected", "the plan breaks an invariant, so it is not served", problems=lines,
                              private=private))
    else:
        write("assessplan: the plan breaks an invariant, so it is not served\n" + "\n".join(lines) + "\n")
    return contract.ERRORS["rejected"]


def run_plan(library, args, private):
    clear, harden = inputs_of(args)
    folder = context.find(args.context, os.environ)
    pack = context.read(folder, library, library.screen) if folder is not None else None
    document, verdict, lines = serve.build(library, clear, harden, as_of=args.as_of, min_status=args.min_status, pack=pack)
    wants = args.json or args.format == "json"
    if document is None:
        return None, refused("plan", lines, args.json)
    if wants:
        emit(document)
    else:
        write(render.plan_text(document, [] if verdict == serve.CLEAN else lines))
    return None, 3 if verdict == serve.INCOMPLETE else 0


def run_lint(library, args, private):
    clear, harden = inputs_of(args)
    given = read_file(args.plan, "the plan file", PLAN_BYTES)
    try:
        document = json.loads(given.decode("utf-8"))
    except (ValueError, RecursionError):
        raise BadInput("the plan file is not JSON") from None
    verdict, lines, notes = serve.lint_plan(document, clear, harden, library, as_of=args.as_of, min_status=args.min_status)
    if verdict == serve.REFUSED:
        return None, refused("lint", lines, args.json)
    data = {"verdict": verdict, "lines": lines}
    if args.json:
        return contract.answer("lint", data, notes=notes, private=True), 3 if verdict == serve.INCOMPLETE else 0
    print(verdict)
    print("\n".join(lines))
    return None, 3 if verdict == serve.INCOMPLETE else 0


def run_handover(library, args, private):
    clear, harden = inputs_of(args)
    given = read_file(args.plan, "the plan file", PLAN_BYTES)
    try:
        document = json.loads(given.decode("utf-8"))
    except (ValueError, RecursionError):
        raise BadInput("the plan file is not JSON") from None
    verdict, lines, notes = serve.lint_plan(document, clear, harden, library, as_of=args.as_of, min_status=args.min_status)
    if verdict == serve.REFUSED:
        return None, refused("handover", lines, args.json)
    part = document["handover"]
    part = part["harden"] if args.to == "harden" else part["hunt"] if args.to == "hunt" else part["clear"] \
        if args.to == "clear" else part["lessons"]
    answer = contract.answer("handover", {"to": args.to, "part": part, "verdict": verdict}, notes=notes, private=True)
    code = 3 if verdict == serve.INCOMPLETE else 0
    if args.json:
        return answer, code
    write(json.dumps(part, sort_keys=True, indent=1, ensure_ascii=False) + "\n")
    return None, code


def read_plan(path):
    """The plan file as a dict of schema assess-plan/1, or BadInput; None where no file is named."""
    if path is None:
        return None
    given = read_file(path, "the plan file", PLAN_BYTES)
    try:
        plan = json.loads(given.decode("utf-8"))
    except (ValueError, RecursionError):
        raise BadInput("the plan file is not JSON") from None
    if not isinstance(plan, dict) or plan.get("schema") != "assess-plan/1":
        raise BadInput("the plan file is no assess-plan/1")
    return plan


def read_records(paths):
    """The records of the result files named, in the order given; a folder gives its `.toml` files in the order of their
    names. A file that cannot be read refuses the whole: a record left out could have been a fail. Never names a path."""
    named = []
    for given in paths:
        one = Path(given)
        named += [e for e in files.folder(one, one) if e.suffix == ".toml"] if one.is_dir() else [one]
        if len(named) > RECORD_CAP:
            raise BadInput(f"more than {RECORD_CAP} result files")
    records = []
    for number, path in enumerate(named, 1):
        data, _ = results.load(path)
        if data is None:
            raise BadInput(f"result file {number} cannot be read")
        records.append(data)
    return records


def run_fold(args):
    """fold: the standing of every check of a plan over the result files named; the five counts, never a rate."""
    plan = read_plan(args.plan)
    records = read_records(args.results)
    folded = standing.fold(plan, records)
    sha = plan.get("sha256")
    data = {"plan_sha256": sha if results._hex(sha) else None, **folded}
    checks = {s["id"] for s in plan.get("steps", []) if isinstance(s, dict) and isinstance(s.get("id"), str)
              and isinstance(s.get("ref"), dict)} if isinstance(plan.get("steps"), list) else set()
    unmatched = sum(1 for r in records if not (isinstance(r, dict) and r.get("step") in checks))
    notes = [f"{len(records)} result files read; {unmatched} name no check of the plan"] if records else []
    if args.json:
        return contract.answer("fold", data, notes=notes, private=True), 0
    lines = [f"{name} {value['standing']}: {value['why']}" for name, value in folded["steps"].items()]
    lines.append("counts: " + ", ".join(f"{word} {n}" for word, n in folded["counts"].items()))
    write("\n".join(lines + notes) + "\n")
    return None, 0


def run_handback(args):
    """handback: the hold rows for CLEAR, HARDEN and HUNT, and the improvements to write, from a plan and its result files.
    Exit 3 while anything is open or failed, 0 only when every check is a stated pass that stands."""
    plan = read_plan(args.plan)
    document = handback.build(plan, standing.fold(plan, read_records(args.results)))
    emit(document)
    return None, 3 if handback.is_open(document) else 0


def run_improvement(args):
    """improvement new: the template of a record for a result; improvement check: the lines of a filled one."""
    plan = read_plan(args.plan)
    if args.action == "new":
        data, lines = results.load(args.result)
        if data is None:
            raise BadInput("the result file cannot be read")
        body = improvement.template(plan, data)
        if args.json:
            return contract.answer("improvement", {"step": data["step"], "template": body}, private=True), 0
        write(body)
        return None, 0
    data, lines = improvement.load(args.file)
    if data is None:
        if args.json:
            return contract.failure("improvement", "rejected", "the improvement file cannot be read", problems=lines, private=True), 1
        write("\n".join(lines) + "\n")
        return None, 1
    stale = improvement.stale_note(data, plan)
    lines = lines + ([stale] if stale is not None else [])
    errors = [str(line) for line in lines if not isinstance(line, results.Note)]
    notes = [str(line) for line in lines if isinstance(line, results.Note)]
    code = 1 if errors else 0
    if args.json:
        return contract.answer("improvement", {"record": improvement.shown(data), "problems": errors}, notes=notes, private=True), code
    write("\n".join(errors + notes) + "\n" if lines else "clean\n")
    return None, code


def run_result(args):
    """result new: the template of a step; result check: the lines of a result file, against a plan where one is given."""
    plan = read_plan(args.plan)
    if args.action == "new":
        body = results.template(plan, args.step)
        if args.json:
            return contract.answer("result", {"step": args.step, "template": body}, private=True), 0
        write(body)
        return None, 0
    data, lines = results.load(args.file)
    if data is None:
        if args.json:
            return contract.failure("result", "rejected", "the result file cannot be read", problems=lines, private=True), 1
        write("\n".join(lines) + "\n")
        return None, 1
    if plan is not None:
        lines = results.problems(data, plan)
    errors = [str(line) for line in lines if not isinstance(line, results.Note)]
    notes = [str(line) for line in lines if isinstance(line, results.Note)]
    code = 1 if errors else 0
    if args.json:
        return contract.answer("result", {"record": results.shown(data), "problems": errors}, notes=notes, private=True), code
    write("\n".join(errors + notes) + "\n" if lines else "clean\n")
    return None, code


def run_scenarios(library, args, private):
    from . import scenarios
    found = scenarios.run_all(library)
    failed = {name: lines for name, lines in found.items() if lines}
    if args.json:
        if failed:
            return contract.failure("scenarios", "rejected", "a scenario fails", problems=[x for v in failed.values() for x in v],
                                    private=private), 1
        return contract.answer("scenarios", {"scenarios": [{"name": n, "failed": v} for n, v in found.items()]},
                               private=private), 0
    for name, lines in found.items():
        print(f"{name}: {'FAILED' if lines else 'ok'}")
        for line in lines:
            print(f"  {line}")
    return None, 1 if failed else 0


# the commands of results and the hand-back: they read no data folder, and what they print is private
STAGE_C = {"result": run_result, "fold": run_fold, "handback": run_handback, "improvement": run_improvement}
RUNNERS = {"scenarios": run_scenarios, "plan": run_plan, "lint": run_lint, "handover": run_handover, "get": run_get, "list": run_list, "gaps": run_gaps, "hash": run_hash, "check": run_check}


def emit(document):
    """Written as UTF-8 whatever the locale says."""
    write(contract.dumps(document))


def write(body):
    """A text written to standard output as UTF-8 whatever the locale says."""
    binary = getattr(sys.stdout, "buffer", None)
    if binary is None:
        sys.stdout.write(body)
    else:
        sys.stdout.flush()
        binary.write(body.encode("utf-8"))
        binary.flush()


def library_of(args):
    if args.data is not None and not os.path.isdir(args.data):
        raise ValueError("the data folder given is not there")
    library = Library(args.data)
    if not any(i.startswith(("state:M", "detect:T")) for i in library.ids()):
        raise ValueError("the data folder holds no skeleton")
    return library


def refusal(args, error):
    """(code, message, nearest) of an exception the user can fix."""
    if isinstance(error, UnknownId):
        near = []
        try:
            near = library_of(args).nearest(str(error))
        except Exception:
            pass
        name = str(error.args[0] if error.args else "")[:40]
        return ("unknown-id", f"unknown item {name!r}: an ID is like state:M1032 or detect:T1053.005"
                + (f"; nearest valid ID: {near[0]}" if near else ""), near)
    if isinstance(error, UnknownSection):
        return "unknown-section", str(error), []
    if isinstance(error, UnknownPlatform):
        return "unknown-platform", str(error), []
    return "bad-input", str(error), []


def execute(args):
    command = args.command
    # an answer is private where the data folder is not the package's
    private = args.data is not None or command in STAGE_C
    wants = getattr(args, "json", False)

    def refuse(code, message, **more):
        if wants:
            emit(contract.failure(command, code, message, private=private, **more))
        else:
            print(f"assessplan: {message}", file=sys.stderr)
        return contract.ERRORS[code]

    try:
        if command == "describe":
            from . import describe
            emit(describe.document())
            return 0
        if command in STAGE_C:
            document, code = STAGE_C[command](args)
            if document is not None:
                emit(document)
            return code
        library = library_of(args)
        if command == "catalogue":
            from . import catalogue
            return catalogue.run(library, args, emit)
        document, code = RUNNERS[command](library, args, private)
        if document is not None:
            emit(document)
        return code
    except (UnknownId, UnknownSection, UnknownPlatform, ValueError, BadInput) as error:
        code, message, near = refusal(args, error)
        return refuse(code, message, nearest=near)
    except Rejected as error:
        return refuse("rejected", str(error)[:300])
    except BrokenPipeError:
        raise   # the reader has gone: main ends quietly, and nothing is written to say so
    except Exception:   # a program still gets an answer; the detail is not for it
        if os.environ.get("ASSESSPLAN_DEBUG"):
            traceback.print_exc()
        return refuse("internal", "the files could not be read (set ASSESSPLAN_DEBUG=1 for the detail)")


class BadArguments(Exception):
    """A command line that cannot be read, where the answer is to be JSON."""


class AnsweringParser(argparse.ArgumentParser):
    def error(self, message):
        raise BadArguments(message)


def without_values(message):
    """argparse's sentence without what the caller typed as a value, which may be a private path."""
    head = "unrecognized arguments: "
    if message.startswith(head):
        flags = [word.split("=", 1)[0] for word in message[len(head):].split() if word.startswith("-")]
        return head + (" ".join(flags) or "a value that nothing takes")
    message = re.sub(r"(?s)invalid choice: .* \(choose", "invalid choice (choose", message)
    message = re.sub(r"(?s)ignored explicit argument .*", "ignored explicit argument", message)
    return re.sub(r"(?s)(ambiguous option: [^=\s]+)=.* (could match)", r"\1 \2", message)


def refuse_arguments(argv, message):
    words = [w for w, before in zip(argv, ["", *argv]) if before != "--data" and not w.startswith("-")]
    command = words[0] if words and words[0] in COMMANDS else "unknown"
    private = any(w.split("=", 1)[0] == "--data" for w in argv)
    emit(contract.failure(command, "unknown-argument", without_values(message)[:600], private=private))
    return contract.ERRORS["unknown-argument"]


def parser(kind=argparse.ArgumentParser):
    top = kind(prog="assessplan", description="Checks by ID: what to check, and the evidence that would show it.",
               allow_abbrev=False)
    commands = top.add_subparsers(dest="command", required=True, parser_class=kind)

    def add(name, help_text):
        one = commands.add_parser(name, help=help_text, allow_abbrev=False)
        one.add_argument("--data", help="a data folder other than the package's")
        if name in ("catalogue", "describe"):
            one.add_argument("--json", action="store_true", required=True, help="as JSON")
        else:
            one.add_argument("--json", action="store_true", help="as library-answer/1, for a program")
        return one

    one = add("get", "one item, or one section of it")
    one.add_argument("id")
    one.add_argument("--section", help=", ".join(SECTIONS))
    one.add_argument("--platform")
    many = add("list", "the items that match")
    many.add_argument("--kind", help=", ".join(KINDS))
    many.add_argument("--technique")
    many.add_argument("--mitigation")
    many.add_argument("--status", help=", ".join(STATUSES))
    many.add_argument("--platform")
    add("gaps", "the items with nothing written, by kind")
    of = add("hash", "the hash a review names: an item ID, or rules for the rules")
    of.add_argument("id")
    add("check", "check the written files")
    shot = add("catalogue", "every item, for another library to match against")
    shot.add_argument("--date", help="the day the snapshot is taken, YYYY-MM-DD; without it none is written")
    add("describe", "what this library emits, for a program that has never seen it")

    def inputs(one):
        one.add_argument("--as-of", dest="as_of", help="the date the plan is made for, YYYY-MM-DD; without it the plan has none")
        one.add_argument("--min-status", dest="min_status", default="drafted", choices=STATUSES,
                         help="hold checks whose item is below this status; a word below drafted is read as drafted")

    made = add("plan", "an assessment plan from a response plan and a hardening plan, checked before it is served")
    made.add_argument("--from", dest="source", help="a clear-plan/1 file")
    made.add_argument("--harden", help="a harden-plan/1 file")
    made.add_argument("--format", choices=("md", "json"), default="md")
    made.add_argument("--context", help="the private folder (its assess/ part), else FAMILY_PRIVATE_DIR; \"\" is none")
    inputs(made)
    linted = add("lint", "judge a plan against the inputs it was made from")
    linted.add_argument("plan")
    linted.add_argument("--from", dest="source")
    linted.add_argument("--harden")
    inputs(linted)
    add("scenarios", "run every shipped scenario: its plan, its checks and its mutations")
    handed = add("handover", "one part of a plan's hand-over")
    handed.add_argument("plan")
    handed.add_argument("--to", required=True, choices=("clear", "harden", "hunt", "lessons"))
    handed.add_argument("--from", dest="source")
    handed.add_argument("--harden")
    inputs(handed)

    # result command
    res = add("result", "a result file: make a template or check one")
    res_sub = res.add_subparsers(dest="action", required=True, parser_class=kind)

    res_new = res_sub.add_parser("new", allow_abbrev=False)
    res_new.add_argument("plan")
    res_new.add_argument("step")
    res_new.add_argument("--json", action="store_true", help="as library-answer/1, for a program")

    res_check = res_sub.add_parser("check", allow_abbrev=False)
    res_check.add_argument("file")
    res_check.add_argument("--plan", default=None)
    res_check.add_argument("--json", action="store_true", help="as library-answer/1, for a program")

    folded = add("fold", "the standing of every check of a plan over result files: the five counts, never a rate")
    folded.add_argument("plan")
    folded.add_argument("results", nargs="*", help="result files, or folders of them read in the order of their names")

    back = add("handback", "what to hand back to CLEAR, HARDEN and HUNT from a plan and its result files; exit 3 while any is open")
    back.add_argument("plan")
    back.add_argument("results", nargs="*", help="result files, or folders of them read in the order of their names")

    lesson = add("improvement", "an improvement/1 record to hand back to a library: make a template or check one")
    lesson_sub = lesson.add_subparsers(dest="action", required=True, parser_class=kind)
    lesson_new = lesson_sub.add_parser("new", allow_abbrev=False)
    lesson_new.add_argument("--plan", required=True)
    lesson_new.add_argument("--result", required=True)
    lesson_new.add_argument("--json", action="store_true", help="as library-answer/1, for a program")
    lesson_check = lesson_sub.add_parser("check", allow_abbrev=False)
    lesson_check.add_argument("file")
    lesson_check.add_argument("--plan", default=None)
    lesson_check.add_argument("--json", action="store_true", help="as library-answer/1, for a program")

    return top


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    wants_json = any(word.split("=", 1)[0] == "--json" for word in argv)
    try:
        try:
            args = parser(AnsweringParser if wants_json else argparse.ArgumentParser).parse_args(argv)
        except BadArguments as error:
            return refuse_arguments(argv, str(error))
        return execute(args)
    except BrokenPipeError:
        # the reader of stdout has gone (`| head`): nothing more is written, to stdout or anywhere, and it is no failure
        sys.stdout = None
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
