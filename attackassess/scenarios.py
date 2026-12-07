"""The shipped scenarios (design 10): an invented incident as a response plan and a hardening plan, what the plan made from
them must hold, and the changes to a served plan that the linter must refuse.

`data/scenarios/<name>/` has `clear-plan.json`, `harden-plan.json` (either may be missing: some scenarios are one input only)
and `expect.toml`. `run` plans the inputs as the command does and returns what failed, one line each: the plan against
`expect`, the linter clean (or incomplete, as `expect` says), the same bytes a second time and for three shuffles of every list
of both inputs, and every `[[mutation]]` refused with the invariant it names first. `mutate` makes one change to a plan; it is
also how a test makes a plan the linter must refuse.
"""

import hashlib
import json
import re
import tomllib

from . import contract, render, serve
from .model import BadInput

OPS = ("drop-claim", "drop-step", "add-step", "drop-evidence", "optional-evidence", "clear-not-before", "set", "drop-edge",
       "reverse-edge", "drop-decision", "drop-row", "plant")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,60}")
CAP = 20_000_000
SHUFFLES = 3
KEYS = {"steps": "id", "decisions": "id", "claims": "id", "not_assessed": "subject", "incomplete": "target"}


def _clone(value):
    """A copy that shares nothing with the original (a plan is JSON)."""
    return json.loads(json.dumps(value))


def folder(library):
    return library.data_dir / "scenarios"


def names(library):
    """The scenarios the data folder holds, sorted."""
    base = folder(library)
    if not base.is_dir() or base.is_symlink():
        return []
    return sorted(p.name for p in base.iterdir() if p.is_dir() and not p.is_symlink() and NAME.fullmatch(p.name))


def _read(path):
    if path.is_symlink() or not path.is_file():
        return None
    raw = path.read_bytes()[:CAP + 1]
    if len(raw) > CAP:
        raise BadInput("the scenario's input is too large")
    return raw


def load(library, name):
    """(the bytes of the CLEAR plan or None, the bytes of the HARDEN plan or None, the expectations). Raises BadInput."""
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise BadInput("no scenario has that name")
    base = folder(library) / name
    try:
        clear, harden = _read(base / "clear-plan.json"), _read(base / "harden-plan.json")
        expect = tomllib.loads((base / "expect.toml").read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        raise BadInput("the scenario's files cannot be read") from None
    return clear, harden, expect


# ---------------------------------------------------------------- one change to a plan

def _waves(document):
    """{node: wave} by longest path over the edges, or None where they form a cycle."""
    nodes = [s["id"] for s in document["steps"]] + [d["id"] for d in document["decisions"]]
    into = {n: set() for n in nodes}
    for e in document["edges"]:
        if e["from"] in into and e["to"] in into:
            into[e["to"]].add(e["from"])
    found, open_ = {}, set()
    for start in nodes:
        stack = [start]
        while stack:
            top = stack[-1]
            if top in found:
                stack.pop()
                continue
            open_.add(top)
            pending = [p for p in into[top] if p not in found]
            if any(p in open_ for p in pending):
                return None
            if pending:
                stack.extend(pending)
            else:
                found[top] = 1 + max((found[p] for p in into[top]), default=-1)
                open_.discard(top)
                stack.pop()
    return found


def _rewire(document):
    """The steps' `after` from the edges, and their waves again where the edges are acyclic. A mutation changes the graph and
    nothing else: the plan still says the same in both places, so the invariant that is meant to fire is the one that does."""
    before = {}
    for e in document["edges"]:
        before.setdefault(e["to"], set()).add(e["from"])
    for s in document["steps"]:
        s["after"] = sorted(before.get(s["id"], ()))
    waves = _waves(document)
    if waves is not None:
        for s in document["steps"]:
            s["wave"] = waves[s["id"]]


def _strip(value, number):
    """The value with every mention of a node that is gone left out: a name in a list of names, a row about it."""
    if isinstance(value, list):
        return [_strip(v, number) for v in value if v != number and not (isinstance(v, dict) and v.get("step") == number)]
    if isinstance(value, dict):
        return {k: _strip(v, number) for k, v in value.items()}
    return value


def _scrub(document, number):
    """Every mention of a node that is gone. What came before it now comes before what came after it, so that the one thing
    that is missing is the node and not the order of everything around it."""
    into = [e for e in document["edges"] if e["to"] == number]
    out = [e for e in document["edges"] if e["from"] == number]
    document["edges"] = [e for e in document["edges"] if number not in (e["from"], e["to"])]
    have = {(e["from"], e["to"]) for e in document["edges"]}
    for earlier in into:
        for later in out:
            if (earlier["from"], later["to"]) not in have and earlier["from"] != later["to"]:
                document["edges"].append({**later, "from": earlier["from"]})
                have.add((earlier["from"], later["to"]))
    for key in list(document):
        if key not in ("edges", "sha256"):
            document[key] = _strip(document[key], number)
    _rewire(document)


def _find(rows, key, value):
    for row in rows:
        if isinstance(row, dict) and row.get(key) == value:
            return row
    raise KeyError(f"no row with {key} = {value!r}")


def _walk(node, path):
    """The container and the last segment of a path of keys, positions and {key = value} selectors."""
    for segment in path[:-1]:
        if isinstance(segment, dict):
            (key, value), = segment.items()
            node = _find(node, key, value)
        else:
            node = node[segment]
    return node, path[-1]


def _gone(rows, key, value, what):
    if value not in {r[key] for r in rows}:
        raise ValueError(f"no {what} {value}")


def mutate(document, row):
    """A copy of the plan with one change, sealed again unless it is a `set` of `sha256`. `row` is a `[[mutation]]` of
    `expect.toml`; `op` is one of OPS. A change that cannot be made is a ValueError.

    drop-claim          `claim`: the claim leaves the register; its steps stay
    drop-step           `step`: the step and every mention of it; its claim stays
    add-step            `like`, `id`, optional `set` (fields), `after` (its predecessors, else those of `like`): a copy of a step
    drop-evidence       `step`, `evidence`: the expected evidence of that word leaves the step
    optional-evidence   `step`, `evidence`: that evidence is no longer required
    clear-not-before    `step`: `not_before` is null
    set                 `path` (keys, positions, {key = value} selectors), `value`
    plant               `path`, `text`: the text is added to the string there
    drop-edge, reverse-edge  `from`, `to`
    drop-decision       `id`: the decision and every mention of it
    drop-row            `list`, `value` (and `key`): a row of a list; a step or a decision goes with its edges
    """
    op = row.get("op")
    if op not in OPS:
        raise ValueError(f"no mutation {str(op)[:30]!r}")
    found = _clone(document)
    try:
        if op == "drop-claim":
            _gone(found["claims"], "id", row["claim"], "claim")
            found["claims"] = [c for c in found["claims"] if c["id"] != row["claim"]]
        elif op == "drop-step" or (op == "drop-row" and row.get("list") == "steps"):
            number = row["step"] if op == "drop-step" else row["value"]
            _gone(found["steps"], "id", number, "step")
            found["steps"] = [s for s in found["steps"] if s["id"] != number]
            _scrub(found, number)
        elif op == "drop-decision" or (op == "drop-row" and row.get("list") == "decisions"):
            number = row["id"] if op == "drop-decision" else row["value"]
            _gone(found["decisions"], "id", number, "decision")
            found["decisions"] = [d for d in found["decisions"] if d["id"] != number]
            _scrub(found, number)
        elif op == "add-step":
            like = _find(found["steps"], "id", row["like"])
            found["steps"].append({**_clone(like), "id": row["id"], **row.get("set", {})})
            if "after" in row:
                found["edges"] += [{"from": a, "to": row["id"], "kind": "rule", "rule": "A01", "why": "A01 added by a mutation"}
                                   for a in row["after"]]
            else:
                found["edges"] += [{**e, "to": row["id"]} for e in found["edges"] if e["to"] == row["like"]]
            _rewire(found)
        elif op in ("drop-evidence", "optional-evidence"):
            step = _find(found["steps"], "id", row["step"])
            _find(step["evidence"], "id", row["evidence"])
            if op == "drop-evidence":
                step["evidence"] = [e for e in step["evidence"] if e.get("id") != row["evidence"]]
            else:
                for e in step["evidence"]:
                    if e.get("id") == row["evidence"]:
                        e["required"] = False
        elif op == "clear-not-before":
            _find(found["steps"], "id", row["step"])["not_before"] = None
        elif op in ("drop-edge", "reverse-edge"):
            a, b = row["from"], row["to"]
            if not any(e["from"] == a and e["to"] == b for e in found["edges"]):
                raise ValueError(f"no edge {a} -> {b}")
            if op == "drop-edge":
                found["edges"] = [e for e in found["edges"] if (e["from"], e["to"]) != (a, b)]
            else:
                for e in found["edges"]:
                    if (e["from"], e["to"]) == (a, b):
                        e["from"], e["to"] = b, a
            _rewire(found)
        elif op == "drop-row":
            name, key = row["list"], row.get("key") or KEYS.get(row["list"])
            rows = found[name]
            index = next((i for i, r in enumerate(rows) if isinstance(r, dict) and r.get(key) == row["value"]), None)
            if index is None:
                raise ValueError(f"no row of {name} has {key} = {row['value']!r}")
            del rows[index]
        elif op == "plant":
            parent, last = _walk(found, row["path"])
            parent[last] = (parent[last] if isinstance(parent[last], str) else "") + row["text"]
        else:
            parent, last = _walk(found, row["path"])
            parent[last] = row["value"]
    except (KeyError, IndexError, TypeError) as error:
        raise ValueError(f"the mutation cannot be made ({type(error).__name__})") from None
    if op == "set" and row["path"] == ["sha256"]:
        return found
    body = {k: v for k, v in found.items() if k != "sha256"}
    return {**body, "sha256": contract.sha256(body)}


# ---------------------------------------------------------------- a scenario against its expectations

def reach(document):
    """{node: the set of nodes that come before it}, from the edges alone."""
    before = {}
    for e in document["edges"]:
        before.setdefault(e["to"], set()).add(e["from"])
    found = {}
    for node in [s["id"] for s in document["steps"]] + [d["id"] for d in document["decisions"]]:
        seen, stack = set(), [node]
        while stack:
            for earlier in before.get(stack.pop(), ()):
                if earlier not in seen:
                    seen.add(earlier)
                    stack.append(earlier)
        found[node] = seen
    return found


def _sealed(document):
    document.pop("sha256", None)
    document["sha256"] = contract.sha256(document)
    return document


def mixed(raw, seed):
    """The document with every list in another order (by a digest that depends on the seed, so each seed gives one order, the
    same on every run) and its hash made again."""
    document = json.loads(raw)

    def key(item):
        return hashlib.sha256(f"{seed}:{json.dumps(item, sort_keys=True)}".encode("utf-8")).digest()

    def mix(value):
        if isinstance(value, list):
            for inner in value:
                mix(inner)
            value.sort(key=key)
        elif isinstance(value, dict):
            for inner in value.values():
                mix(inner)
    mix(document)
    return json.dumps(_sealed(document)).encode("utf-8")


def mixed_pair(clear, harden, seed):
    """Both inputs mixed; a HARDEN plan that named the CLEAR plan names the mixed one, so a pair stays a pair."""
    mixed_clear = mixed(clear, seed) if clear is not None else None
    if harden is None:
        return mixed_clear, None
    document = json.loads(mixed(harden, seed))
    named = document.get("input", {}).get("clear_plan_sha256") if isinstance(document.get("input"), dict) else None
    if clear is not None and named == json.loads(clear).get("sha256"):
        document["input"]["clear_plan_sha256"] = json.loads(mixed_clear)["sha256"]
        _sealed(document)
    return mixed_clear, json.dumps(document).encode("utf-8")


def same(found, clear=None, harden=None):
    """The plan as text with what depends on the bytes of the inputs' order (their hashes, and the plan's own) left out."""
    text = contract.canonical({**found, "sha256": "", "content_sha256": ""}).decode("utf-8")
    for given, word in ((clear, "<clear>"), (harden, "<harden>")):
        if given is not None:
            try:
                text = text.replace(json.loads(given)["sha256"], word)
            except (ValueError, KeyError, TypeError):
                pass
    return text


def _meets(expect, made, text):
    """What the plan lacks of `expect`, one line each."""
    out = []
    ids = {s["id"] for s in made["steps"]} | {d["id"] for d in made["decisions"]}
    before = reach(made)
    out += [f"include: {n} is not in the plan" for n in expect.get("include", ()) if n not in ids]
    out += [f"exclude: {n} is in the plan" for n in expect.get("exclude", ()) if n in ids]
    for a, b in expect.get("before", ()):
        if a not in before.get(b, ()):
            out.append(f"before: {a} does not come before {b}")
    out += [f"decisions: {n} is not in the plan" for n in expect.get("decisions", ())
            if n not in {d["id"] for d in made["decisions"]}]
    want = expect.get("claims")
    if want:
        if "count" in want and len(made["claims"]) != want["count"]:
            out.append(f"claims: {len(made['claims'])}, not {want['count']}")
        for item, count in want.get("items", {}).items():
            have = len({s["claim"] for s in made["steps"] if s["item"] == item})
            if have != count:
                out.append(f"claims: {have} claims have a step of {item}, not {count}")
    for subject, why in expect.get("not_assessed", {}).items():
        if why not in [r["why"] for r in made["not_assessed"] if r["subject"] == subject]:
            out.append(f"not_assessed: {subject} is not listed as {why}")
    if "period" in expect:
        period = made.get("period") or {}
        for key, value in expect["period"].items():
            have = len(period.get("exit", ())) if key == "exits" else period.get(key)
            if have != value:
                out.append(f"period: {key} is {have!r}, not {value!r}")
    out += [f"incomplete: {n} has no row" for n in expect.get("incomplete", ())
            if n not in {r["target"] for r in made["incomplete"]}]
    if "pair" in expect and made["input"]["pair"] != expect["pair"]:
        out.append(f"pair: {made['input']['pair']}, not {expect['pair']}")
    got = {d["what"] for d in made["defaults"]}
    out += [f"defaults: {n} is not stated" for n in expect.get("defaults", ()) if n not in got]
    for needle in expect.get("withheld", ()):
        for form, shown in (("Markdown", text), ("JSON", json.dumps(made, ensure_ascii=False))):
            if needle in shown:
                out.append(f"withheld: a planted text shows in the {form}")
    if expect.get("withheld") and json.dumps(made).count("[withheld:") < expect.get("placeholders", len(expect["withheld"])):
        out.append("withheld: fewer texts are withheld than were planted")
    return out


def _judged(document, clear, harden, library, as_of, min_status):
    verdict, lines, _ = serve.lint_plan(document, clear, harden, library, as_of=as_of, min_status=min_status)
    return verdict, lines


def _refused(row, document, clear, harden, library, kw, known=()):
    """None where the linter refuses the mutated plan with a line of the invariant it names (the linter's lines are in the
    order of their text, so the first is the lowest number, not the one the change is about), else what went wrong. A line the
    served plan already had (an incomplete plan's Missing lines) is not the mutation's."""
    try:
        changed = mutate(document, row)
    except (KeyError, IndexError, TypeError, ValueError) as error:
        return f"the mutation cannot be made ({type(error).__name__})"
    verdict, lines = _judged(changed, clear, harden, library, **kw)
    lines = [line for line in lines if line not in known]
    if not lines or verdict != "refused":
        return "the linter does not refuse it"
    if not any(line.startswith(row["expect"] + " ") for line in lines):
        return f"no line is {row['expect']}: {lines[0][:100]}"
    return None


def run(library, name):
    """What failed in one scenario, one line each; an empty list is a pass."""
    try:
        clear, harden, expect = load(library, name)
    except BadInput as error:
        return [f"{name}: {error}"]
    failed = []
    kw = {"as_of": expect.get("as_of"), "min_status": expect.get("min_status", "drafted")}

    def made(c, h):
        return serve.build(library, c, h, **kw)

    found, verdict, lines = made(clear, harden)
    want = {0: "clean", 3: "incomplete"}.get(expect.get("exit", 0), "refused")
    if found is None or verdict != want:
        failed.append(f"the verdict is {verdict}, not {want}: {' | '.join(lines)[:300]}")
    if found is None:
        return [f"{name}: {line}" for line in failed]
    failed += _meets(expect, found, render.plan_text(found, lines if verdict != "clean" else []))
    known_verdict, known = _judged(found, clear, harden, library, **kw)
    if known_verdict == "refused":
        failed.append("the linter refuses the served plan")
    if made(clear, harden)[0] != found:
        failed.append("a second run gives other bytes")
    for seed in range(SHUFFLES if expect.get("shuffle", True) else 0):
        mixed_in = mixed_pair(clear, harden, seed)
        other = made(*mixed_in)[0]
        if other is None or same(other, *mixed_in) != same(found, clear, harden):
            failed.append(f"the lists of the inputs in another order (shuffle {seed}) give another plan")
    for i, row in enumerate(expect.get("mutation", ())):
        what = _refused(row, found, clear, harden, library, kw, known)
        if what:
            failed.append(f"mutation {i + 1} ({row.get('op')} {str(row.get('expect'))[:8]}): {what}")
    return [f"{name}: {line}" for line in failed]


def run_all(library):
    """{name: what failed} for every scenario of the data folder."""
    return {n: run(library, n) for n in names(library)}
