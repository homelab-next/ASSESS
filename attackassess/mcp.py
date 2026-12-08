"""The items as a Model Context Protocol server over stdio: read-only, standard library only.

    python3 -m attackassess.mcp [--data DIR] [--context DIR]   (installed: assessplan-mcp)

It speaks the stateless protocol of 2026-07-28 (server/discover; every request carries _meta) and, for clients that
open with "initialize", 2025-11-25 and 2025-06-18. Messages are JSON-RPC 2.0, one a line. stdout holds protocol only;
everything else goes to stderr. No input makes it exit; it exits when stdin closes.

No tool takes a path, a folder, a person's name or an answer: the data folder is the one the operator started the
server with, and the private folder is the server's environment or its --context flag. Nothing is ever written, run or
fetched. Every result starts with how far the item can be trusted, and beside the text has structuredContent: the
library-answer/1 that the command line's --json prints, or for assess_describe the library-describe/1 document.
The server also makes and checks a plan, and folds result records into the standing of its checks, from documents handed over
as objects; no tool takes a path, a folder or a name, and none records a result.
"""

import argparse
import json
import math
import os
import re
import sys
import time
import traceback
from collections import Counter, deque

from . import __version__, cli, context, contract, describe, render, standing, status
from . import serve as serving
from .files import DATA
from .library import Library, UnknownId, UnknownPlatform, UnknownSection
from .model import KINDS, SECTIONS, STATUSES, BadInput

MODERN = "2026-07-28"
# the handshake revisions, the newest first
LEGACY = ("2025-11-25", "2025-06-18")
SERVER = {"name": "assess", "version": __version__}
VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities"

MESSAGE_CAP = 1_000_000          # bytes of one incoming line
TEXT_CAP = 60_000                # characters of one tool answer
ERROR_CAP = 600
ID_CAP = 200
CALLS_PER_MINUTE = 600
DOCUMENT_CAP = 500_000           # bytes of one encoded document argument

PARSE_ERROR, INVALID_REQUEST, NO_METHOD, INVALID_PARAMS, INTERNAL = -32700, -32600, -32601, -32602, -32603
UNSUPPORTED_VERSION = -32022

# words that say nothing about which item is meant
STOPWORDS = frozenset("a an and are as at be by for from has have in into is it its of on or that the their them this "
                      "to was were which who with".split())
# a word found in the title counts most, then in the name of what the item is tied to, then in its kind and ID
WEIGHTS = (5, 3, 1)


def log(text):
    print(f"assessplan-mcp: {text}", file=sys.stderr, flush=True)


def clean(text, cap):
    """Text of the files or of a request as it may be sent: printable, and no longer than cap."""
    said = "".join(c if c.isprintable() or c in "\n\t" else " " for c in text[:cap + 1])
    if len(text) <= cap:
        return said
    note = "\n[cut: the answer is longer than the cap; ask for one section, one platform or a smaller limit]"
    return said[:cap].rsplit("\n", 1)[0] + note


def words(text):
    # a plural finds its singular
    return [w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith("ss") else w
            for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in STOPWORDS]


class ToolError(Exception):
    """What a tool answers instead of a result; the message says what would be right. code: the contract's."""

    def __init__(self, said, head=None, code="bad-input", nearest=(), problems=(), private=False, notes=()):
        super().__init__(said)
        self.notes = list(notes)
        self.head, self.code, self.nearest = head, code, list(nearest)
        self.problems, self.private = list(problems), private


class ProtocolError(Exception):
    def __init__(self, code, message, data=None):
        super().__init__(message)
        self.code, self.data = code, data


def text_argument(arguments, name, cap=100, required=False):
    value = arguments.get(name)
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value or len(value) > cap:
        raise ToolError(f"{name} must be a text of 1 to {cap} characters")
    return value


def limit_argument(arguments, default, most):
    value = arguments.get("limit")
    if value is None:
        return default
    if type(value) is not int or not 1 <= value <= most:
        raise ToolError(f"limit must be a whole number from 1 to {most}")
    return value


def _encode_document(value, expected_schema, name):
    """Encode a document argument to bytes, checking type, schema and size."""
    if not isinstance(value, dict):
        raise ToolError(f"{name} must be an object with a schema field", private=True)
    if value.get("schema") != expected_schema:
        raise ToolError(f"{name} must have schema {expected_schema!r}", private=True)
    try:
        raw = json.dumps(value, allow_nan=False).encode("utf-8")
    except (ValueError, RecursionError, UnicodeError):
        raise ToolError(f"{name} cannot be encoded", private=True) from None
    if len(raw) > DOCUMENT_CAP:
        raise ToolError(f"{name} is larger than {DOCUMENT_CAP} bytes", code="too-large", private=True)
    return raw


def _check_as_of(arguments):
    value = arguments.get("as_of")
    if value is None:
        return None
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise ToolError("as_of must be a date string in YYYY-MM-DD format", private=True)
    return value


def _check_min_status(arguments):
    value = arguments.get("min_status")
    if value is None:
        return "drafted"
    if not isinstance(value, str) or value not in STATUSES:
        raise ToolError(f"min_status must be one of: {', '.join(STATUSES)}", private=True)
    return value


class Tools:
    def __init__(self, data_dir, private=False, flag=None):
        """private: whether the answers may hold more than the package's own data. flag: the --context value; the server's environment names the folder, never a tool's argument."""
        self.library, self.private = Library(data_dir), private
        self.flag = flag
        self._words = None
        self.meta = None          # what the last call says beside its answer

    def line(self, item_id):
        item = self.library.item(item_id)
        return f"{item_id} {item.title} | {render.status_line(item, self.library.records(item_id))[len('status: '):]}"

    def summary(self, ids):
        """The first line of an answer about several items: their status, counted per platform."""
        counts = {}
        for item_id in ids:
            item = self.library.item(item_id)
            for platform, word in status.words_of(item, self.library.records(item_id)).items():
                counts.setdefault(platform, Counter())[word] += 1
        if not counts:
            return "status: none (no item is in this answer)"
        said = "; ".join(f"{p} " + ", ".join(f"{k}={n}" for k, n in sorted(c.items())) for p, c in sorted(counts.items()))
        return f"status: {said} (only an item that is reviewed has been looked at by a second person)"

    # the tools: each gives (the text, the structured content)

    def assess_describe(self, arguments):
        said = describe.document()
        return (f"status: none (no item is in this answer)\nassess {said['version']}, contract {said['contract']}: "
                f"{len(said['commands'])} commands, {len(said['tools'])} tools; the structured content lists its "
                "schemas and words", said)

    def item_id(self, arguments):
        item_id = text_argument(arguments, "id", 100, required=True)
        if item_id not in self.library.ids():
            near = self.library.nearest(item_id)
            raise ToolError(f"unknown item {item_id[:40]!r}: an ID is like state:M1032 or detect:T1053.005"
                            + (f"; nearest valid ID: {near[0]}" if near else ""), code="unknown-id", nearest=near[:1])
        return item_id

    def assess_get(self, arguments):
        item_id = self.item_id(arguments)
        section = text_argument(arguments, "section")
        if section is not None and section not in SECTIONS:
            raise ToolError(f"unknown section {section[:40]!r}; valid: {', '.join(SECTIONS)}", code="unknown-section")
        args = argparse.Namespace(id=item_id, section=section, platform=text_argument(arguments, "platform"))
        item, platform, missing, body = cli.read(self.library, args)
        records = self.library.records(item_id)
        head = render.status_line(item, records, platform)
        text = body if body else f"nothing is written yet for: {', '.join(missing)}"
        # the cap is of the whole answer; the structured content is cut where the text is
        room = TEXT_CAP - len(head) - 1
        cut = len(text) > room
        said = cli.get_answer(item, records, section, platform, clean(body, room) if cut else body, missing,
                              self.private, cut)
        return f"{head}\n{text}", said

    def assess_list(self, arguments):
        kind, technique, mitigation, wanted, platform = (
            text_argument(arguments, name) for name in ("kind", "technique", "mitigation", "status", "platform"))
        limit = limit_argument(arguments, 200, 200)
        found = cli.listed(self.library, kind, technique, mitigation, wanted, platform)
        shown = found[:limit]
        lines = [self.summary(shown), f"{len(found)} items match", *(self.line(i) for i in shown)]
        if len(found) > limit:
            lines.append(f"and {len(found) - limit} more, not shown at limit {limit}")
        folded = platform.casefold() if platform else None
        return "\n".join(lines), cli.list_answer(self.library, found, folded, limit, self.private)

    def index(self):
        """{ID: (words of its title, of the names of what it is tied to, of its kind and ID)}, made once."""
        if self._words is None:
            self._words = {}
            names = {**{m: e.get("name", "") for m, e in self.library.index["mitigations"].items()},
                     **{t: e.get("name", "") for t, e in self.library.index["techniques"].items()}}
            for item_id in self.library.ids():
                item = self.library.item(item_id)
                entry = item.index_entry or {}
                tied = " ".join(names.get(x, "") for x in entry.get("techniques", entry.get("mitigations", [])))
                self._words[item_id] = tuple(frozenset(words(t)) for t in (item.title, tied, item.id.replace(":", " ")))
        return self._words

    def assess_find(self, arguments):
        query = text_argument(arguments, "query", 500, required=True)
        limit = limit_argument(arguments, 10, 50)
        terms = list(dict.fromkeys(words(query)))[:32]
        index = self.index()
        scores, matched = Counter(), {}
        for term in terms:
            hits = {}
            for item_id, fields in index.items():
                weight = sum(w for w, field in zip(WEIGHTS, fields) if term in field)
                if weight:
                    hits[item_id] = weight
            for item_id, weight in hits.items():
                # a word that few items have says more
                scores[item_id] += weight * math.log(1 + len(index) / len(hits))
                matched.setdefault(item_id, []).append(term)
        ranked = sorted(scores, key=lambda n: (-scores[n], n))[:limit]
        items = [{"id": n, "kind": self.library.item(n).kind, "title": self.library.item(n).title,
                  "status": status.words_of(self.library.item(n), self.library.records(n)), "matched": matched[n]}
                 for n in ranked]
        more = len(scores) - len(items)
        said = contract.answer("find", {"total": len(scores), "items": items, "more": more}, cut=more > 0,
                               private=self.private)
        if not ranked:
            return "status: none (no item matched)\nkeyword match over titles and the names of what they are tied to", said
        lines = [self.summary(ranked), f"{len(scores)} items have a word of the query; the best {len(items)}, "
                 "by keyword score:", *(f"{self.line(n)} | matched: {', '.join(matched[n])}" for n in ranked)]
        return "\n".join(lines), said

    def assess_gaps(self, arguments):
        limit = limit_argument(arguments, 200, 200)
        found = cli.unwritten(self.library)
        by_kind = cli.counts_by_kind(self.library, found)
        lines = [self.summary(found[:limit]), f"{len(found)} items have nothing written ("
                 + ", ".join(f"{k} {n}" for k, n in by_kind.items()) + ")"]
        lines += [f"{i} {self.library.item(i).title}" for i in found[:limit]]
        if len(found) > limit:
            lines.append(f"and {len(found) - limit} more, not shown at limit {limit}")
        return "\n".join(lines), cli.gaps_answer(self.library, found, limit, self.private)

    def assess_plan(self, arguments):
        """Build a plan from the two documents handed over as objects; read only, private."""
        clear_bytes = _encode_document(arguments["clear_plan"], "clear-plan/1", "clear_plan") \
            if arguments.get("clear_plan") is not None else None
        harden_bytes = _encode_document(arguments["harden_plan"], "harden-plan/1", "harden_plan") \
            if arguments.get("harden_plan") is not None else None
        as_of = _check_as_of(arguments)
        min_status = _check_min_status(arguments)
        folder = context.find(self.flag, os.environ)
        pack = context.read(folder, self.library, self.library.screen) if folder is not None else None
        try:
            built_plan, verdict, lines = serving.build(
                self.library, clear_bytes, harden_bytes, as_of=as_of, min_status=min_status, pack=pack)
        except BadInput as error:
            raise ToolError(str(error), private=True) from None
        if built_plan is None:
            raise ToolError(
                "the plan breaks an invariant, so it is not served",
                code="rejected", problems=lines, private=True)
        structured = json.loads(contract.dumps(built_plan))
        if verdict == serving.INCOMPLETE:
            self.meta = {"private": True, "exit": 3,
                         "notes": ["incomplete: the list at the top of the plan is what is missing"]}
        else:
            self.meta = {"private": True, "exit": 0, "notes": []}
        text = (f"status: {built_plan['standing']['weakest']} "
                "(the weakest content the plan rests on)\n"
                + render.plan_text(built_plan, [] if verdict == serving.CLEAN else lines))
        return text, structured

    def assess_fold(self, arguments):
        """Fold result records handed over as objects into the standing of every check of a plan; read only, private. No
        tool records a result: a record is data, and the answer is a pure function of the two arguments."""
        if arguments.get("plan") is None:
            raise ToolError("plan is required and must be an object with schema assess-plan/1", private=True)
        plan_bytes = _encode_document(arguments["plan"], "assess-plan/1", "plan")
        records = arguments.get("records")
        if not isinstance(records, list) or not all(isinstance(one, dict) for one in records):
            raise ToolError("records is required and must be a list of objects", private=True)
        if len(records) > cli.RECORD_CAP:
            raise ToolError(f"records holds more than {cli.RECORD_CAP} records", code="too-large", private=True)
        try:
            size = len(json.dumps(records, allow_nan=False).encode("utf-8"))
        except (ValueError, RecursionError, UnicodeError):
            raise ToolError("records cannot be encoded", private=True) from None
        if size > DOCUMENT_CAP * 4:
            raise ToolError("records is larger than the server reads", code="too-large", private=True)
        plan = json.loads(plan_bytes.decode("utf-8"))
        folded = standing.fold(plan, records)
        sha = plan.get("sha256")
        data = {"plan_sha256": sha if cli.results._hex(sha) else None, **folded}
        structured = contract.answer("fold", data, private=True)
        self.meta = {"private": True, "exit": 0, "notes": []}
        counts = folded["counts"]
        text = ("status: none (no item is in this answer)\ncounts: " + ", ".join(f"{word} {n}" for word, n in counts.items())
                + "\n" + "\n".join(f"{name} {value['standing']}: {value['why']}" for name, value in folded["steps"].items()))
        return text, structured

    def assess_lint(self, arguments):
        """Judge a plan against the inputs it was made from; read only, private."""
        if arguments.get("plan") is None:
            raise ToolError("plan is required and must be an object with schema assess-plan/1", private=True)
        plan_bytes = _encode_document(arguments["plan"], "assess-plan/1", "plan")
        clear_bytes = _encode_document(arguments["clear_plan"], "clear-plan/1", "clear_plan") \
            if arguments.get("clear_plan") is not None else None
        harden_bytes = _encode_document(arguments["harden_plan"], "harden-plan/1", "harden_plan") \
            if arguments.get("harden_plan") is not None else None
        as_of = _check_as_of(arguments)
        min_status = _check_min_status(arguments)
        try:
            document = json.loads(plan_bytes.decode("utf-8"))
        except (ValueError, RecursionError, UnicodeError):
            raise ToolError("the plan cannot be parsed", private=True) from None
        try:
            verdict, lines, notes = serving.lint_plan(
                document, clear_bytes, harden_bytes, self.library, as_of=as_of, min_status=min_status)
        except BadInput as error:
            raise ToolError(str(error), private=True) from None
        head = "status: none (no item is in this answer)"
        if verdict == serving.REFUSED:
            raise ToolError(
                "the plan breaks an invariant, so it is not served",
                head=head, code="rejected", problems=lines, private=True)
        structured = contract.answer("lint", {"verdict": verdict, "lines": lines}, notes=notes, private=True)
        if verdict == serving.INCOMPLETE:
            self.meta = {"private": True, "exit": 3,
                         "notes": ["incomplete: the plan is served with its list of what is missing"] + notes}
        else:
            self.meta = {"private": True, "exit": 0, "notes": notes}
        text = head + "\n" + verdict + "\n" + "\n".join(
            " ".join(clean(str(line), 300).split()) for line in lines[:50])
        return text, structured


def _tool(name, description, properties, required=()):
    schema = {"type": "object", "properties": properties, "additionalProperties": False}
    if required:
        schema["required"] = list(required)
    return {"name": name, "description": description, "inputSchema": schema,
            "annotations": {"readOnlyHint": True, "openWorldHint": False}}


def _string(description, **more):
    return {"type": "string", "description": description, **more}


def _limit(default, most):
    return {"type": "integer", "minimum": 1, "maximum": most, "description": f"at most this many; {default} if absent"}


def _object(description):
    return {"type": "object", "description": description}


# in a fixed order, so that a client can cache the list
TOOL_LIST = [
    _tool("assess_describe", "What this library emits: its schemas, tools, status words and sections, as "
                             "library-describe/1 in the structured content.", {}),
    _tool("assess_find", "Item IDs ranked by plain keyword match of free text against titles and the names of the "
                         "techniques or mitigations they are tied to. No model; synonyms are not matched.",
          {"query": _string("words to look for", maxLength=500), "limit": _limit(10, 50)}, ["query"]),
    _tool("assess_fold", "Fold result records handed over as objects into the standing of every check of a plan: five "
                         "counts and a word for each check, never a rate. Read only; records nothing; the answer is private. "
                         "pass-stated is a claim written in a file.",
          {"plan": _object("the plan, as an assess-plan/1 object"),
           "records": {"type": "array", "items": {"type": "object"}, "maxItems": cli.RECORD_CAP,
                       "description": "the assess-result/1 records, in the order they were written"}},
          ["plan", "records"]),
    _tool("assess_gaps", "The items with nothing written for them, counted by kind.", {"limit": _limit(200, 200)}),
    _tool("assess_get", "One section of a check by ID, after its trust status per platform. A check states what to look "
                        "at and what evidence would show it; it states no result.",
          {"id": _string("an item ID, for example state:M1032 or detect:T1053.005"),
           "section": _string("every section that has text if absent", enum=list(SECTIONS)),
           "platform": _string("an ATT&CK platform the item lists, for example Windows")}, ["id"]),
    _tool("assess_lint", "Judge a plan against the inputs it was made from. Read only; the answer is private.",
          {"plan": _object("the plan to judge, as an assess-plan/1 object"),
           "clear_plan": _object("a clear-plan/1 object the plan was made from"),
           "harden_plan": _object("a harden-plan/1 object the plan was made from"),
           "as_of": _string("the date the plan is for, YYYY-MM-DD", maxLength=10),
           "min_status": _string("hold checks whose item is below this status", enum=list(STATUSES))},
          ["plan"]),
    _tool("assess_list", "Item IDs and titles that match every filter given, each with its status per platform.",
          {"kind": _string("an item kind", enum=list(KINDS)),
           "technique": _string("an ATT&CK technique ID, for example T1021.001"),
           "mitigation": _string("an ATT&CK mitigation ID, for example M1032"),
           "platform": _string("for example Linux"),
           "status": _string("a trust status", enum=list(STATUSES)), "limit": _limit(200, 200)}),
    _tool("assess_plan", "Build an assessment plan from a clear plan and a hardening plan handed over as objects. "
                         "Read only; the answer is private.",
          {"clear_plan": _object("a clear-plan/1 object"),
           "harden_plan": _object("a harden-plan/1 object"),
           "as_of": _string("the date the plan is for, YYYY-MM-DD", maxLength=10),
           "min_status": _string("hold checks whose item is below this status", enum=list(STATUSES))}),
]
TOOL_LIST.sort(key=lambda tool: tool["name"])
ARGUMENTS = {tool["name"]: set(tool["inputSchema"]["properties"]) for tool in TOOL_LIST}


class Unavailable:
    """The tools when the library cannot be loaded: every call is answered with `internal`, and the server goes on."""
    private = True

    def __getattr__(self, name):
        def fail(arguments):
            raise RuntimeError("the library could not be loaded")
        return fail


def load_tools(data_dir, private, flag=None):
    try:
        return Tools(data_dir, private, flag)
    except Exception:
        log(traceback.format_exc())
        return Unavailable()


class Server:
    def __init__(self, tools):
        self.tools = tools
        # set by "initialize": requests without _meta are then of the handshake revisions
        self.initialized = False
        self.calls = deque()

    def answer(self, line):
        """The reply to one line, or None for what gets none."""
        try:
            message = json.loads(line.decode("utf-8"), parse_constant=_no_constant)
        except (ValueError, RecursionError):
            return _error(None, PARSE_ERROR, "the line is not JSON in UTF-8")
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _error(None, INVALID_REQUEST, "one JSON-RPC 2.0 object a line; batches are not taken")
        if "method" not in message and ("result" in message or "error" in message):
            return None   # a response: this server asks nothing
        number = message.get("id")
        sound_id = (isinstance(number, str) and len(number) <= ID_CAP) or (type(number) is int and abs(number) < 2 ** 63)
        method = message.get("method")
        if not isinstance(method, str) or ("id" in message and not sound_id):
            return _error(number if sound_id else None, INVALID_REQUEST,
                          f"a request needs a method and an id: an integer or a text of at most {ID_CAP} characters")
        if "id" not in message:
            return None   # a notification is never answered
        try:
            params = message.get("params", {})
            if not isinstance(params, dict):
                raise ProtocolError(INVALID_PARAMS, "params must be an object")
            return {"jsonrpc": "2.0", "id": number, "result": self.result(method, params)}
        except ProtocolError as error:
            return _error(number, error.code, str(error), error.data)
        except Exception:  # whatever it is, the next request is still served
            log(traceback.format_exc())
            return _error(number, INTERNAL, "internal error; the server's stderr has the detail")

    def result(self, method, params):
        meta = params.get("_meta")
        if isinstance(meta, dict) and VERSION_KEY in meta:
            return self.stateless(method, params, meta)
        if method == "initialize":
            return self.initialize(params)
        if method == "ping":
            return {}
        if method in ("tools/list", "tools/call", "server/discover"):
            if method == "server/discover" or not self.initialized:
                raise ProtocolError(INVALID_PARAMS, f"the request needs _meta {VERSION_KEY} ({MODERN}), or an "
                                                    f"initialize first ({', '.join(LEGACY)})")
            return self.tool_list(params) if method == "tools/list" else self.call(params)
        raise ProtocolError(NO_METHOD, clean(f"unknown method {method[:100]!r}", ERROR_CAP))

    def initialize(self, params):
        asked = params.get("protocolVersion")
        if not isinstance(asked, str):
            raise ProtocolError(INVALID_PARAMS, "initialize needs params.protocolVersion")
        self.initialized = True
        return {"protocolVersion": asked if asked in LEGACY else LEGACY[0], "capabilities": {"tools": {}},
                "serverInfo": SERVER}

    def stateless(self, method, params, meta):
        asked = meta[VERSION_KEY]
        if not isinstance(asked, str):
            raise ProtocolError(INVALID_PARAMS, f"_meta {VERSION_KEY} must be a text")
        if asked != MODERN:
            raise ProtocolError(UNSUPPORTED_VERSION, "Unsupported protocol version",
                                {"supported": [MODERN, *LEGACY], "requested": asked[:40]})
        if not isinstance(meta.get(CAPABILITIES_KEY), dict):
            raise ProtocolError(INVALID_PARAMS, f"the request needs _meta {CAPABILITIES_KEY}")
        cached = {"ttlMs": 300_000, "cacheScope": "private"}
        if method == "server/discover":
            result = {"supportedVersions": [MODERN], "capabilities": {"tools": {}}, **cached}
        elif method == "tools/list":
            result = {**self.tool_list(params), **cached}
        elif method == "tools/call":
            result = self.call(params)
        else:
            raise ProtocolError(NO_METHOD, clean(f"unknown method {method[:100]!r}", ERROR_CAP))
        return {"resultType": "complete", **result, "_meta": {"io.modelcontextprotocol/serverInfo": SERVER}}

    def tool_list(self, params):
        if params.get("cursor") is not None:
            raise ProtocolError(INVALID_PARAMS, "invalid cursor: the list has one page")
        return {"tools": TOOL_LIST}

    def call(self, params):
        name, arguments = params.get("name"), params.get("arguments", {})
        if not isinstance(name, str) or name not in ARGUMENTS:
            raise ProtocolError(INVALID_PARAMS, clean(f"Unknown tool: {name[:100]!r}" if isinstance(name, str) else "Unknown tool", ERROR_CAP))
        if not isinstance(arguments, dict):
            raise ProtocolError(INVALID_PARAMS, "arguments must be an object")
        command = name.removeprefix("assess_")
        try:
            unknown = sorted(set(arguments) - ARGUMENTS[name])
            if unknown:
                raise ToolError(f"unknown argument {unknown[0][:60]!r}; {name} takes: "
                                f"{', '.join(sorted(ARGUMENTS[name])) or 'none'}", code="unknown-argument")
            self.rate_limit()
            self.tools.meta = None
            text, structured = getattr(self.tools, name)(arguments)
            text = clean(text, TEXT_CAP)
        except ToolError as error:
            return self.refused(command, str(error), error.head, error.code, error.nearest, error.problems, error.private,
                                error.notes)
        except (ValueError, LookupError) as error:
            # the library's own words for a wrong filter, section or platform
            code = "unknown-platform" if isinstance(error, UnknownPlatform) \
                else "unknown-section" if isinstance(error, UnknownSection) \
                else "unknown-id" if isinstance(error, UnknownId) else "bad-input"
            return self.refused(command, str(error), None, code)
        except Exception:
            log(traceback.format_exc())
            return self.refused(command, "the files could not be read; the server's stderr has the detail", None,
                                "internal")
        found = {"content": [{"type": "text", "text": text}], "structuredContent": structured, "isError": False}
        meta = getattr(self.tools, "meta", None)
        if meta is not None:
            found["_meta"] = meta
        return found

    def refused(self, command, said, head, code, nearest=(), problems=(), private=False, notes=()):
        structured = contract.failure(command, code, clean(said, ERROR_CAP), nearest=nearest, problems=problems,
                                      notes=notes, private=private or self.tools.private)
        lines = "\n".join(" ".join(clean(str(p), 300).split()) for p in problems[:50])      # one line for each
        return {"content": [{"type": "text", "text": f"{head or 'status: none (no item was read)'}\n"
                                                      f"{clean(said, ERROR_CAP)}" + (f"\n{lines}" if lines else "")}],
                "structuredContent": structured, "isError": True}

    def rate_limit(self):
        now = time.monotonic()
        while self.calls and now - self.calls[0] > 60:
            self.calls.popleft()
        if len(self.calls) >= CALLS_PER_MINUTE:
            raise ToolError(f"more than {CALLS_PER_MINUTE} calls in a minute; this one was not run",
                            code="rate-limited")
        self.calls.append(now)


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


def _error(number, code, message, data=None):
    error = {"code": code, "message": message, **({} if data is None else {"data": data})}
    return {"jsonrpc": "2.0", "id": number, "error": error}


def serve(server, source, sink):
    """Answer each line of source on sink until source ends."""
    while True:
        line = source.readline(MESSAGE_CAP + 1)
        if not line:
            return
        if len(line) > MESSAGE_CAP and not line.endswith(b"\n"):
            while line and not line.endswith(b"\n"):   # drop the rest of it, a piece at a time
                line = source.readline(MESSAGE_CAP)
            reply = _error(None, INVALID_REQUEST, f"the message is longer than {MESSAGE_CAP} bytes")
        elif not line.strip():
            continue
        else:
            reply = server.answer(line)
        if reply is not None:
            # ASCII escapes: no newline inside, and nothing that cannot be encoded
            sink.write(json.dumps(reply, separators=(",", ":")).encode("ascii") + b"\n")
            sink.flush()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="assessplan-mcp", description="The items as an MCP server over stdio.")
    parser.add_argument("--data", help="a data folder other than the package's")
    parser.add_argument("--context", help="the private folder the plan tool reads, also FAMILY_PRIVATE_DIR; never a tool's argument")
    args = parser.parse_args(argv)
    # the protocol keeps the real stdout; anything else that is printed goes to stderr
    sys.stdout.flush()
    sink = os.fdopen(os.dup(sys.stdout.fileno()), "wb")
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
    sys.stdout = sys.stderr
    tools = load_tools(args.data or DATA, args.data is not None, args.context)
    log(f"serving {len(tools.library.ids())} items, read-only" if isinstance(tools, Tools)
        else "the library could not be loaded: every call is answered with an error")
    try:
        serve(Server(tools), sys.stdin.buffer, sink)
        sink.close()
    except (BrokenPipeError, KeyboardInterrupt):
        pass   # the client has gone
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
