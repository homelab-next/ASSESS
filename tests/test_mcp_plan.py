"""`plan` and `lint` over MCP (task 22): read only; what the caller hands over is a small document, never a path; the private
folder is the server's environment or its --context flag and never an argument; an answer is the command's, private, and
what the exit code says is in `_meta`; `describe` lists the plan schemas, commands and tools; the shapes only grew."""
import copy
import hashlib
import json
import unittest
from unittest import mock

from attackassess import contract, describe, lint, mcp, plan
from attackassess.files import DATA
from attackassess.model import STATUSES

from .planning import AS_OF, FIXTURES, document
from .support import REPO, make_data, run, tmp
from .test_mcp import INIT, call, talk

CLEAR = FIXTURES / "clear" / "phished-workstation.json"
HARDEN = FIXTURES / "harden" / "phished-workstation.json"
SMALL = "hunt-outcome-only"
STORED_PLAN = "tests/fixtures/plans/hunt-outcome-only.plan.json"

INCOMPLETE_NOTE_PLAN = "incomplete: the list at the top of the plan is what is missing"
INCOMPLETE_NOTE_LINT = "incomplete: the plan is served with its list of what is missing"
REFUSED_SAID = "the plan breaks an invariant, so it is not served"
NO_ITEM = "status: none (no item is in this answer)"
BOTH = ("assess_plan", "assess_lint")
TOOLS = ["assess_describe", "assess_find", "assess_fold", "assess_gaps", "assess_get", "assess_lint", "assess_list", "assess_plan"]


def clear_doc(name="phished-workstation"):
    return document("clear", name)


def harden_doc(name="phished-workstation"):
    return document("harden", name)


def incomplete_clear():
    found = clear_doc()
    found["handover"]["assess"]["undetected"] = ["T9999"]
    return found


def calls(*pairs, **kw):
    """The results of the tool calls (name, arguments), asked of one fresh server."""
    replies, _ = talk([call(name, arguments, number) for number, (name, arguments) in enumerate(pairs, 1)], **kw)
    return [reply["result"] for reply in replies[1:]]


_TOOLS = None


def local(name, arguments):
    """The result of one tool call, asked of a server in this process (for the many calls that are refused before any work)."""
    global _TOOLS
    if _TOOLS is None:
        _TOOLS = mcp.load_tools(DATA, False)
    server = mcp.Server(_TOOLS)
    server.initialized = True
    return server.answer(json.dumps(call(name, arguments)).encode())["result"]


def files(**documents):
    """{name: path} of documents written as the server would write them to the command: one file each."""
    folder = tmp()
    out = {}
    for name, value in documents.items():
        out[name] = folder / f"{name}.json"
        out[name].write_bytes(json.dumps(value).encode("utf-8"))
    return out


def command_plan(clear=None, harden=None, *more, env=None):
    """(exit code, the parsed output) of `plan --json` over documents."""
    given = files(**{k: v for k, v in (("clear", clear), ("harden", harden)) if v is not None})
    argv = ["plan", *(["--from", str(given["clear"])] if clear is not None else []),
            *(["--harden", str(given["harden"])] if harden is not None else []), "--as-of", AS_OF, "--json", *more]
    code, out, _ = run(*argv, env=env)
    return code, out


def command_lint(served, clear=None, harden=None, *more):
    given = files(plan=served, **{k: v for k, v in (("clear", clear), ("harden", harden)) if v is not None})
    argv = ["lint", str(given["plan"]), *(["--from", str(given["clear"])] if clear is not None else []),
            *(["--harden", str(given["harden"])] if harden is not None else []), "--as-of", AS_OF, "--json", *more]
    code, out, _ = run(*argv)
    return code, json.loads(out)


def one_line(test, text):
    test.assertEqual(len(text.splitlines()), 1, repr(text[:200]))
    test.assertTrue(text.isprintable(), repr(text[:200]))


class Tools(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        replies, _ = talk([{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}])
        cls.tools = {t["name"]: t for t in replies[1]["result"]["tools"]}

    def test_the_list_is_the_five_and_the_two_in_a_fixed_order(self):
        self.assertEqual([t["name"] for t in mcp.TOOL_LIST], TOOLS)
        self.assertEqual(sorted(self.tools), TOOLS)
        self.assertEqual(list(self.tools), TOOLS)

    def test_both_are_read_only_closed_and_say_their_answer_is_private(self):
        for name in BOTH:
            tool = self.tools[name]
            with self.subTest(tool=name):
                self.assertIs(tool["annotations"]["readOnlyHint"], True)
                self.assertIs(tool["annotations"]["openWorldHint"], False)
                self.assertIs(tool["inputSchema"]["additionalProperties"], False)
                self.assertIn("private", tool["description"].lower())
                self.assertIn("read", tool["description"].lower())

    def test_the_arguments_are_the_documents_as_objects_a_date_and_a_status(self):
        plan_tool, lint_tool = self.tools["assess_plan"]["inputSchema"], self.tools["assess_lint"]["inputSchema"]
        self.assertEqual(sorted(plan_tool["properties"]), ["as_of", "clear_plan", "harden_plan", "min_status"])
        self.assertEqual(sorted(lint_tool["properties"]), ["as_of", "clear_plan", "harden_plan", "min_status", "plan"])
        self.assertEqual(plan_tool.get("required", []), [])
        self.assertEqual(lint_tool["required"], ["plan"])
        for schema in (plan_tool, lint_tool):
            props = schema["properties"]
            for key in ("clear_plan", "harden_plan", "plan"):
                if key in props:
                    self.assertEqual(props[key]["type"], "object", key)
            self.assertEqual(props["as_of"]["type"], "string")
            self.assertLessEqual(props["as_of"]["maxLength"], 10)
            self.assertEqual(props["min_status"]["type"], "string")
            self.assertEqual(props["min_status"]["enum"], list(STATUSES))

    def test_no_argument_names_a_place_a_person_an_answer_or_an_approval(self):
        banned = ("path", "file", "dir", "folder", "data", "context", "url", "binding", "name", "person", "reviewer", "author",
                  "runner", "who", "result", "answer", "decision", "authenticated", "accept", "approve", "approval",
                  "acknowledg", "hash", "sha", "pack")
        for name in BOTH:
            for key in self.tools[name]["inputSchema"]["properties"]:
                for word in banned:
                    self.assertNotIn(word, key, (name, key))

    def test_the_server_names_no_tool_that_records_anything(self):
        for name in self.tools:
            for word in ("record", "accept", "decide", "approve", "result", "write", "save", "run", "send"):
                self.assertNotIn(word, name)

    def test_a_key_that_names_a_place_a_person_or_an_answer_is_refused_and_never_echoed(self):
        extras = [("context", "/somewhere/pack"), ("path", "/etc/passwd"), ("file", "/etc/passwd"), ("folder", "/x"),
                  ("data", "/x"), ("dir", "/x"), ("url", "http://example.invalid/x"), ("name", "Sam"),
                  ("person", "Sam"), ("answer", "proceed"), ("decision", "accept"), ("approve", True),
                  ("acknowledged", ["x"]), ("approval_sha256", "a" * 64), ("sha256", "a" * 64), ("pack", {}),
                  ("from", "/etc/passwd"), ("harden", "/etc/passwd"), ("source", "/etc/passwd")]
        asked = []
        for name, base in (("assess_plan", {}), ("assess_lint", {"plan": {"schema": "assess-plan/1"}})):
            for key, value in extras:
                asked.append((name, {**base, key: value}))
        got = calls(*asked)
        for (name, arguments), reply in zip(asked, got):
            with self.subTest(tool=name, arguments=str(arguments)[:80]):
                self.assertIs(reply["isError"], True)
                self.assertEqual(reply["structuredContent"]["error"]["code"], "unknown-argument")
                text = json.dumps(reply)
                for echoed in ("/somewhere/pack", "/etc/passwd", "example.invalid", "Sam", "proceed"):
                    self.assertNotIn(echoed, text)


class Hostile(unittest.TestCase):
    """A hostile argument is refused with a clear error: one printable line, the value never echoed, and nothing read."""

    def refused(self, name, arguments, codes=("bad-input",)):
        reply = local(name, arguments)
        self.assertIs(reply["isError"], True, str(arguments)[:100])
        found = reply["structuredContent"]
        self.assertIs(found["ok"], False)
        self.assertIn(found["error"]["code"], codes, str(arguments)[:100])
        self.assertIs(found["private"], True)
        self.assertEqual(found["error"]["problems"], [])
        one_line(self, found["error"]["message"])
        self.assertGreater(len(found["error"]["message"]), 10)
        text = reply["content"][0]["text"]
        self.assertTrue(text.startswith("status: "), text[:80])
        self.assertNotIn("steps", found)
        return reply

    def test_a_document_that_is_not_an_object_of_its_schema(self):
        wrong = ["text", [1], 5, True, 2.5, "/etc/passwd", "../x.json", str(CLEAR), {}, {"schema": "other/1"},
                 {"schema": 5}, {"schema": ["clear-plan/1"]}]
        sides = (("clear_plan", "harden-plan/1"), ("harden_plan", "clear-plan/1"), ("plan", "clear-plan/1"))
        for key, other in sides:
            for value in wrong + [{"schema": other}] + ([{"schema": "harden-plan/1"}] if key == "plan" else []):
                with self.subTest(argument=key, value=str(value)[:40]):
                    if key != "plan":
                        self.refused("assess_plan", {key: value})
                    self.refused("assess_lint", {**({"plan": {"schema": "assess-plan/1"}} if key != "plan" else {}), key: value})

    def test_a_path_is_not_read_and_its_file_is_not_in_the_answer(self):
        for key in ("clear_plan", "harden_plan"):
            for value in (str(CLEAR), str(HARDEN), "tests/fixtures/clear/phished-workstation.json", "file:///etc/passwd"):
                reply = self.refused("assess_plan", {key: value})
                self.assertNotIn("phished", json.dumps(reply))
                self.assertNotIn(value, json.dumps(reply))
        self.refused("assess_lint", {"plan": STORED_PLAN})

    def test_a_date_is_ten_ascii_characters_of_the_shape_and_nothing_else(self):
        for value in (5, True, 2.5, ["2026-12-07"], {"a": 1}, "", "yesterday", "../../etc/passwd", "/etc/passwd", "2026-12-07\n",
                      "2026-12-07 ", " 2026-12-07", "2026-12-07\nstatus: reviewed", "2026-12-07\x00", "x" * 500, "20261207",
                      "2026/12/07", "２０２６-12-07", "2026-12-07T00:00:00", "2026-1-7"):
            for name, base in (("assess_plan", {}), ("assess_lint", {"plan": {"schema": "assess-plan/1"}})):
                with self.subTest(tool=name, value=repr(value)[:40]):
                    reply = self.refused(name, {**base, "as_of": value})
                    for echoed in ("reviewed", "etc/passwd", "x" * 20):
                        self.assertNotIn(echoed, json.dumps(reply))

    def test_a_minimum_status_is_one_of_the_words(self):
        for value in (5, True, ["drafted"], {"a": 1}, "", "wizard", "DRAFTED", "../x", "drafted\n", "perfect", "x" * 500):
            for name, base in (("assess_plan", {}), ("assess_lint", {"plan": {"schema": "assess-plan/1"}})):
                with self.subTest(tool=name, value=repr(value)[:40]):
                    self.refused(name, {**base, "min_status": value})

    def test_a_document_over_the_cap_is_refused_as_too_large_before_it_is_read(self):
        self.assertLess(mcp.DOCUMENT_CAP, mcp.MESSAGE_CAP)
        self.assertGreaterEqual(mcp.DOCUMENT_CAP, 300_000)         # a stored plan of the fixtures is under it
        for key, schema in (("clear_plan", "clear-plan/1"), ("harden_plan", "harden-plan/1")):
            big = {"schema": schema, "pad": "a" * mcp.DOCUMENT_CAP}
            self.refused("assess_plan", {key: big}, codes=("too-large",))
        big = {"schema": "assess-plan/1", "pad": "a" * mcp.DOCUMENT_CAP}
        self.refused("assess_lint", {"plan": big}, codes=("too-large",))
        self.refused("assess_lint", {"plan": {"schema": "assess-plan/1"}, "harden_plan": {
            "schema": "harden-plan/1", "pad": "a" * mcp.DOCUMENT_CAP}}, codes=("too-large",))

    def test_a_document_just_under_the_cap_is_taken_as_a_document(self):
        small = {"schema": "clear-plan/1"}
        room = mcp.DOCUMENT_CAP - len(json.dumps({**small, "pad": ""}).encode("utf-8"))
        reply = calls(("assess_plan", {"clear_plan": {**small, "pad": "a" * room}}))[0]
        self.assertNotEqual(reply["structuredContent"].get("error", {}).get("code"), "too-large")

    def test_null_is_an_argument_left_out(self):
        got = calls(("assess_plan", {}), ("assess_plan", {"clear_plan": None, "harden_plan": None, "as_of": None,
                                                           "min_status": None}))
        self.assertIs(got[0]["isError"], False)
        self.assertEqual(got[0], got[1])

    def test_an_arguments_value_that_is_not_an_object_is_an_error(self):
        replies, _ = talk([call("assess_plan", None) | {"params": {"name": "assess_plan", "arguments": [1]}},
                           call("assess_lint") | {"params": {"name": "assess_lint", "arguments": "x"}}])
        for reply in replies[1:]:
            self.assertEqual(reply["error"]["code"], -32602)

    def test_lint_needs_its_plan(self):
        reply = calls(("assess_lint", {}))[0]
        self.assertIs(reply["isError"], True)
        self.assertEqual(reply["structuredContent"]["error"]["code"], "bad-input")
        self.assertIs(reply["structuredContent"]["private"], True)


class Plan(unittest.TestCase):
    def test_the_structured_content_is_what_plan_json_prints_byte_for_byte(self):
        replies = calls(("assess_plan", {"clear_plan": clear_doc(), "harden_plan": harden_doc(), "as_of": AS_OF}))
        got = replies[0]
        code, out = command_plan(clear_doc(), harden_doc())
        self.assertEqual(code, 0)
        self.assertIs(got["isError"], False)
        self.assertEqual(got["structuredContent"], json.loads(out))
        self.assertEqual(contract.dumps(got["structuredContent"]), out)
        self.assertEqual(got["structuredContent"]["schema"], "assess-plan/1")
        self.assertEqual(got["_meta"], {"private": True, "exit": 0, "notes": []})
        text = got["content"][0]["text"]
        lines = text.splitlines()
        self.assertTrue(lines[0].startswith("status: "), lines[0])
        self.assertIn(got["structuredContent"]["standing"]["weakest"], lines[0])
        self.assertEqual(lines[1], got["structuredContent"]["standing"]["line"])
        self.assertTrue(got["structuredContent"]["standing"]["line"].endswith("It states no result."))

    def test_one_side_the_other_or_none_is_the_commands_plan_too(self):
        cases = [(clear_doc(SMALL), None), (None, harden_doc(SMALL)), (None, None), (clear_doc(SMALL), harden_doc(SMALL))]
        asked = [("assess_plan", {**({"clear_plan": c} if c is not None else {}), **({"harden_plan": h} if h is not None else {}),
                                  "as_of": AS_OF}) for c, h in cases]
        for (c, h), reply in zip(cases, calls(*asked)):
            with self.subTest(clear=c is not None, harden=h is not None):
                code, out = command_plan(c, h)
                self.assertEqual((reply["isError"], code), (False, 0))
                self.assertEqual(contract.dumps(reply["structuredContent"]), out)

    def test_the_callers_date_and_minimum_status_are_the_commands(self):
        got = calls(("assess_plan", {"clear_plan": clear_doc(SMALL), "min_status": "skeleton", "as_of": AS_OF}),
                    ("assess_plan", {"clear_plan": clear_doc(SMALL)}),
                    ("assess_plan", {"clear_plan": clear_doc(SMALL), "as_of": "2026-02-30"}))
        self.assertEqual(contract.dumps(got[0]["structuredContent"]),
                         command_plan(clear_doc(SMALL), None, "--min-status", "skeleton")[1])
        given = files(clear=clear_doc(SMALL))
        code, out, _ = run("plan", "--from", str(given["clear"]), "--json")
        self.assertEqual((code, contract.dumps(got[1]["structuredContent"])), (0, out))
        self.assertIsNone(got[1]["structuredContent"]["as_of"])
        code, out, _ = run("plan", "--from", str(given["clear"]), "--as-of", "2026-02-30", "--json")
        self.assertEqual((code, contract.dumps(got[2]["structuredContent"])), (0, out))

    def test_an_incomplete_plan_is_served_with_its_list_first_and_exit_3_in_meta(self):
        got = calls(("assess_plan", {"clear_plan": incomplete_clear(), "as_of": AS_OF}))[0]
        code, out = command_plan(incomplete_clear())
        self.assertEqual(code, 3)
        self.assertIs(got["isError"], False)
        self.assertEqual(contract.dumps(got["structuredContent"]), out)
        self.assertTrue(got["structuredContent"]["incomplete"])
        self.assertEqual(got["_meta"], {"private": True, "exit": 3, "notes": [INCOMPLETE_NOTE_PLAN]})
        text = got["content"][0]["text"]
        self.assertTrue(text.startswith("status: "))
        self.assertLess(text.index("## Incomplete"), text.index("## Checks"))
        self.assertLess(text.index("## Incomplete"), text.index("## Decisions"))

    def test_a_plan_the_linter_refuses_is_an_error_with_the_lines_and_no_plan(self):
        server = mcp.Server(mcp.load_tools(DATA, False))
        server.answer(json.dumps(INIT).encode())
        lines = ["I05 refused for the test", "A12 and a second line"]
        with mock.patch.object(lint, "problems", return_value=lines):
            reply = server.answer(json.dumps(call("assess_plan", {"clear_plan": clear_doc(SMALL), "as_of": AS_OF})).encode())["result"]
        self.assertIs(reply["isError"], True)
        found = reply["structuredContent"]
        self.assertEqual((found["ok"], found["command"], found["error"]["code"], found["private"]),
                         (False, "plan", "rejected", True))
        self.assertEqual(found["error"]["message"], REFUSED_SAID)
        self.assertEqual(found["error"]["problems"], lines)
        self.assertNotIn("steps", json.dumps(found))
        self.assertNotIn("_meta", reply)
        shown = reply["content"][0]["text"].splitlines()
        self.assertTrue(shown[0].startswith("status: "))
        self.assertEqual(shown[1:], [REFUSED_SAID, *lines])
        self.assertNotIn("assess-plan/1", json.dumps(reply))

    def test_two_processes_under_another_seed_zone_and_locale_say_the_same(self):
        asked = ("assess_plan", {"clear_plan": clear_doc(SMALL), "harden_plan": harden_doc(SMALL), "as_of": AS_OF})
        a = calls(asked, env={"PYTHONHASHSEED": "1", "LC_ALL": "C"})
        b = calls(asked, env={"PYTHONHASHSEED": "2", "TZ": "Pacific/Kiritimati"})
        self.assertEqual(a, b)

    def test_the_hostile_handover_never_refuses_an_honest_input(self):
        for name in ("ransomware-in-progress", "leaked-cloud-key", "identity-no-foothold"):
            reply = calls(("assess_plan", {"clear_plan": clear_doc(name), "harden_plan": harden_doc(name), "as_of": AS_OF}))[0]
            with self.subTest(name=name):
                self.assertIs(reply["isError"], False)
                self.assertIn(reply["_meta"]["exit"], (0, 3))


class Lint(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan = json.loads(command_plan(clear_doc(), harden_doc())[1])
        cls.small = json.loads(command_plan(clear_doc(SMALL), harden_doc(SMALL))[1])

    def test_a_served_plan_is_clean_and_the_answer_is_the_commands_with_exit_0_in_meta(self):
        got = calls(("assess_lint", {"plan": self.small, "clear_plan": clear_doc(SMALL), "harden_plan": harden_doc(SMALL),
                                     "as_of": AS_OF}))[0]
        self.assertIs(got["isError"], False)
        code, said = command_lint(self.small, clear_doc(SMALL), harden_doc(SMALL))
        self.assertEqual(code, 0)
        self.assertEqual(got["structuredContent"], said)
        self.assertEqual(got["structuredContent"]["data"], {"verdict": "clean", "lines": []})
        self.assertIs(got["structuredContent"]["private"], True)
        self.assertEqual(got["structuredContent"]["schema"], "library-answer/1")
        self.assertEqual(got["_meta"], {"private": True, "exit": 0, "notes": []})
        self.assertEqual(got["content"][0]["text"].splitlines(), [NO_ITEM, "clean"])

    def test_the_stored_plan_of_the_fixtures_lints_clean_from_its_inputs(self):
        stored = json.loads((REPO / STORED_PLAN).read_text(encoding="utf-8"))
        self.assertEqual(stored, self.small)
        got = calls(("assess_lint", {"plan": stored, "clear_plan": clear_doc(SMALL), "harden_plan": harden_doc(SMALL),
                                     "as_of": AS_OF}))[0]
        self.assertEqual(got["structuredContent"]["data"]["verdict"], "clean")

    def test_a_hand_edited_plan_is_an_error_with_the_linters_lines_and_none_of_the_text(self):
        edited = copy.deepcopy(self.small)
        edited["steps"][1]["do"] = "ZXQ-marker the device is now secure"
        edited = plan.seal(edited)
        got = calls(("assess_lint", {"plan": edited, "clear_plan": clear_doc(SMALL), "harden_plan": harden_doc(SMALL),
                                     "as_of": AS_OF}))[0]
        code, said = command_lint(edited, clear_doc(SMALL), harden_doc(SMALL))
        self.assertEqual(code, 1)
        self.assertIs(got["isError"], True)
        self.assertEqual(got["structuredContent"], said)
        found = got["structuredContent"]
        self.assertEqual((found["ok"], found["command"], found["error"]["code"], found["private"]),
                         (False, "lint", "rejected", True))
        self.assertEqual(found["error"]["message"], REFUSED_SAID)
        problems = found["error"]["problems"]
        self.assertTrue(problems)
        for line in problems:
            one_line(self, line)
            self.assertRegex(line, r"^[A-Z]\d\d ")
        self.assertNotIn("ZXQ-marker", json.dumps(got))
        shown = got["content"][0]["text"].splitlines()
        self.assertEqual(shown[0], NO_ITEM)
        self.assertEqual(shown[1], REFUSED_SAID)
        self.assertEqual(shown[2:], [" ".join(line.split()) for line in problems[:50]])
        self.assertNotIn("_meta", got)

    def test_the_callers_own_date_is_the_one_the_plain_plan_is_rebuilt_with(self):
        got = calls(("assess_lint", {"plan": self.small, "clear_plan": clear_doc(SMALL), "harden_plan": harden_doc(SMALL)}),
                    ("assess_lint", {"plan": self.small, "clear_plan": clear_doc(SMALL), "harden_plan": harden_doc(SMALL),
                                     "as_of": "2026-12-08"}))
        for reply in got:
            self.assertIs(reply["isError"], True)
            self.assertEqual(reply["structuredContent"]["error"]["code"], "rejected")

    def test_the_callers_minimum_status_is_the_one_used_as_the_command_uses_it(self):
        clear, harden = clear_doc(), harden_doc()
        for word in ("skeleton", "rejected", "reviewed", "tested"):
            with self.subTest(min_status=word):
                made, same, other = calls(
                    ("assess_plan", {"clear_plan": clear, "harden_plan": harden, "as_of": AS_OF, "min_status": word}),
                    ("assess_lint", {"plan": self.plan, "clear_plan": clear, "harden_plan": harden, "as_of": AS_OF,
                                     "min_status": word}),
                    ("assess_lint", {"plan": json.loads(command_plan(clear, harden, "--min-status", word)[1]),
                                     "clear_plan": clear, "harden_plan": harden, "as_of": AS_OF, "min_status": word}))
                self.assertEqual(contract.dumps(made["structuredContent"]), command_plan(clear, harden, "--min-status", word)[1])
                code, said = command_lint(self.plan, clear, harden, "--min-status", word)
                self.assertEqual((same["isError"], same["structuredContent"]), (code == 1, said))
                code, said = command_lint(json.loads(command_plan(clear, harden, "--min-status", word)[1]), clear, harden,
                                          "--min-status", word)
                self.assertEqual((other["isError"], other["structuredContent"]), (code == 1, said))

    def test_the_inputs_the_plan_was_made_from_are_needed_and_judged_as_the_command_does(self):
        asked = [{"plan": self.small, "as_of": AS_OF}, {"plan": self.small, "clear_plan": clear_doc(SMALL), "as_of": AS_OF},
                 {"plan": self.small, "harden_plan": harden_doc(SMALL), "as_of": AS_OF}]
        argv = [(None, None), (clear_doc(SMALL), None), (None, harden_doc(SMALL))]
        for reply, (c, h) in zip(calls(*[("assess_lint", a) for a in asked]), argv):
            code, said = command_lint(self.small, c, h)
            with self.subTest(clear=c is not None, harden=h is not None):
                self.assertEqual(reply["structuredContent"], said)
                self.assertEqual(reply["isError"], code == 1)

    def test_an_incomplete_plan_lints_incomplete_with_exit_3_and_its_note(self):
        clear = incomplete_clear()
        served = json.loads(command_plan(clear)[1])
        got = calls(("assess_lint", {"plan": served, "clear_plan": clear, "as_of": AS_OF}))[0]
        code, said = command_lint(served, clear)
        self.assertEqual(code, 3)
        self.assertIs(got["isError"], False)
        self.assertEqual(got["structuredContent"], said)
        self.assertEqual(got["structuredContent"]["data"]["verdict"], "incomplete")
        self.assertEqual(got["_meta"], {"private": True, "exit": 3, "notes": [INCOMPLETE_NOTE_LINT]})
        shown = got["content"][0]["text"].splitlines()
        self.assertEqual(shown[:2], [NO_ITEM, "incomplete"])
        self.assertEqual(shown[2:], [" ".join(line.split()) for line in said["data"]["lines"][:50]])

    def test_a_plan_made_by_the_server_and_one_made_by_the_command_lint_the_same(self):
        got = calls(("assess_plan", {"clear_plan": clear_doc(SMALL), "harden_plan": harden_doc(SMALL), "as_of": AS_OF}))[0]
        again = calls(("assess_lint", {"plan": got["structuredContent"], "clear_plan": clear_doc(SMALL),
                                       "harden_plan": harden_doc(SMALL), "as_of": AS_OF}))[0]
        self.assertEqual(again["structuredContent"]["data"]["verdict"], "clean")


class Environment(unittest.TestCase):
    """A pack comes from the server's environment or its --context flag; no answer names it; no argument carries it."""
    PACK = "/nonexistent/pack-folder-for-the-test"
    OTHER = "/nonexistent/other-folder-for-the-test"

    def asked(self):
        return [("assess_plan", {"clear_plan": clear_doc(SMALL), "as_of": AS_OF}),
                ("assess_lint", {"plan": json.loads(command_plan(clear_doc(SMALL))[1]), "clear_plan": clear_doc(SMALL),
                                 "as_of": AS_OF})]

    def test_the_flag_and_the_variable_are_taken_and_never_named_in_any_answer(self):
        asked = self.asked()
        plain = calls(*asked)
        for args, env in (((), {"FAMILY_PRIVATE_DIR": self.OTHER}), (("--context", self.PACK), {}),
                          (("--context", self.PACK), {"FAMILY_PRIVATE_DIR": self.OTHER}), (("--context", ""), {})):
            with self.subTest(args=args, env=env):
                got = calls(*asked, args=args, env=env)
                for reply in got:
                    self.assertIs(reply["isError"], False)
                    text = json.dumps(reply)
                    for named in (self.PACK, self.OTHER, "pack-folder", "other-folder"):
                        self.assertNotIn(named, text)
                self.assertEqual(got[0]["structuredContent"]["schema"], "assess-plan/1")
                # the plan command is given the same flag and environment: what it prints is what the tool serves
                given = files(clear=clear_doc(SMALL))
                code, out, _ = run("plan", "--from", str(given["clear"]), "--as-of", AS_OF, "--json", *args, env=env)
                self.assertEqual((code, contract.dumps(got[0]["structuredContent"])), (0, out))
                self.assertEqual(got[1]["structuredContent"]["data"]["verdict"], "clean")
                self.assertTrue(got[0]["_meta"]["private"] and got[1]["_meta"]["private"])
        self.assertEqual(plain[0]["structuredContent"]["schema"], "assess-plan/1")

    def test_the_server_starts_with_the_flag_and_says_nothing_of_it_on_stderr(self):
        replies, err = talk([call("assess_gaps")], args=("--context", self.PACK), env={"FAMILY_PRIVATE_DIR": self.OTHER})
        self.assertIs(replies[1]["result"]["isError"], False)
        self.assertNotIn("pack-folder", err)
        self.assertNotIn("other-folder", err)
        self.assertNotIn("Traceback", err)

    def test_the_factory_takes_the_flag_and_nothing_else_names_a_folder(self):
        tools = mcp.load_tools(DATA, False, "/nonexistent/x")
        self.assertIsInstance(tools, mcp.Tools)
        self.assertIsInstance(mcp.load_tools(DATA, False), mcp.Tools)


class Nothing(unittest.TestCase):
    """Nothing is recorded, written or shown that is a decision, an approval or an acknowledgement."""
    WORDS = ("acknowledg", "approval_sha", "approval_hash", "approved_by", "accepted_by", "acceptance")

    def keys(self, value):
        if isinstance(value, dict):
            for key, inner in value.items():
                yield key
                yield from self.keys(inner)
        elif isinstance(value, list):
            for inner in value:
                yield from self.keys(inner)

    def test_no_key_or_text_of_an_answer_holds_an_approval_hash_or_an_acknowledgement(self):
        served = json.loads(command_plan(clear_doc(SMALL), harden_doc(SMALL))[1])
        got = calls(("assess_plan", {"clear_plan": clear_doc(SMALL), "harden_plan": harden_doc(SMALL), "as_of": AS_OF}),
                    ("assess_lint", {"plan": served, "clear_plan": clear_doc(SMALL), "harden_plan": harden_doc(SMALL),
                                     "as_of": AS_OF}))
        for reply in got:
            text = json.dumps(reply).lower()
            for word in self.WORDS:
                self.assertNotIn(word, text)
            for key in self.keys(reply):
                for word in self.WORDS:
                    self.assertNotIn(word, key.lower())

    def test_a_decision_of_the_plan_stays_at_its_default_and_is_never_answered(self):
        got = calls(("assess_plan", {"clear_plan": clear_doc(SMALL), "harden_plan": harden_doc(SMALL), "as_of": AS_OF}))[0]
        for decision in got["structuredContent"]["decisions"]:
            self.assertIn(decision["default"], ("do not proceed", "keep watching"))
            self.assertNotIn("answered", decision)
            self.assertNotIn("chosen", decision)

    def test_the_calls_write_nothing_in_the_repository_the_data_folder_or_the_working_folder(self):
        data = make_data()

        def listing(folder):
            return sorted((str(p.relative_to(folder)), p.stat().st_size, p.stat().st_mtime_ns) for p in folder.rglob("*")
                          if "__pycache__" not in p.parts and ".git" not in p.parts)
        before, before_data = listing(REPO), listing(data)
        served = json.loads(command_plan(clear_doc(SMALL))[1])
        calls(("assess_plan", {"clear_plan": clear_doc(SMALL), "as_of": AS_OF}),
              ("assess_lint", {"plan": served, "clear_plan": clear_doc(SMALL), "as_of": AS_OF}),
              ("assess_plan", {"clear_plan": {"schema": "other/1"}}), args=["--data", str(data)])
        self.assertEqual(listing(data), before_data)
        self.assertEqual(listing(REPO), before)

    def test_the_source_of_the_server_still_starts_nothing_and_reaches_no_network(self):
        text = (REPO / "attackassess" / "mcp.py").read_text(encoding="utf-8")
        import re
        self.assertIsNone(re.search(r"\bsubprocess\b|\burllib\b|\bsocket\b|\bhttp\b", text))
        for word in ("assess_result", "assess_accept", "assess_decide", "assess_handback", "assess_record"):
            self.assertNotIn(word, text)

    def test_an_answer_about_a_data_folder_is_private_and_does_not_name_it(self):
        data = make_data()
        reply = calls(("assess_plan", {"clear_plan": clear_doc(SMALL), "as_of": AS_OF}), args=["--data", str(data)])[0]
        self.assertIs(reply["isError"], False)
        self.assertNotIn(str(data), json.dumps(reply))
        self.assertEqual(reply["_meta"]["private"], True)


class Describe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.said = json.loads(run("describe", "--json")[1])

    def test_the_process_and_the_module_say_the_same(self):
        self.assertEqual(self.said, describe.document())

    def test_the_plan_schema_is_private_with_its_hash_rule_and_its_map(self):
        rule = self.said["schemas"]["assess-plan/1"]
        self.assertIs(rule["private"], True)
        self.assertEqual(rule["hash"], {"field": "sha256", "without": ["sha256"]})
        self.assertIn("standing.counts", rule["maps"])
        self.assertTrue(set(rule) <= {"private", "hash", "maps", "emitted"})

    def test_the_two_plans_are_listed_as_read_with_their_closed_lists_of_fields(self):
        clear, harden = self.said["schemas"]["clear-plan/1"], self.said["schemas"]["harden-plan/1"]
        for rule in (clear, harden):
            self.assertIs(rule["private"], True)
            self.assertEqual(rule["hash"], {"field": "sha256", "without": ["sha256"]})
            self.assertIs(rule["emitted"], False)
        self.assertEqual(clear["reads"], [
            "schema", "library", "version", "sha256", "record_id", "record_sha256", "record_confirmed", "attack_version",
            "as_of", "incomplete", "return_to_hunt", "declaration.severity", "standing.weakest", "hardening.source_sha256",
            "handover.assess.claims[].claim", "handover.assess.claims[].target", "handover.assess.claims[].after_step",
            "handover.assess.undetected", "handover.assess.monitor.days", "handover.assess.monitor.exit",
            "handover.assess.monitor.watched", "handover.assess.monitor.also_watch", "handover.harden[].techniques",
            "steps[].id", "steps[].action", "steps[].target", "steps[].title", "steps[].approver"])
        self.assertEqual(harden["reads"], [
            "schema", "library", "version", "sha256", "as_of", "input.clear_plan_sha256", "standing.weakest", "incomplete",
            "handover.assess[].claim", "handover.assess[].subject", "handover.assess[].after_step",
            "measures[].mitigation", "measures[].name", "measures[].techniques", "measures[].where",
            "normalize[].subject", "normalize[].clear_step", "normalize[].action", "normalize[].target",
            "normalize[].owner", "normalize[].due", "normalize[].clear_lifts",
            "steps[].id", "steps[].action", "steps[].subject", "steps[].approver"])
        self.assertEqual(set(self.said["schemas"]), {"library-catalogue/1", "library-describe/1", "library-answer/1",
                                                     "assess-plan/1", "assess-result/1", "assess-handback/1", "clear-plan/1",
                                                 "harden-plan/1"})

    def test_the_plan_commands_are_listed_with_their_examples_and_an_unknown_that_runs(self):
        names = {c["name"]: c for c in self.said["commands"]}
        self.assertEqual(list(names), ["describe", "catalogue", "get", "list", "gaps", "hash", "check", "plan", "lint", "handover", "result", "fold", "handback",
                                     "improvement"])
        inputs = ["--from", "tests/fixtures/clear/hunt-outcome-only.json", "--harden", "tests/fixtures/harden/hunt-outcome-only.json",
                  "--as-of", "2026-12-07"]
        absent = "tests/fixtures/plans/absent.json"
        self.assertEqual(names["plan"], {"name": "plan", "emits": "assess-plan/1",
                                         "arguments": ["from", "harden", "as-of", "min-status", "format"],
                                         "example": ["plan", *inputs, "--json"], "unknown": ["plan", "--from", absent, "--json"]})
        self.assertEqual(names["lint"], {"name": "lint", "emits": "library-answer/1",
                                         "arguments": ["plan", "from", "harden", "as-of", "min-status"],
                                         "example": ["lint", STORED_PLAN, *inputs, "--json"], "unknown": ["lint", absent, "--json"]})
        self.assertEqual(names["handover"], {"name": "handover", "emits": "library-answer/1",
                                             "arguments": ["plan", "to", "from", "harden", "as-of", "min-status"],
                                             "example": ["handover", STORED_PLAN, "--to", "clear", *inputs[:4], "--as-of", "2026-12-07", "--json"],
                                             "unknown": ["handover", absent, "--to", "clear", "--json"]})
        for name in ("plan", "lint", "handover"):
            code, out, _ = run(*names[name]["example"])
            self.assertIn(code, (0, 3), name)
            self.assertEqual(json.loads(out)["schema"], names[name]["emits"])
            code, out, err = run(*names[name]["unknown"])
            self.assertEqual(code, 2, name)
            self.assertEqual(json.loads(out)["error"]["code"], "bad-input")
            self.assertNotIn("Traceback", err)
        self.assertNotIn("context", names["lint"]["arguments"])

    def test_the_tools_and_the_vocabularies_and_the_inputs_that_are_private(self):
        self.assertEqual(self.said["tools"], [{"name": f"assess_{c}", "command": c}
                                              for c in ("describe", "find", "fold", "gaps", "get", "lint", "list", "plan")])
        vocab = self.said["vocab"]
        self.assertEqual(sorted(vocab), sorted(["status", "status_scope", "kinds", "kinds_later", "sections", "action_effect",
                                                "reversible", "gates", "roles", "phases", "evidence", "results", "standings",
                                                "proves", "scopes", "why"]))
        self.assertEqual(self.said["private_inputs"], ["--data", "--from", "--harden", "FAMILY_PRIVATE_DIR"])
        self.assertEqual(self.said["context"]["variable"], "FAMILY_PRIVATE_DIR")
        self.assertIn("no tool takes a folder", self.said["context"]["rule"])
        self.assertEqual(self.said["exit"].keys(), {"0", "1", "2", "3"})
        self.assertNotRegex(json.dumps(self.said), r"/home/|/Users/")


class Shapes(unittest.TestCase):
    """tests/contract_shapes.json is the shapes of stage A and then the three the plan commands add; nothing was removed."""
    PATH = REPO / "tests" / "contract_shapes.json"
    # the SHA-256 of the canonical JSON of what stage A wrote: the six entries below, and the describe entry
    SIX = ["library-answer/1 check", "library-answer/1 gaps", "library-answer/1 get", "library-answer/1 hash",
           "library-answer/1 list", "library-catalogue/1 catalogue"]
    SIX_DIGEST = "2ae8d8870a7e2eadb3df1821f36de327374050a41dd7e3ae0a17358d275be87c"
    DESCRIBE_DIGEST = "1abfaf32af9ba4fbe6bcde861919de7e9078c47f054053cd62e9e85e4142e6b9"
    # the paths describe gained with the plan commands, and nothing else
    ADDED = ("schemas.assess-plan/1", "schemas.assess-result/1", "schemas.assess-handback/1", "schemas.clear-plan/1",
             "schemas.harden-plan/1", "tools[]")
    STAGE_A = SIX + ["library-describe/1 describe"]
    NEW = ["assess-plan/1 plan", "library-answer/1 handover", "library-answer/1 lint"]
    # stage C adds the commands of results and the hand-back
    STAGE_C = ["library-answer/1 fold", "library-answer/1 result", "library-answer/1 improvement", "assess-handback/1 handback"]

    @classmethod
    def setUpClass(cls):
        cls.shapes = json.loads(cls.PATH.read_text(encoding="utf-8"))

    def test_the_entries_are_the_old_seven_and_the_new_three(self):
        self.assertEqual(sorted(self.shapes), sorted(self.STAGE_A + self.NEW + self.STAGE_C))

    def test_the_old_entries_are_what_stage_a_wrote_and_describe_only_gained_paths(self):
        self.assertEqual(hashlib.sha256(contract.canonical({k: self.shapes[k] for k in self.SIX})).hexdigest(), self.SIX_DIGEST)
        now = self.shapes["library-describe/1 describe"]
        kept = {path: kinds for path, kinds in now.items()
                if not any(path == a or path.startswith((a + ".", a + "[")) for a in self.ADDED)}
        self.assertEqual(hashlib.sha256(contract.canonical(kept)).hexdigest(), self.DESCRIBE_DIGEST)
        for added in self.ADDED:
            self.assertIn(added, now)

    def test_the_plan_entry_holds_the_shape_of_the_plan(self):
        found = self.shapes["assess-plan/1 plan"]
        for path, kinds in {"": ["dict"], "schema": ["str"], "library": ["str"], "version": ["str"], "sha256": ["str"],
                            "as_of": ["str"], "min_status": ["str"], "steps": ["list"], "steps[]": ["dict"],
                            "steps[].id": ["str"], "steps[].gate": ["str"], "steps[].after": ["list"],
                            "standing": ["dict"], "standing.counts": ["dict"], "standing.counts.*": ["int"],
                            "standing.line": ["str"], "standing.weakest": ["str"], "claims[]": ["dict"],
                            "decisions[]": ["dict"], "edges[]": ["dict"], "handover": ["dict"], "handover.clear": ["dict"],
                            "incomplete": ["list"], "not_assessed": ["list"], "stop": ["list"], "input": ["dict"],
                            "input.pair": ["str"], "content_sha256": ["str"], "rules_sha256": ["str"]}.items():
            with self.subTest(path=path):
                self.assertIn(path, found)
                self.assertEqual(found[path], kinds)
        self.assertNotIn("context", found)

    def test_the_lint_and_handover_entries_hold_the_answers_envelope_and_their_data(self):
        lint_shape, handover = self.shapes["library-answer/1 lint"], self.shapes["library-answer/1 handover"]
        for found in (lint_shape, handover):
            for path, kinds in {"": ["dict"], "schema": ["str"], "command": ["str"], "ok": ["bool"], "private": ["bool"],
                                "notes": ["list"], "cut": ["bool"], "data": ["dict"], "library": ["str"],
                                "version": ["str"], "trust": ["NoneType"]}.items():
                self.assertEqual(found[path], kinds, path)
        self.assertEqual(lint_shape["data.verdict"], ["str"])
        self.assertEqual(lint_shape["data.lines"], ["list"])
        self.assertEqual(handover["data.to"], ["str"])
        self.assertEqual(handover["data.verdict"], ["str"])
        self.assertIn("data.part", handover)

    def test_every_entry_is_a_map_of_paths_to_sorted_type_names(self):
        for name, found in self.shapes.items():
            for path, kinds in found.items():
                self.assertIsInstance(kinds, list, (name, path))
                self.assertEqual(kinds, sorted(set(kinds)), (name, path))


if __name__ == "__main__":
    unittest.main()
