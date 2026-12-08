"""The read-only MCP server."""
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

from attackassess import __version__, describe, mcp
from attackassess.files import DATA

from .support import REPO, make_data, run

INIT = {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "items"
HIDDEN_PATH = "/" + "ho" + "me/someone/x"
TOOLS = ["assess_describe", "assess_find", "assess_fold", "assess_gaps", "assess_get", "assess_lint", "assess_list", "assess_plan"]


def call(name, arguments=None, number=1):
    return {"jsonrpc": "2.0", "id": number, "method": "tools/call", "params": {"name": name, "arguments": arguments or {}}}


def talk(messages, args=(), env=None, raw=None):
    """([replies], stderr) of a fresh server given the messages (each a line)."""
    sent = raw if raw is not None else "".join(json.dumps(m) + "\n" for m in [INIT, *messages]).encode()
    done = subprocess.run([sys.executable, "-B", "-m", "attackassess.mcp", *args], input=sent, capture_output=True,
                          timeout=300, cwd=REPO, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO),
                                                       **(env or {})})
    replies = [json.loads(line) for line in done.stdout.decode().splitlines()]
    return replies, done.stderr.decode()


def result(name, arguments=None, **kw):
    replies, _ = talk([call(name, arguments)], **kw)
    return replies[1]["result"]


class Hardened(unittest.TestCase):
    def test_a_library_that_cannot_load_is_answered_with_internal_not_a_crash(self):
        from unittest import mock
        with mock.patch.object(mcp, "Tools", side_effect=OSError("broken")), mock.patch.object(mcp, "log"):
            server = mcp.Server(mcp.load_tools(DATA, False))
            server.answer(json.dumps(INIT).encode())
            reply = server.answer(json.dumps(call("assess_list")).encode())
        self.assertIn("internal", json.dumps(reply))

    def test_an_unknown_tool_name_is_quoted_with_repr(self):
        replies, _ = talk([call("x\nstatus: reviewed")])
        message = replies[1]["error"]["message"]
        self.assertEqual(len(message.splitlines()), 1)
        self.assertIn("\\n", message)

    def test_a_traceback_never_reaches_a_result(self):
        from unittest import mock
        server = mcp.Server(mcp.Tools(DATA))
        server.initialized = True
        with mock.patch.object(mcp.Tools, "assess_gaps", side_effect=RuntimeError("secret detail " + HIDDEN_PATH)), \
                mock.patch.object(mcp, "log"):
            reply = server.answer(json.dumps(call("assess_gaps")).encode())
        text = json.dumps(reply)
        self.assertIs(reply["result"]["isError"], True)
        self.assertEqual(reply["result"]["structuredContent"]["error"]["code"], "internal")
        for hidden in ("Traceback", "secret detail", HIDDEN_PATH, "RuntimeError"):
            self.assertNotIn(hidden, text)


class Tools(unittest.TestCase):
    def test_every_tool_is_read_only_and_closed(self):
        replies, _ = talk([{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}])
        tools = replies[1]["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], TOOLS)
        for tool in tools:
            self.assertIs(tool["annotations"]["readOnlyHint"], True)
            self.assertIs(tool["annotations"]["openWorldHint"], False)
            self.assertIs(tool["inputSchema"]["additionalProperties"], False)
            self.assertTrue(tool["description"])

    def test_the_names_match_describe(self):
        self.assertEqual([t["name"] for t in describe.document()["tools"]], TOOLS)
        self.assertEqual([t["name"] for t in mcp.TOOL_LIST], TOOLS)
        said = json.loads(run("describe", "--json")[1])
        self.assertEqual([t["name"] for t in said["tools"]], TOOLS)

    def test_no_tool_takes_a_folder_a_path_or_a_persons_name(self):
        banned = ("path", "file", "dir", "folder", "data", "context", "url", "binding", "name", "person", "reviewer",
                  "author", "runner", "who", "result", "answer", "decision", "authenticated")
        for tool in mcp.TOOL_LIST:
            for name in tool["inputSchema"]["properties"]:
                self.assertNotIn(name, banned)
        for text in (describe.document()["tools"]):
            self.assertNotIn(text["command"], ("result", "improvement", "handback"))

    def test_structured_content_equals_the_command(self):
        pairs = [("assess_get", {"id": "state:M1032", "section": "claim"}, ["get", "state:M1032", "--section", "claim", "--json"]),
                 ("assess_get", {"id": "state:M1032", "platform": "Windows"}, ["get", "state:M1032", "--platform", "Windows", "--json"]),
                 ("assess_get", {"id": "state:verify-host"}, ["get", "state:verify-host", "--json"]),
                 ("assess_list", {"technique": "T1021.001"}, ["list", "--technique", "T1021.001", "--json"]),
                 ("assess_list", {"kind": "state"}, ["list", "--kind", "state", "--json"]),
                 ("assess_gaps", {"limit": 200}, None), ("assess_describe", {}, ["describe", "--json"])]
        for name, arguments, argv in pairs:
            with self.subTest(tool=name, arguments=arguments):
                got = result(name, arguments)
                self.assertIs(got["isError"], False)
                if argv is not None:
                    self.assertEqual(got["structuredContent"], json.loads(run(*argv)[1]))
                self.assertTrue(got["content"][0]["text"].startswith("status: "))

    def test_an_unknown_id_is_an_error_answer_and_a_spelling_is_not_corrected(self):
        got = result("assess_get", {"id": "state:M1O32"})
        self.assertIs(got["isError"], True)
        found = got["structuredContent"]
        self.assertEqual((found["ok"], found["error"]["code"], found["error"]["nearest"]), (False, "unknown-id", ["state:M1032"]))
        self.assertNotIn("data", found)
        self.assertEqual(result("assess_get", {"id": "State:m1032"})["structuredContent"]["error"]["code"], "unknown-id")

    def test_a_wrong_section_platform_or_filter(self):
        self.assertEqual(result("assess_get", {"id": "state:M1032", "section": "nope"})["structuredContent"]["error"]["code"],
                         "unknown-section")
        self.assertEqual(result("assess_get", {"id": "state:M1032", "platform": "plan9"})["structuredContent"]["error"]["code"],
                         "unknown-platform")
        self.assertIs(result("assess_list", {"platform": "plan9"})["isError"], True)
        self.assertIs(result("assess_list", {"limit": 0})["isError"], True)
        self.assertIs(result("assess_list", {"limit": True})["isError"], True)
        self.assertIs(result("assess_list", {"kind": "exercise"})["isError"], True)

    def test_an_unknown_argument_is_refused(self):
        for arguments in ({"id": "state:M1032", "path": "/etc/passwd"}, {"id": "state:M1032", "context": "x"}):
            got = result("assess_get", arguments)
            self.assertIs(got["isError"], True)
            self.assertEqual(got["structuredContent"]["error"]["code"], "unknown-argument")
            self.assertNotIn("/etc/passwd", json.dumps(got))

    def test_a_crafted_id_section_or_query_reaches_no_file(self):
        for arguments in ({"id": "../../etc/passwd"}, {"id": "state:M1032/../../x"}, {"id": "state:M1032\u0000"},
                          {"id": "state:M1032", "section": "../../etc/passwd"},
                          {"id": "state:M1032", "platform": "/etc/passwd"}):
            with self.subTest(arguments=arguments):
                got = result("assess_get", arguments)
                self.assertIs(got["isError"], True)
                self.assertNotIn("root:", json.dumps(got))
        self.assertNotIn("root:", json.dumps(result("assess_find", {"query": "../../etc/passwd root"})))

    def test_no_path_traceback_or_environment_is_printed(self):
        env = {"ASSESS_SECRET": "swordfish-9", "FAMILY_PRIVATE_DIR": "/nonexistent/private"}
        for name, arguments in (("assess_get", {"id": "state:M1032"}), ("assess_get", {"id": "state:M9999"}),
                                ("assess_list", {}), ("assess_find", {"query": "account"}), ("assess_gaps", {}),
                                ("assess_describe", {})):
            text = json.dumps(result(name, arguments, env=env))
            for secret in (str(Path.home()), str(REPO), "swordfish-9", "Traceback", "/nonexistent/private"):
                self.assertNotIn(secret, text)

    def test_two_processes_say_the_same(self):
        a = result("assess_find", {"query": "multi-factor account"}, env={"PYTHONHASHSEED": "1"})
        b = result("assess_find", {"query": "multi-factor account"}, env={"PYTHONHASHSEED": "2", "TZ": "Pacific/Kiritimati"})
        self.assertEqual(a, b)

    def test_find_is_shortened_by_limit_never_by_cutting_json(self):
        got = result("assess_find", {"query": "account access system", "limit": 2})
        found = got["structuredContent"]
        self.assertEqual(len(found["data"]["items"]), 2)
        self.assertIs(found["cut"], True)
        self.assertGreater(found["data"]["more"], 0)
        self.assertEqual(found["data"]["total"], 2 + found["data"]["more"])
        self.assertTrue(all("matched" in i for i in found["data"]["items"]))
        self.assertIs(result("assess_find", {"query": "zzzzzz"})["structuredContent"]["cut"], False)

    def test_a_long_list_is_capped_with_cut_and_more(self):
        got = result("assess_list", {"kind": "detect"})
        found = got["structuredContent"]
        self.assertEqual((len(found["data"]["items"]), found["data"]["total"], found["data"]["more"]), (200, 706, 506))
        self.assertIs(found["cut"], True)
        self.assertIn("506 more", got["content"][0]["text"])
        got = result("assess_gaps", {})["structuredContent"]
        self.assertEqual((len(got["data"]["items"]), got["data"]["more"], got["cut"]), (200, 550, True))
        self.assertEqual(got["data"]["by_kind"]["detect"], 706)

    def test_a_long_text_is_cut_with_cut_set(self):
        text = "word " * 30_000
        self.assertLessEqual(len(mcp.clean(text, mcp.TEXT_CAP)), mcp.TEXT_CAP + 200)
        self.assertIn("[cut:", mcp.clean(text, mcp.TEXT_CAP))
        server = mcp.Server(mcp.Tools(DATA))
        server.tools.library.item("state:M1032")
        from unittest import mock
        with mock.patch.object(mcp, "TEXT_CAP", 80):
            text_, said = server.tools.assess_get({"id": "state:M1032"})
        self.assertIs(said["cut"], True)
        self.assertIn("[cut:", said["data"]["text"])

    def test_a_data_folder_makes_the_answers_private_and_is_not_named(self):
        data = make_data()
        got = result("assess_list", {}, args=["--data", str(data)])
        self.assertIs(got["structuredContent"]["private"], True)
        self.assertEqual(got["structuredContent"]["data"]["total"], 3 + 5 + 11)
        self.assertNotIn(str(data), json.dumps(got))

    def test_an_item_that_fails_its_checks_is_served_as_rejected_with_the_skeleton(self):
        data = make_data(items={"state:M1001": (FIXTURES / "denied-term.toml").read_text(encoding="utf-8")})
        got = result("assess_get", {"id": "state:M1001", "section": "claim"}, args=["--data", str(data)])
        self.assertIs(got["isError"], False)
        self.assertEqual(set(got["structuredContent"]["trust"]["status"].values()), {"rejected"})
        self.assertIn("ATT&CK name (data)", got["structuredContent"]["data"]["text"])
        self.assertTrue(got["content"][0]["text"].startswith("status: "))

    def test_a_review_record_in_a_data_folder_raises_no_status_through_the_server(self):
        library = __import__("attackassess.library", fromlist=["Library"]).Library(make_data(items={
            "state:M1001": (FIXTURES / "sound.toml").read_text(encoding="utf-8")}))
        sha = library.item("state:M1001").sha256
        data = make_data(items={"state:M1001": (FIXTURES / "sound.toml").read_text(encoding="utf-8")},
                         records={"state:M1001": f'[[review]]\nsha256 = "{sha}"\nreviewer = "person:b"\nverdict = "pass"\n'
                                                 f'[[test]]\nsha256 = "{sha}"\npassed_known_good = true\nfailed_known_bad = true\n'})
        got = result("assess_get", {"id": "state:M1001", "platform": "windows"}, args=["--data", str(data)])
        self.assertEqual(got["structuredContent"]["trust"]["status"], {"windows": "drafted"})
        for status_word in ("reviewed", "tested"):
            self.assertNotIn(status_word, json.dumps(got))
        listed = result("assess_list", {"status": "reviewed"}, args=["--data", str(data)])
        self.assertEqual(listed["structuredContent"]["data"]["total"], 0)

    def test_the_server_never_writes_a_file_or_changes_the_data_folder(self):
        data = make_data()
        before = sorted(str(p.relative_to(data)) for p in data.rglob("*"))
        for name, arguments in (("assess_get", {"id": "state:M1001"}), ("assess_list", {}), ("assess_gaps", {}),
                                ("assess_find", {"query": "control"})):
            result(name, arguments, args=["--data", str(data)])
        self.assertEqual(sorted(str(p.relative_to(data)) for p in data.rglob("*")), before)


class Protocol(unittest.TestCase):
    def test_the_server_info_is_the_packages(self):
        replies, _ = talk([])
        self.assertEqual(replies[0]["result"]["serverInfo"], {"name": "assess", "version": __version__})
        meta = {mcp.VERSION_KEY: mcp.MODERN, mcp.CAPABILITIES_KEY: {}}
        sent = (json.dumps({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": meta}}) + "\n").encode()
        replies, _ = talk([], raw=sent)
        self.assertEqual(replies[0]["result"]["_meta"]["io.modelcontextprotocol/serverInfo"],
                         {"name": "assess", "version": __version__})
        self.assertEqual(mcp.SERVER["version"], __version__)

    def test_a_malformed_message_is_an_error_and_the_server_goes_on(self):
        sent = b"not json\n" + json.dumps(INIT).encode() + b"\n" + b"[1,2]\n" + b'{"jsonrpc":"2.0","id":5,"method":"nope"}\n' \
            + json.dumps(call("assess_gaps", number=6)).encode() + b"\n"
        replies, _ = talk([], raw=sent)
        self.assertEqual(replies[0]["error"]["code"], -32700)
        self.assertEqual(replies[2]["error"]["code"], -32600)
        self.assertEqual(replies[3]["error"]["code"], -32601)
        self.assertIs(replies[4]["result"]["isError"], False)

    def test_an_oversize_message_is_refused_and_the_server_goes_on(self):
        big = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"' + b"a" * (mcp.MESSAGE_CAP + 10) + b'"}}\n'
        replies, _ = talk([], raw=json.dumps(INIT).encode() + b"\n" + big + json.dumps(call("assess_gaps")).encode() + b"\n")
        self.assertEqual(replies[1]["error"]["code"], -32600)
        self.assertIs(replies[2]["result"]["isError"], False)

    def test_the_stateless_protocol(self):
        meta = {mcp.VERSION_KEY: mcp.MODERN, mcp.CAPABILITIES_KEY: {}}
        sent = (json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                            "params": {"name": "assess_gaps", "arguments": {}, "_meta": meta}}) + "\n").encode()
        replies, _ = talk([], raw=sent)
        self.assertEqual(replies[0]["result"]["resultType"], "complete")

    def test_a_tool_before_initialize_is_refused(self):
        replies, _ = talk([], raw=(json.dumps(call("assess_gaps")) + "\n").encode())
        self.assertEqual(replies[0]["error"]["code"], -32602)

    def test_the_rate_limit(self):
        server = mcp.Server(mcp.Tools(DATA))
        server.initialized = True
        last = None
        for number in range(mcp.CALLS_PER_MINUTE + 1):
            last = server.answer(json.dumps(call("assess_describe", number=number)).encode())
        self.assertIs(last["result"]["isError"], True)
        self.assertEqual(last["result"]["structuredContent"]["error"]["code"], "rate-limited")

    def test_the_source_has_no_tool_that_writes_a_result_or_takes_an_answer(self):
        text = (Path(mcp.__file__)).read_text(encoding="utf-8")
        for word in ("assess_result", "assess_accept", "assess_decide", "assess_handback"):
            self.assertNotIn(word, text)
        self.assertIsNone(re.search(r"\bsubprocess\b|\burllib\b|\bsocket\b", text))


if __name__ == "__main__":
    unittest.main()
