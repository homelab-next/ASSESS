"""The documents hold: every command of the README and of docs/commands.md runs as written, the contract text is the shared one, every `lint-`
block of the design is used by a test, and every rule and invariant of the design is named by a test file.

README and docs/commands.md fenced blocks: a line that starts with `assessplan ` or `python3 -m attackassess` is run (in order, in one new
folder that holds a link `tests` to this repository's tests, so the shipped data is read and the output files are kept
out of the tree). The line `# exit N` after a command is the exit code it must give (default 0); each line
`#> text` after it is a line its output must hold."""
import hashlib
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

from tests import support

REPO = support.REPO
README = (REPO / "README.md").read_text(encoding="utf-8")
COMMANDS = (REPO / "docs" / "commands.md").read_text(encoding="utf-8")
STATUS = (REPO / "docs" / "status.md").read_text(encoding="utf-8")
DESIGN = (REPO / "docs" / "design.md").read_text(encoding="utf-8")
CONTRACT_SHA256 = "5eb842598e888c64c2c3abb2bf6ff0943d065bf6f1b5cb374bc280e6dbe17dfb"
COMMAND = re.compile(r"(assessplan |python3 -m attackassess)")


def readme_commands():
    """[(command line, expected exit, [output lines])] over every fenced block of the README, in order."""
    found = []
    for block in re.findall(r"^```\n(.*?)\n```", README + "\n" + COMMANDS, re.S | re.M):
        for line in block.split("\n"):
            if COMMAND.match(line):
                found.append([line, 0, []])
            elif line.startswith("# exit ") and found:
                found[-1][1] = int(line[7:])
            elif line.startswith("#> ") and found:
                found[-1][2].append(line[3:])
            elif line.strip():
                raise AssertionError("a line of a block that is neither a command nor a note: " + line)
    return found


def test_files():
    return [p for p in sorted((REPO / "tests").glob("test_*.py")) if p.name != "test_docs.py"]


class Readme(unittest.TestCase):
    def test_the_first_screen_says_what_it_must(self):
        first = README.split("## Try it")[0].lower()
        for words in ("assess runs nothing", "a plan states no result", "`pass-stated` is a claim in a file",
                      "every item is a skeleton or a model's draft", "a review record is a claim written in a file",
                      "not usable beyond exercises", "person-signed review"):
            self.assertIn(words, first)
        self.assertIn("## What is NOT built yet", STATUS)
        self.assertIn("## What Stage C adds", STATUS)
        for word in ("`fold PLAN RESULT...`", "assess-handback/1", "Lessons templates", "docs/executor.md"):
            self.assertIn(word, STATUS)
        for word in ("docs/status.md", "docs/commands.md", "docs/executor.md", "docs/family.md", "Apache License 2.0",
                     "unittest discover"):
            self.assertIn(word, README)
        for heading in ("Status: NOT usable beyond exercises", "Try it", "Commands", "What it does not do",
                        "In the family", "Read more"):
            self.assertIn(f"## {heading}\n", README)
        for page in re.findall(r"`(docs/[\w./-]+\.md)`", README):
            self.assertTrue((REPO / page).is_file(), page)

    def test_every_command_runs_as_written_and_gives_what_it_shows(self):
        commands = readme_commands()
        self.assertGreaterEqual(len(commands), 10)
        with support.scratch() as work:
            os.symlink(REPO / "tests", Path(work) / "tests")
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO)}
            env.pop("FAMILY_PRIVATE_DIR", None)
            prelude = 'assessplan() { "%s" -B -m attackassess "$@"; }\npython3() { "%s" "$@"; }\n' % (sys.executable, sys.executable)
            for line, code, shown in commands:
                done = subprocess.run(["bash", "-c", prelude + line], cwd=work, env=env, capture_output=True, timeout=300)
                out = done.stdout.decode("utf-8") + done.stderr.decode("utf-8")
                self.assertEqual(done.returncode, code, line + "\n" + out[:500])
                for text in shown:
                    self.assertIn(text, out, line)

    def test_no_private_data_in_the_documents(self):
        for name in ("README.md", "NOTICE", "docs/testing.md", "docs/contract.md", "docs/executor.md", "docs/status.md",
                     "docs/commands.md", "docs/licences.md"):
            text = (REPO / name).read_text(encoding="utf-8")
            self.assertNotRegex(text, r"/home/|/Users/|\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+", name)


class Contract(unittest.TestCase):
    def test_the_shared_contract_text_is_the_one_the_siblings_hold(self):
        data = (REPO / "docs" / "contract.md").read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), CONTRACT_SHA256,
                         "docs/contract.md is the shared text of the sibling libraries: change it there, then here with this hash")


class Testing(unittest.TestCase):
    def test_the_testing_document_names_what_it_must(self):
        text = (REPO / "docs" / "testing.md").read_text(encoding="utf-8")
        for word in ("ASSESS_FUZZ", "ASSESS_FUZZ_START", "leaf", "oracle", "does not prove", "unittest discover"):
            self.assertIn(word, text)


class Design(unittest.TestCase):
    def test_every_lint_block_of_the_design_is_used_by_a_test(self):
        marks = re.findall(r"<!-- lint-[a-z]+: ([a-z0-9-]+) -->", DESIGN)
        self.assertGreaterEqual(len(marks), 20)
        texts = {p.name: p.read_text(encoding="utf-8") for p in test_files()}
        for mark in marks:
            self.assertTrue(any('"%s"' % mark in t or "'%s'" % mark in t for t in texts.values()),
                            "no test file names the lint block " + mark)

    def test_every_rule_and_invariant_is_named_by_a_test_file(self):
        ids = sorted(set(re.findall(r"^\| ([AI]\d\d) \|", DESIGN, re.M)))
        self.assertEqual([i for i in ids if i[0] == "A"], ["A%02d" % n for n in range(1, 29)])
        self.assertEqual([i for i in ids if i[0] == "I"], ["I%02d" % n for n in range(1, 30)])
        texts = [p.read_text(encoding="utf-8") for p in test_files()]
        for one in ids:
            self.assertTrue(any(re.search(r"\b%s\b" % one, t) for t in texts), "no test file names " + one)


if __name__ == "__main__":
    unittest.main()
