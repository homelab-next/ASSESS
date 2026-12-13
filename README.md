# ASSESS: Audit Security State, Evaluate Safeguards and Sustainment

ASSESS turns what an incident response plan and a hardening plan claimed into checks, each with the evidence that would
show it. Is the state what was said? Would the detections be seen? Was the restore read back? Does it stay true?

Apache License 2.0. Python 3.11 or later and its standard library only. The package is `attackassess`; the command is
`assessplan` once installed, or `python3 -m attackassess` from a clone.

Uses MITRE ATT&CK (Enterprise 20.1, https://attack.mitre.org), © The MITRE Corporation, under MITRE's terms of use: the full notice is in `NOTICE` and `docs/licences.md`.

## Status: NOT usable beyond exercises

Version 0.1.0. Use it on invented cases only. Do not rely on it in a real incident.

- **ASSESS runs nothing.** It takes no action, makes no network contact and holds no credentials.
- **A plan states no result.** It says what to check and what would show it. It never says the check passed.
- **`pass-stated` is a claim in a file.** It is not a pass. Missing evidence is `unknown`, never `pass`.
- **Every item is a skeleton or a model's draft.** A skeleton is MITRE's name and a claim of its kind. A draft was written
  by a model and passes its checks. No person has read either: nothing is reviewed.
- **MITRE's text is never an instruction.** ASSESS keeps MITRE's names and IDs as MITRE wrote them, and no description.
- **A review record is a claim written in a file.** No record in a data file raises a status.

Built: plans from CLEAR's and HARDEN's hand-overs, the independent checker (`lint`), scenarios, the private overlay, a
read-only MCP server (`assessplan-mcp`), result-file checking, the fold of result files, the hand-back and lessons
templates. What is NOT built: `passed` (reachable nowhere), anything that runs a check, and a reader of the hand-back in
CLEAR, HARDEN or HUNT. A person-signed review of the rules is still needed, and no agent can supply it. The whole list is
in `docs/status.md`.

## Try it

From a clone of this repository (nothing to install). Each block is run by `tests/test_docs.py`: a line `#> text` shows
a line the command prints, and `# exit N` the exit code.

```
python3 -m attackassess check
#> clean
python3 -m attackassess get state:M1032 --section claim --json
#> "title": "Multi-factor Authentication"
python3 -m attackassess plan --from tests/fixtures/clear/phished-workstation.json --harden tests/fixtures/harden/phished-workstation.json --as-of 2026-12-01
#> This plan states what to check and what would show it. It states no result.
python3 -m attackassess scenarios
#> phished-workstation: ok
python3 -m attackassess fold tests/fixtures/fold/plan.json tests/fixtures/fold/pass.toml tests/fixtures/fold/fail.toml
#> counts: pass-stated 1, fail 1, unknown 0, stale 0, not-run 0
```

Exit codes: 0 done, 1 a fault (a plan refused, a check failed), 2 bad input, 3 served but incomplete. More commands,
each run by a test: `docs/commands.md`.

## Commands

| command | what it does |
|---|---|
| `get`, `list`, `gaps`, `hash`, `check` | the library by ID: one item, a list, the items with nothing written, a hash, a check of the files |
| `plan` | the checks a CLEAR plan and a HARDEN plan imply, in Markdown or JSON (`--context` reads a private folder) |
| `lint` | judge a plan against the inputs it came from |
| `handover` | the claims of a plan, for CLEAR, HARDEN or HUNT |
| `scenarios` | run the shipped input pairs, each planned, checked and mutated |
| `result new`, `result check` | a result template for one step; a check of a file an executor wrote |
| `fold` | the result files of a plan, folded to one word for each check (`not-run`, `stale`, `unknown`, `fail`, `pass-stated`) |
| `handback` | one sealed `assess-handback/1`; exit 3 while anything is open or failed |
| `improvement new`, `improvement check` | a lessons record for a failed or open check |
| `catalogue`, `describe` | the `library-catalogue/1` snapshot and what ASSESS emits, for programs |
| `assessplan-mcp` | a read-only MCP server (stdio), once installed |

## What it does not do

ASSESS plans checks and folds the files a person or an executor wrote. It runs no check, reaches no network, holds no
credential and changes no system. What an executor does with a plan is in `docs/executor.md`.

## In the family

ASSESS reads a CLEAR response plan and a HARDEN hardening plan, and hands claims back to CLEAR, HARDEN or HUNT. See
[the family page in HUB](https://github.com/homelab-next/HUB/blob/main/docs/family.md).

## Read more

- `docs/status.md`: what is built, what Stage C adds, what is not built, and what a status word means.
- `docs/commands.md`: every command, with the exit code and a line of its output, each run by a test.
- `docs/design.md` is the design, `docs/decisions.md` the decisions, `docs/plan.md` the build plan.
- `docs/executor.md`: what an executor does with a plan and what it never does.
- `docs/testing.md`: how the suite works and what it does not prove. `docs/contract.md`: the contract shared with the sibling libraries.
- `docs/licences.md`: licences and the MITRE ATT&CK notice (Enterprise 20.1, https://attack.mitre.org). This repository is
  Apache License 2.0 (`LICENSE`, `NOTICE`).

Tests: `python3 -m unittest discover -t . -s tests` from the repository's folder.

Before a push: `tools/check` (the privacy scan, the copies, the suite).
Pre-push hook: `tools/install-prepush-hook.sh`.
