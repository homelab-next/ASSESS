# ASSESS: Audit Security State, Evaluate Safeguards and Sustainment

ASSESS turns what an incident response plan and a hardening plan claimed into checks, each with the evidence that would
show it. Is the state what was said? Would the detections be seen? Was the restore read back? Does it stay true?

**ASSESS runs nothing.** It takes no action, makes no network contact and holds no credentials.

- **A plan states no result.** It says what to check and what would show it. It never says the check passed.
- **`pass-stated` is a claim in a file.** It is not a pass. Missing evidence is `unknown`, never `pass`.
- **Every item is a skeleton or a model's draft.** A skeleton is MITRE's name and a claim of its kind. A draft was written
  by a model and passes its checks. No person has read either: nothing is reviewed.
- **MITRE's text is never an instruction.** ASSESS keeps MITRE's names and IDs as MITRE wrote them, and no description.
- **A review record is a claim written in a file.** No record in a data file raises a status.

## Status: NOT usable beyond exercises

Use it on invented cases only. Do not rely on it in a real incident. What is not built is listed under "What is NOT built
yet": no check is run by it, and `passed` is reachable nowhere.

A person-signed review of the rules (A01 to A28 and I01 to I29 of `docs/design.md`) is still needed. No agent can
supply it. The adversarial reviews planned for the planner and for stage C were not run (see `docs/notes.md`, "Task 24
gate" and "Stage C gate").

## What is built

- Plans from CLEAR's and HARDEN's hand-overs (`plan`), in Markdown or JSON.
- The independent checker (`lint`), written from the design, which judges a plan against the inputs it came from.
- Scenarios: shipped input pairs, each planned, checked and mutated (`scenarios`).
- The private overlay: a private folder that may adjust how a plan reads (`plan --context`). Such a plan is marked
  private and is never for a public place.
- The read-only MCP server over the library (`assessplan-mcp`, started with `python3 -m attackassess.mcp`).
- Result-file checking (`result new`, `result check`): a template for one step, and a check of a file that an executor
  wrote.
- The library by ID: `get`, `list`, `gaps`, `hash`, `check`, `catalogue`, `describe`.

## What Stage C adds

- **The fold** (`fold PLAN RESULT...`, and the read-only MCP tool `assess_fold`): the result files of a plan, read in the
  order given (a folder in the order of its names), become one word for each check: `not-run`, `stale`, `unknown`, `fail`
  or `pass-stated`, and the five counts, never a rate. Nothing unanswered, partial, stale or invalid counts as
  `pass-stated`, and a record that is a stated pass of a part of the scope, or of a check whose scope was cut, or with a
  required locator empty, is `unknown`. The word of a check is never stored in the plan.
- **The hand-back** (`handback PLAN RESULT...`): one sealed document, `assess-handback/1`, with a hold row for each
  check that is not `pass-stated`, in words for CLEAR, HARDEN or HUNT, the counts, and an improvement row for each fail. It
  holds no text of any result's note and releases nothing: a person answers every decision. The exit is 3 while anything is
  open or failed and 0 only when every check is `pass-stated`.
- **Lessons templates** (`improvement new`, `improvement check`): an `improvement/1` record for a failed or open check,
  with `lessons` left empty for a person to write; `check` refuses an empty one.
- **The executor's part** is in `docs/executor.md`.

`pass-stated` is the highest word and it is a claim written in a file: a result file says what whoever wrote it said. The
slice is **not usable beyond exercises**. A person-signed review of the rules is still needed, and no agent can supply it.

## What is NOT built yet

- `passed`: a record that a person accepted and the caller authenticated. The word is declared and reachable nowhere.
- A reader of the hand-back in CLEAR, HARDEN or HUNT. The shape is a proposal to them, not a requirement.
- Anything that runs a check. ASSESS plans checks and folds the files a person or an executor wrote.

## Status words of an item

Computed from the files, never typed in a plan. `skeleton`: a name and a claim, nothing written. `rejected`: a written
file fails its checks, so the skeleton is served. `drafted`: written, passes its checks, no person has read it; this is
the highest word reachable now. `reviewed` and `tested` cannot be reached in this slice.

## Commands

Python 3.11 or later, standard library only. Run from a clone of this repository. Each block below is run by
`tests/test_docs.py`. A line `# exit N` states the exit code of the command above it (default 0). A line `#> text` shows
a line the command prints.

Exit codes: 0 done, 1 a fault (a plan refused, a check failed), 2 bad input, 3 served but incomplete.

Look up the library:

```
python3 -m attackassess get state:M1032 --section claim --json
#> "title": "Multi-factor Authentication"
python3 -m attackassess list --kind detect --json
#> "id": "detect:T1001"
python3 -m attackassess gaps
#> state: 44
python3 -m attackassess check
#> clean
```

Make a plan from the shipped pair of a response plan and a hardening plan, check it, and see one hand-over part:

```
assessplan plan --from tests/fixtures/clear/phished-workstation.json --harden tests/fixtures/harden/phished-workstation.json --as-of 2026-12-01
#> This plan states what to check and what would show it. It states no result.
#> ## Monitoring period
assessplan plan --from tests/fixtures/clear/phished-workstation.json --harden tests/fixtures/harden/phished-workstation.json --as-of 2026-12-01 --format json > plan.json
assessplan lint plan.json --from tests/fixtures/clear/phished-workstation.json --harden tests/fixtures/harden/phished-workstation.json --as-of 2026-12-01
#> clean
assessplan handover plan.json --to harden --from tests/fixtures/clear/phished-workstation.json --harden tests/fixtures/harden/phished-workstation.json --as-of 2026-12-01
#> "mitigation": "M1018"
```

A file that is no JSON is bad input:

```
assessplan plan --from plan.json --harden plan.json
# exit 2
```

Run every shipped scenario:

```
assessplan scenarios
#> phished-workstation: ok
```

Make a result template for one step and check it. An empty template is a fault of the file:

```
assessplan result new plan.json state:claim@device:fs-02/c-03b52da1ef75 > result.toml
assessplan result check result.toml --plan plan.json
#> result: is no word of the list
# exit 1
assessplan result check tests/fixtures/results/pass-part.toml --plan tests/fixtures/results/plan.json
#> result: stated pass, folds to unknown: scope is not whole
```

A stated pass with a part scope is not an error of the file. It is reported as folding to unknown, and the fold does so:

```
assessplan fold tests/fixtures/fold/plan.json tests/fixtures/fold/pass.toml tests/fixtures/fold/fail.toml
#> counts: pass-stated 1, fail 1, unknown 0, stale 0, not-run 0
assessplan handback tests/fixtures/fold/plan.json tests/fixtures/fold/pass.toml tests/fixtures/fold/fail.toml
# exit 3
#> "schema": "assess-handback/1"
assessplan improvement new --plan tests/fixtures/fold/plan.json --result tests/fixtures/fold/fail.toml > improvement.toml
assessplan improvement check improvement.toml
#> lessons: is empty
# exit 1
assessplan improvement check tests/fixtures/fold/improvement.toml --plan tests/fixtures/fold/plan.json
#> clean
```

Read the plan with a private folder:

```
assessplan plan --from tests/fixtures/clear/phished-workstation.json --harden tests/fixtures/harden/phished-workstation.json --as-of 2026-12-01 --context tests/fixtures/context/good
#> private
```

The MCP server is `assessplan-mcp` (or `python3 -m attackassess.mcp`). It speaks over stdio, reads only, and takes no
folder from a caller.

## More

`docs/design.md` is the design, `docs/decisions.md` the decisions, `docs/plan.md` the build plan, `docs/executor.md` what an
executor does with a plan and what it never does, `docs/testing.md` how
the suite works and what it does not prove, `docs/contract.md` the contract shared with the sibling libraries.

## MITRE ATT&CK

The files under `attackassess/data/attack/` reproduce names and IDs of MITRE ATT&CK (Enterprise 20.1), as MITRE wrote them (no description), https://attack.mitre.org.

Copyright 2015-2026, The MITRE Corporation. MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation.

The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research,
development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce
MITRE's copyright designation and this license in any such copy.

"© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

MITRE does not claim ATT&CK enumerates all possibilities for the types of actions and behaviors documented as part
of its adversary model and framework of techniques. Using the information contained within ATT&CK to address or cover
full categories of techniques will not guarantee full defensive coverage as there may be undisclosed techniques or
variations on existing techniques not documented by ATT&CK.

ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE
ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS,
AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT
THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR
FITNESS FOR A PARTICULAR PURPOSE.

## Licence

Apache License 2.0 (`LICENSE`). MITRE ATT&CK content is used under MITRE's terms (above and in `NOTICE`).
