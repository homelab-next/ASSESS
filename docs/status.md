# What is built, what is not, and what a status word means

The README holds the short status. This page holds the whole of it.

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
