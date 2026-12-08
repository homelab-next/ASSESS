# The executor's part

ASSESS plans checks and folds the files an executor wrote. It runs nothing, fetches nothing and holds no credentials. The
executor is a person, or a person's tool, or a model that a person directs. This page says what it does with a plan, and what
it never does. The words are ASSESS's: `pass-stated` is a claim written in a file, and no word above it is reachable.

## What the executor does

1. **Run only `read-only` checks from this plan.** Each step of the plan says what it does to a system (`action_effect`). A
   step that is `changes` or `destructive` is not run from here. A check that would have to change something to be answered
   is not this plan's: list it for a later slice or a lab (design 6.3).
2. **Show ASSESS's text.** Give the person who runs a check the plan's own words for it (`assessplan get ID` and the page of
   `assessplan plan`): what to look at, the evidence that would show it, what would fail it, what leaves it open. Do not
   paraphrase a check into another one, and do not show the text of another plan in its place.
3. **Carry the other plan's ledger for `not_before`.** A check that waits for a step of the response or hardening plan
   (`not_before`) is run only after that plan's own ledger records the step done. The line of the ledger is the evidence
   `prior-step`: write it as a locator (a ledger line number or an ID), never a path. Where the ledger does not record it,
   the check is not run, or the result is `unknown`.
4. **Write one result to a file.** `assessplan result new PLAN STEP > result.toml` prints a template for one step: the step,
   both hashes and one `[[evidence]]` for each evidence the step expects. Fill in `result` (`pass`, `fail` or `unknown`),
   `scope` (`whole`, `part` or `none`: how much of the step's scope was looked at), `runner` (`person:`, `model:` or
   `persona:` and a name), the two UTC times, a note, and a locator for each evidence (an ID, a line number or a locator
   of a place, never a path on a disk). Then `assessplan result check result.toml --plan PLAN`. One step to a file.
5. **Never write a result for a check that was not run.** A check not run has no file: its word is `not-run`. A check run on
   part of its scope says `part`. A look that could not see what it looked for says `unknown`. A `pass` that names a part
   scope or leaves a required locator empty folds to `unknown`, and the note it earns is not an error of the file.

## What the executor never does

- It never edits the plan, the hashes in a result, or another executor's file. A plan that changed since is `stale`: plan
  again, then run again.
- It never puts a path, a host name, a secret or an instruction in a result. The note and the locators are held to the same
  screen as every other text from outside; one that fails is shown withheld.
- It never treats `pass-stated` as accepted. It releases nothing in CLEAR or HARDEN: their own decisions are a person's.

## After the files are written

- `assessplan fold PLAN RESULT...` gives each check a word and the five counts. A set of files with nothing in it gives every
  check `not-run`.
- `assessplan handback PLAN RESULT...` gives the holds for CLEAR, HARDEN and HUNT. The exit is 3 while anything is open or
  failed, and 0 only when every check is `pass-stated`.
- `assessplan improvement new --plan PLAN --result FILE` prints a record for a check that failed or stayed open. A person
  writes the `lessons`; ASSESS invents none, and `improvement check` refuses an empty one.
