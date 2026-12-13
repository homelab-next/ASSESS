# Testing

Standard library only: `unittest`. Every command a test runs is a fresh subprocess of `python3 -B -m attackassess`; the
planner and the linter are not imported by the tests that judge them.

## How the suite is organised

- **The independent linter.** `attackassess/lint.py` was written from `docs/design.md` alone, by an agent that did not
  write the planner. It imports only `hashlib`, `json`, `re` and `unicodedata` (a test parses its source). Its tables are
  written a second time and compared with the `lint-` blocks of the design (`tests/test_lint_independent.py`).
- **Leaf-mutation sweeps.** Every value of a plan is changed, one at a time, to a value of another type and to another
  value of its type; the plan is resealed and linted; each change must be refused (`tests/test_lint_leaf_mutation.py`).
  The same is done to the scenarios and to a plan made with a private pack (`tests/test_scenario_leaf_mutation*.py`).
  By default one seeded instance of each path shape is tried. `ASSESS_FUZZ=1` runs every path; `ASSESS_FUZZ_SEED`
  changes the sample.
- **The independent oracle and fuzz.** `tests/oracle.py` shares no code with the planner or the linter and names rule
  A01 to A28 on hand-made wrong plans (`tests/test_oracle_independent.py`). `tests/test_fuzz_plan.py` makes hostile pairs
  of inputs (`tests/randomhandover.py`) and checks the exit code, the same bytes on a second run and on a shuffle of the
  lists, the linter's verdict and the oracle's. `ASSESS_FUZZ=N` sets the number of seeds (default 150);
  `ASSESS_FUZZ_START=K` sets the first seed, to shard a larger run. A seed ruled a finding is listed in `docs/notes.md`.
- **Scenarios with deliberate breaks.** Each shipped scenario is planned, linted and then broken on purpose by a set of
  mutations; every break must be refused (`assessplan scenarios`, `tests/test_scenarios.py`).
- **Bounds.** `tests/test_bounds.py` and `tests/test_plan_bounds.py`: every scenario plans and lints under 5 s, the worst
  case inside the caps under 100 s, and doubling a capped list no more than triples the time.
- **The temp-folder guard.** Tests make folders only through `tests/support.py` (`tmp`, `scratch`), in `/dev/shm` or
  `TMPDIR`, remove them by their exact path, and `tests/test_tmp_hygiene.py` shows that nothing is left even when a
  process is stopped.
- **The fold and its property test.** `tests/test_standing.py` holds one test for each row of design 4.2 and each line of 4.3.
  `tests/test_standing_property.py` folds 2,000 seeded sets of records, half of them hostile (odd types, duplicates, records
  for no step, another plan's hash, hostile text), and holds: no crash, the five counts add to the checks, no word above
  `pass-stated`, a `pass-stated` check only where an independent reading written in the test finds a whole, current,
  complete pass, adding a record that is no such pass never makes a check `pass-stated`, and removing a pass, an evidence
  or a locator never raises a standing. It was written before `attackassess/standing.py`.
- **The hand-back and the lessons records.** `tests/test_handback.py` and `tests/test_improvement.py`: each hold row and its
  sentence, no `release` key anywhere, the exit, the same bytes; `lessons` empty in a new template and refused by `check`.
  Where CLEAR is beside this repository, its own `improvement check` is run as a read only subprocess on a filled template.
- **The round trip.** `tests/test_round_trip.py`: where CLEAR and HARDEN are beside this repository (skipped where not), each
  of CLEAR's shipped scenarios becomes a CLEAR plan, a HARDEN plan and an ASSESS plan, which the linter reads, which folds
  and hands back. The siblings are run as subprocesses without bytecode and a snapshot of their files is taken before and
  after. A stored fixture that is not what a sibling writes now is a note on standard error naming the scenario. `python3 -B -m tests.make_fixtures` regenerates every stored CLEAR and HARDEN plan from the siblings as they are (read only, output byte-stable); with `--check` it only reports.
- **Documents.** `tests/test_docs.py` runs every command of the README and of `docs/commands.md`, checks the contract text by its hash, and checks
  that every `lint-` block of the design, every rule A01 to A28 and every invariant I01 to I29 is named by a test.

## How to run it

```
python3 -m unittest discover -t . -s tests          # the whole suite
python3 -m unittest tests.test_docs                 # one file
ASSESS_FUZZ=1500 python3 -m unittest tests.test_fuzz_plan
ASSESS_FUZZ=500 ASSESS_FUZZ_START=500 python3 -m unittest tests.test_fuzz_plan
ASSESS_FUZZ=1 python3 -m unittest tests.test_lint_leaf_mutation
python3 -B -m attackassess check
```

The whole suite takes about 20 minutes. One test file is seconds to a few minutes. A full fuzz of 1,500 seeds and a full
leaf sweep take longer than the default run.

## What it does NOT prove

- It does not prove the rules are the right rules. A person-signed review of A01 to A28 and I01 to I29 is still needed.
- The linter, the planner and the oracle were written from one design. They can share a misreading of it.
- Fuzz and mutation sample a space; a clean run is not a proof that no input is mishandled.
- No real incident, real executor or real private folder was used. Plans were made from invented inputs and from CLEAR's
  and HARDEN's shipped plans only.
- It does not prove an item is true. Every item is a skeleton or a model's draft that no person has read.
- The three adversarial reviews of Task 24 were not run (`docs/notes.md`, "Task 24 gate"), nor the reviews of stage C
  ("Stage C gate"). The property test and the round trip stand in their place; they are not a reader who did not write the code.
- `pass-stated` is a claim written in a file. The fold shows what the files say, never that it is true.
