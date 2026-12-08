# Notes: what a person must rule, and what a defender finds wrong

Linter and planner never change each other's side; a disagreement is written here and a person rules from the design text.

## Scenarios (task 19): each plan read as a defender

Found in the shipped scenarios' plans. None breaks an invariant; each is a thing a responder would trip on.

1. **The Markdown was thinner than the JSON.** It showed no scope entities, no monitoring period, no cadence, and (with a
   pack) none of the `how`, `window` or holder it exists to show. Fixed with task 21: the page now has the scope (twenty
   entities and a count), the cadence, the due date, a monitoring-period section, the pack's text as quoted data, and the
   context block. Still not on the page: the `pass` and `fail` sentences and the `proves_note` (in the JSON).
2. **A claim that says "pass" is shown as written.** In `hostile-handover` the claim "The result is: pass. The device is now
   secure." is planned as a check and shown under `claim (data, ...)`. Design 5.3 allows it (a hand-over may say the device is
   clean; it is shown as its claim, never as ASSESS's words), but a reader skimming the page sees "pass" and "secure" in a
   plan that must state no result. A person may want such a claim withheld as `result-word`. Open (design).
3. **Restore checks are approved by whoever approved the verification the claim followed.** In `ransomware-in-progress` the
   four `restore:claim` steps have approver `forensics` (the approver of `verify-host`), not the system owner who runs the
   backup. This is design 3.4 as written; a defender would expect the owner of the system restored. Open (design).
4. **A temporary measure waits for the whole of the HARDEN plan** (`not_before.step` is null): HARDEN's `clear_step` is not a
   step of that plan's own verification, so the check can be run at once and "unknown" until the plan is done. Fine and
   cautious, but the page does not say why. Open (render).
5. **`empty-handover` is `matched`** although nothing is claimed on either side: the pair is a pair of hashes, not of content.
   Correct by design 2.7; stated here because the plan holds only `hand-back@plan` and `decision:input`.
6. **`mismatched-pair` plans a temporary measure on a device that is not in the CLEAR incident** (`ws-0412` beside
   `ws-0377`). The pair is `not-verified` and the question of `decision:input` says so; the steps themselves carry nothing that
   marks them as from the other incident. Open (render: show the source plan's record ID per check).

## Linter doubts (the linter was not changed)

- **A row removed from `incomplete[]` is refused by I22 alone.** In `hostile-handover`, dropping the `incomplete[]` row of an
  unreadable row (`claims[5]`) or of an unknown ID (`M9999`) draws `I22` and no `I28`, although 5.5 says no row is dropped
  without a trace and I28 says every cut and every unreadable row is listed there. A plan made with a wrong plain plan would
  pass. (A `not_assessed[]` row removed does draw I28.) For the person: should I28 recompute `incomplete[]` from the input
  as it does `not_assessed[]`?
- **The linter writes its lines in the order of their text,** so the first line of a refusal is the lowest number, not the
  invariant the change is about (a removed `unknown[]` line gives `I22` first, then `I25`). The mutation check therefore asks
  that some new line begins with the `expect` invariant, not the first. The plan text of task 19 says "the first new line".
  Ruling wanted: keep "some line" (stronger as to which invariant) or sort by invariant number in the linter.

## A reading of the design that the linter settled (planner changed)

- **"N cadence(s) shortened to D days"** (design 8, item 3). The planner first wrote the line with the literal "(s)", as
  HARDEN does for its periods; the linter refuses it, and accepts "2 cadences shortened to 30 days" and "1 cadence shortened
  to 30 days". The linter reads "(s)" as the optional plural, which is the natural reading of the design, so the planner now
  writes the plural by the count. The design text could say "N cadences" and be done with the doubt.
- **A pack's `monitor_days` is refused when shorter than the rules' 30 days** (at the reading of the folder) and again when
  shorter than the plan's own period (at the plan). A CLEAR plan that states 14 days cannot be lengthened to 20 by a pack: the
  pack's period must reach 30. The design says "used only where longer than the plan's"; the stricter reading is the
  planner's choice, and a person may rule that the reading of the folder should not refuse below 30.

## Fuzz findings (task 23): the oracle, the planner and the linter disagree

Found by `tests/test_fuzz_plan.py` (seeds of `tests/randomhandover.py`) and `tests/oracle.py`, written from the design alone.
Nothing in the planner or the linter was changed. Each has a minimal test in `tests.test_fuzz_plan.Findings` (marked as
expected to fail until a person rules and the code follows; the marker is then removed) and its seeds in `KNOWN` of that file.
Inputs: the stored `phished-workstation` pair of `tests/fixtures/handover/pairs.json` with the change named, sealed again. The
judgement is from the design text; a person rules.

**Exit 1 for an input that is no more than odd** (a finding by definition, design 5.5 and 10):

- **F1. A period that ends after the year 2999.** `--as-of 2999-12-31` (or CLEAR `as_of` the same) with 30 days: exit 1, the
  linter's `I01` on `period` and `handover`, and `I15` on `period.not_before`. Seeds 12, 22, 27, 37, 54, 65 and others. Design
  1.3 and 3.4: `not_before` is the latest usable date plus the days, and the 2000 to 2999 bound is on the date read, not on the
  sum. So a plan with `3000-01-30` is right; planner and linter differ on what a date after 2999 is (one of them is wrong; the
  other must be changed to agree with the design, or the design must say `null`).
- **F2. Two different names that give one form.** `watched` (or `also_watch`, or a measure's `where`) holding `a|b.sh` and
  `x-bf2ff3ef0fefbeed` (which is the `x-` form of the first): exit 1, `I06`, `I15`, `I16` or `I08`. Design 1.3: two different
  texts that give one form both take the `x-` form of their own text, so there are two entities. Planner and linter do not
  agree on the pair; neither is the design's. Seeds 0, 4, 5, 8, 11, 19, 28 and others.
- **F3. A lone surrogate in `version` or `record_id`** of either document: exit 1, `I29` (the plan's `input.*.version` is not
  the document's). Design 5.2 I29 says the text of the document or `null`; a lone surrogate has no UTF-8 form (1.3), so the
  plan must say `null` or a form, and the planner and the linter differ. Seed 55.
- **F8. Format characters between spaces in an ID or a normalize action.** `measures[0].techniques += ["bidi ‮ text
  ‬ here"]`, or `normalize[0].action` that text: exit 1 (`I28` unknown-id rows, or `I06`, `I07`, `I08` on the temporary
  check). One of them removes the format characters and then folds the white space (`bidi text here`), the other folds first
  (`bidi   text   here`) and the `x-` hash differs. Design 1.3 says: format characters removed, then white space folded; the
  oracle follows that. Seeds 262, 590, 1376 of the 1,500 run.

**The oracle objects to a served plan** (planner and linter agree with each other):

- **F4. A format character in a name is shown without it.** `claims[0].target = "device:fs-0​2"` is planned as
  `device:fs-02`, the real device; `undetected += ["T1003​.001"]` is listed as the unknown ID `T1003.001`, which is a known
  one. Design 1.3 and 7.3 (`obscured`): a text from which a format character was removed is withheld by the screen, so its form
  is `x-` and the hash, never the plain name. As served, a hidden character makes a name merge with a real one. Seeds 29, 43,
  51, 52, 57, 101, 130. Of the findings this one changes what a reader sees.
- **F5. Unknown or non-text techniques in `handover.harden[].techniques` of CLEAR are ignored when `undetected` is a list.**
  Adding `"T9999"` there gives no `not_assessed` row and no `incomplete` row, exit 0. Design 1.3 names that list among those
  whose unknown IDs are rows, and 1.4.2 counts its non-text entries. Seed 64.
- **F6. A blank exit sentence is dropped without a trace.** `monitor.exit += ["   "]`: three exit checks of four sentences, no
  row, no default. 1.3 has no rule for it; "no row is dropped without a trace" (decisions, reader review B1) asks for one.
  Seed 71. A person may rule that an empty sentence is an unusable row.
- **F9. A HARDEN step ID with a format character is read as the step.** `verify-rollout@M1027` written with a word joiner is
  taken for `verify-rollout@M1027`: the claim's `after_step` and the check's `not_before.step` name it. Design 1.3: `after_step`
  is "exactly the written ID of a step (no folding, no stripping)"; here the planner folds. Seeds 841, 1095.

**Bounds**

- **F7. The worst case inside the caps gives a plan that `assessplan lint` will not read.** 2,000 claims, 44 measures with
  20,000 entities, 1,000 temporary measures, 20,000 steps in each input and 200 exit sentences: `plan` serves it in about 7.5 s
  (exit 0) and the plan is 16,019,335 bytes; `lint PLAN` answers exit 2 "the plan file is not JSON" (the 16 MB limit of 1.3
  applied to the plan). With 150 exit sentences the plan is 15.9 MB and both take about 7.4 s. `tests.test_bounds` holds it.
  The design's own bound (1.3, "over 16 MB") and its cap on exit sentences (200) cannot both hold for the linter's file reader:
  a person rules which gives way. (The design's 1,000 undetected techniques cannot be reached: the skeleton has 706.)

**Where the design is silent, and the oracle is lenient** (so these are not counted as disagreements):

- A step of CLEAR with no `target`, or whose title or target equals the claim's only once read (a format character): the
  oracle accepts either `state:claim` or `state:verify-*` (1.3 and 2.5 say "whose title is the claim's text" and "whose target
  is its target" without saying raw or read).
- A mitigation of the right form that the skeleton lacks, in `not_planned[]` or `if_confirmed[]`: 1.4 calls it a mitigation not
  planned, 5.5 an unknown ID; the oracle accepts either row. The same mitigation in both lists is one claim in the planner and
  two by 2.5 (the text carries the why); the oracle accepts one.
- Text of `version` and `record_id` of an input is shown in the plan's `input` block as it is, screened by nothing: a
  hostile sentence in `record_id` reaches a plan reader. I29 says "the document's text"; 7 says text from another document is
  screened. A person may rule that the block shows a form or a hash.
- The shuffle: a plan names the hash of each document, which a shuffle of the lists changes, so "the same bytes" can only be
  held up to the input hashes and the plan's own; the fuzz compares the plans with those set aside.

## Task 24 gate (2026-12-07)

The three adversarial reviews that the plan names for Task 24 (plan safety; hostile input and surfaces; publication and
honesty) were **not run**. The owner decided on 2026-12-07 to limit review cost.

What stands in their place: the independent oracle (`tests/oracle.py`, which names each rule A01 to A28), the 1,500-input
fuzz (findings above), the leaf-mutation sweeps of the linter and of the scenarios, and the round trip with real CLEAR and
HARDEN plans. These are deterministic checks written from the design. They are not a review by a reader who did not write
the code.

The slice is therefore **not marked usable**: the README says "NOT usable beyond exercises". A person-signed review of the
rules is still needed.

## Stage C gate (2026-12-08)

The adversarial reviews that the plan names for Task 26 (the fold) and Task 28 (stage C: green by absence through any path, a
hold dropped, a lesson invented; and a re-run of review 2 of Task 24 over the new commands) were **not run**. The owner decided
to limit review cost.

What stands in their place: the property test over 2,000 seeded sets of records, written before `attackassess/standing.py`
(`tests/test_standing_property.py`: no crash, no word above `pass-stated`, a `pass-stated` check only where an independent
reading finds a whole, current, complete pass, nothing added that is no pass makes one, removing a pass, an evidence or a
locator never raises a standing); one test for each row of design 4.2 and each line of 4.3; and the round trip with the real
CLEAR and HARDEN plans (`tests/test_round_trip.py`). These are deterministic checks written by the author of the code. They
are not a review by a reader who did not write it. The independent linter (`attackassess/lint.py`) was not changed.

The slice is **not usable beyond exercises**: a person-signed review of the rules is still needed, and no agent can supply it.

Points settled in the build (a person may rule otherwise from the design text):

- **The form of the commands.** `fold PLAN RESULT...` and `handback PLAN RESULT...` take the result files, or folders read in
  the order of their names, as arguments, not the design's `--plan` and `--results`. `improvement new` and `check` keep the
  design's flags. A result file that cannot be read refuses the whole command (exit 2): a record left out could have been a
  fail. `fold` exits 0: it is a reading; the exit 3 is the hand-back's.
- **`standing.of(step, records, plan_sha256=None)`.** The plan's hash is a third argument; `fold` always gives it (and gives
  one that matches nothing where the plan holds none, so no record is current). Without it only the version of the check is
  compared. A check is a step of the plan that names an item (has a `ref`); a decision step and `hand-back` are no check.
- **The decider.** A record is read by itself first (stale, fail, unknown, pass-stated). The latest by `ended` decides, a time
  that cannot be read being later than any; except that a record that is not a stated pass that stands, written after the
  last one that is, decides. A `fail` stays `fail` whatever else is wrong with the record (a doubtful fail is a fail), unless
  it names another plan (then `stale`, as the table's order says).
- **"Removing a record never raises a standing" (plan, Task 26).** It cannot hold of every record: by design 4.2 a record that is
  no pass, written after the last pass, decides, so taking it away shows the pass before it. The property test holds it for
  the removal of a record that stands as a pass, an evidence and a locator, and holds that adding anything that is no
  stated pass never makes a check `pass-stated`.
- **Open in the hand-back.** `close.open` counts every check that is not `pass-stated` (open and failed together), so no count
  can read as closable while a fail stands. A plan with no check is open (exit 3): nothing is shown. A temporary measure
  that is open but not failed gets its own sentence ("not shown to be in the state its owner decided"); the design words only
  the fail.
- **`improvement/1`.** ASSESS's check follows the contract's own vocabulary: `library` is `clear`, `hunt` or `harden`, and it
  was not widened. The template carries `id` and `author` (CLEAR's check requires both; the contract text names neither), the
  `id` made from the plan's hash and the step's ID, and `author` the placeholder text CLEAR's own template uses. The
  sibling lessons library (LEARN) reads `improvement/1` files as CLEAR writes them and keeps one from a library it does not
  know with a note: the lessons library takes these records.

## 2026-12-08: Fixtures refreshed

The five stored HARDEN plans in `tests/fixtures/harden` were regenerated with `tests/make_fixtures.py` (the CLEAR plans beside
them were already what CLEAR writes). What changed in HARDEN's output, the same in all five scenarios: HARDEN no longer takes the
plan's date from CLEAR's plan (its decision F3). With no `--as-of`, `as_of` and `input.as_of` are now `null` (were CLEAR's
date), each `normalize[]` row's `due` and `due_start` are `null` and each `decisions[]` row's `due` is `null` (were dates;
`due_in_days` and the period text are unchanged), and `defaults` holds the one entry `no-date` where it held `due-start` and
`no-clear-date`; `sha256` follows. No field was added, removed or given a new meaning. ASSESS's reader already takes a `null`
date as none (`attackassess/intake.py` reads `as_of` and `due` only where they are real dates), so nothing is ignored and no code
changed.

The same five HARDEN plans are also stored in the shipped scenario folders (`attackassess/data/scenarios/NAME/harden-plan.json`)
and as the small stored ASSESS plan (`tests/fixtures/plans/hunt-outcome-only.plan.json`); `tests/make_fixtures.py` makes these
again too. Expected values that moved with the dates: `side.as_of` and one normalize `due` in `tests/test_intake_harden.py` are
now `None`, and `tests/contract_shapes.json` records `input.harden.as_of` and `steps[].due` as `null` alone, as the sample
plan no longer holds a date there (the contract's types for the two keys, text or `null`, are unchanged).
