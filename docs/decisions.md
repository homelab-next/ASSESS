# Owner decisions (these override the design and plan where they differ)

Dated 2026-12-07.

- Name `ASSESS: Audit Security State, Evaluate Safeguards and Sustainment`. Package `attackassess`, command `assessplan`.
  Apache-2.0. Public library; owner-specific data lives in a separate private overlay (`--context DIR` or
  `FAMILY_PRIVATE_DIR`, own subfolder `assess/`).
- ASSESS only produces plans: checks with their expected evidence, for an executor to run. It takes no action, makes no
  network contact and holds no credentials. Missing evidence counts as `unknown`, never `pass`.
- Follow what HUNT, CLEAR and HARDEN learned: an independent linter written from the design alone by a different agent
  than the planner; the plan compared whole with the plain plan (a deep comparison with an explicit allow-list of what a
  pack may add) and a leaf-mutation test that proves it; an independent oracle and fuzz; the shared data contract from
  the first commit (describe, catalogue, library-answer/1, exit code 3, read-only MCP); nothing required or refused
  (missing input degrades with stated defaults); unknown = the cautious reading; only a person passes gates.
- Input from CLEAR's hand-over (`handover.assess[]`), HARDEN's plans (verification of measures), HUNT's plans and
  evidence modules and Strat2Task's objectives and measures.
- Commits carry no attribution trailers (no Co-Authored-By, no Claude-Session).
- Tests must leave no temporary folders behind.

## Linter review (2026-12-07), owner's rulings

- **Pinned public reference data is never withheld or screened.** The skeleton stores ATT&CK names as written (design
  2.1); the screen applies only at untrusted input boundaries: hand-overs, packs, models, the web and written items.
- **The `instruction` list holds the family "set, treat, consider … as passed" and "already passed"** (design 7.3; the
  planner's reader and `rules/danger.toml` hold at least it).
- **The ten readings of the linter's author are settled as the review recommended** (design 1.3, 1.4, 2.5, 4.2, 5.2, 5.5,
  7, 8): one form of `after_step` in the register; no `pass == fail` unless a content decision stands before; a pack's
  cadence line names the real D and its texts are screened; a measure only `handover.assess[]` names has a step with an
  empty scope that is never `whole`; the scope of every source is fixed (detect and exit `[]`, temporary `[row target]`);
  `handover.clear.steps` is the count of steps of `clear:` claims; the text of every planner-made claim is a fixed
  sentence compared by the linter; the withheld class is one of the seven names. Readings 1 and 8 are kept as they were;
  the gaps of 2 (a damaged `handover.assess` is an empty hand-over with its 30 days) and 6 are closed.
- **Linter findings F1 to F17 are design changes as well as code**: `not_assessed[]` rows only for a reason the input
  gives (5.5); the cut of the claims register keeps exactly the first 2,000 (1.4.1); the total of entities is the first
  20,000 pairs `(mitigation, entity)` in order (1.4.4); `ITEM_CAP` covers the watched entities, the exit sentences and
  the unplanned mitigations; time is linear (1.4); a lengthened period reaches CLEAR (8, item 4); no `--min-status` below
  `drafted`; the status of a check is the library's, never the plan's word (5.1, I18, I27).

## Reader review B1 (2026-12-07), owner's rulings

- **A name the screen would withhold appears in its `x-<hash>` form, and the fixed sentence is built with it.** A watched
  entity, a target, an entity of a scope, a step ID and an `after_step` that the screen would withhold are shown in
  the `x-` form, in every place; the fixed sentence of a claim the planner makes is built with the target as it appears
  in the plan, so it never needs withholding, and a placeholder in its place is refused (design 1.3, 2.5, I06, I23).
- **An edge's `why` begins with the bare rule ID of its `rule` and one space** (`A16 every other check precedes an exit
  check`); nothing else is a rule's `why` (design 3.2, 5.4, I04).
- **The pair by CLEAR's record is the hash of the HARDEN file's bytes.** CLEAR records the SHA-256 of the raw bytes of
  the HARDEN plan file; the caller passes it as `harden_bytes_sha256`; `matched` by that record requires equality with
  it, and HARDEN's document hash is never used for the pair. The linter takes the value as an input and refuses a
  `matched` that rests on the record without it (design 2.7, 5.1, I29).
- **A monitoring period over 3650 days is capped AT 3650, with a note.** It is never read as 90 (shorter than stated):
  a stated period is never read as shorter than it states (design 1.3, A14, I15). A value that is no whole number is
  still 90.
- **No silent merge, no silent drop.** Two different claims or exit criteria never merge when their text is withheld
  or cut: the identity of a claim of CLEAR's words is the hash of its FULL text (`key`, design 2.5), the register and
  the cap sort by it too. (Normalize keys, dropped rows and the caps follow in their own entries below.)
- **A normalize key is `<action>@<target>` with no `@` inside a part**: a part whose form holds `@` takes the `x-` form
  of its one line, so two different rows never share a key (design 2.5, I14).
- **No row is dropped without a trace, and every list has a cap.** A row that cannot be read (of `claims[]`,
  `measures[]`, `handover.assess[]`, `not_planned[]`, `if_confirmed[]`, `normalize[]`) and an unknown technique of
  `measures[].techniques[]` each appear as an incomplete row and a `not_assessed[]` row; the rows that cannot be read
  and the unknown or wrong-form IDs are capped at 200 each with a counted `unreadable rows: N left out` and
  `unknown ids: N left out` row (design 1.3, 1.4, 5.5).
- **The restore words only ADD a restore check and may be widened.** The list is stems and variants (`restor`,
  `recover`, `back-up`, `rolled back`, `re-imaged`, `snapshot`), matched on the whole text of the claim (never the
  withheld or cut one) read through the look-alike letters; the dashes U+2010 to U+2015 and U+2212 read as `-` in the
  screen (design 2.5, 7).

## Fix round after Task 23 (2026-12-07), owner's rulings on F1 to F9

- **F1. A usable year is 2000 to 2999; a period that would end after it has no date.** `period.not_before` (and
  `handover.clear.not_before`) is `null` and `defaults[]` holds one row `date-out-of-range` (`used = "no date"`); never
  an error, never a date past 2999 (design 1.3, 3.4, I15, I29).
- **F2. The `x-` form is injective.** A text that already has the form `x-` and 16 lowercase hex digits is itself
  unusable and takes the `x-` form of its OWN one line: two different names never share one form and a name never meets
  its own `x-` form (design 1.3).
- **F3. A text with a lone surrogate is unusable in every field.** It takes the `x-` form (hash over the `surrogatepass`
  encoding), `input.*.version` and `input.clear.record_id` included; I29 accepts exactly that (design 1.3, I29).
- **F8. The one-line reading order.** NFKC; format characters removed FIRST; then white space folded; then the other
  control characters removed (design 1.3). A format character between two spaces leaves two spaces to fold.
- **F4. A name with a format character is shown in its `x-` form.** A step ID, target, entity, normalize action or ID of
  a wrong form from which a format character was removed never appears plain; the linter refuses the plain name or the
  name without the character (design 1.3, 7.3, I23).
- **F9. A HARDEN step matches by exact equality.** `verify-rollout@M` names the step whose written ID is exactly that
  text; a format character or a space makes another ID that matches nothing (design 1.3, 2.5, I10, I13).
- **F5. `handover.harden[].techniques` of CLEAR is read when `undetected` is a list too.** What it names is not planned
  (the list says which are undetected), but an unknown or wrong-form ID is an `unknown-id` row and an `incomplete[]` row,
  and a non-text entry is counted in `non-text-dropped`; the linter requires them (design 1.3, 1.4.2).
- **F6. A blank exit sentence is dropped with a count.** Empty, or only white space and format characters once read: no
  check, no `incomplete[]` row, one more in the `non-text-dropped` count; the linter requires the count (design 1.3, 1.4.2).
- **F7. The worst case inside the caps never gives a plan over 16 MiB.** A new cap `PLAN_STEP_CAP = 2800` bounds the steps
  made from the inputs; the sources other than CLEAR's `claims[]` keep their own caps and the claims keep the room left,
  the first that does not fit and all after it counted as one `plan size: N left out` row. A plan file given to `lint` or
  `handover` is read up to 16 MiB (16,777,216 bytes), and a plan the tool serves is bounded by the same 16 MiB (the worst case inside the caps is about
  11.4 MB); an input file stays at 16 MB (design 1.3, 1.4.5).
