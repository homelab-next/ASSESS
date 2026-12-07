# Notes: what a person must rule, and what a defender finds wrong

Linter and planner never change each other's side; a disagreement is written here and a person rules from the design text.

## Scenarios (task 19): each plan read as a defender

Found in the shipped scenarios' plans. None breaks an invariant; each is a thing a responder would trip on.

1. **The Markdown is thinner than the JSON.** `plan --format md` shows no scope entities, no monitoring period (days, the
   earliest end, what ends it), no cadence, no `pass` or `fail` sentence, no `proves_note`. A check reads "look on each
   entity of the scope" and the scope is not on the page. Everything is in the JSON. Open (planner, `render.plan_text`).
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
