# ASSESS: Audit Security State, Evaluate Safeguards and Sustainment — outline

Date: 2026-12-06. An outline for the owner to review, not a design. Framework: NIST SP 800-61r3 (April 2025)
and the CSF 2.0 outcomes it profiles. Companion files: `gap-analysis.md`, `harden-outline.md`.

## 1. Purpose

ASSESS holds **checks**: each a statement that can be tested, how to test it, and what evidence passes or fails it.
Fourth of four: HUNT finds, CLEAR removes, HARDEN closes, **ASSESS proves** the result held and keeps proving it.
It **takes no action**: it says what to look at or run, an executor runs it inside an agreed scope, a person passes
every gate, and a result comes back as a hand-off record.

The three phrases, as jobs:

- **Audit Security State**: is the thing that should be true, true now? (a setting in place, an account dead, no
  scheduled task named X).
- **Evaluate Safeguards**: does the safeguard *work*? (an emulated technique is blocked or alerted; a backup restores;
  a detection fires and its look-alike does not).
- **Sustainment**: does it stay true? (re-checks on a schedule; temporary measures not forgotten; drift from baseline;
  measures of effect over time).

It is also where the 800-61r3 **Improvement** category gets its evidence: s2.1 "Lessons learned from performing all
activities in all Functions are fed into Improvement, and those lessons are analyzed, prioritized, and used to
inform all of the Functions."

## 2. What it owns in 800-61r3 / CSF 2.0

| CSF | 800-61r3 says | ASSESS's part |
|---|---|---|
| ID.IM-01 (Med) | R1 "Periodically evaluate incident response program performance to identify problems and deficiencies"; N1 "self-assessments, third-party assessments, and independent audits" | program checks over CLEAR plans and ledgers (time to contain, refused steps, re-plans) and roll-ups across incidents |
| ID.IM-02 (High) | improvements "from security tests and exercises"; N1 exercises "prepare staff and involved third parties"; N2 SP 800-84 tabletops | `exercise` items (tabletop packs) and `emulation` items (safeguard tests) |
| ID.IM-03 (High) | N2 "identifying TTPs that are not currently being blocked by safeguards or flagged by detection technologies" | detection checks per technique; their failures go to HARDEN and HUNT |
| DE.CM (High) | R2 "Tune the continuous monitoring technologies to reduce false positives and false negatives to acceptable levels" | detection validation: fires on the technique, silent on the look-alike (HUNT's `tested` definition, generalised) |
| DE.AE-02 (High) | R1 SIEM/SOAR monitor "for known malicious and suspicious activity" | rule coverage checks (HUNT `rules coverage`: deployed vs candidate) |
| RC.RP-05 (High) | R1 "Check restored assets for indicators of compromise"; R2 "Verify the correctness and adequacy of the restoration actions" | re-test of CLEAR's verification claims at the end of monitoring |
| RC.RP-04 (High) | R3 "Monitor the performance of restored systems" | sustainment checks for the monitoring period and its exit criteria |
| PR.DS-11 (High) | backups for recovery | restore test as an `emulation`-class check (changes a lab system) |
| GV.OV-01/02 (Med) | take past incidents into account when reviewing strategy | assessment results feed Strat2Task measures of effect |
| s2.3 | "Performance measures"; procedures "tested or exercised periodically" | measures with stable ids that Strat2Task's `recorded_by` names |

Not ASSESS's: deciding to accept a risk (a person, CASE's exceptions register), applying fixes (HARDEN plans, an
executor applies), detection content (HUNT).

## 3. The objects

### 3.1 The item: a check, pulled by ID

ID scheme (owner to confirm): `<kind>:<subject>`, e.g. `state:M1032`, `detect:T1053.005`, `restore:backup`,
`exercise:ransomware-1`, `program:time-to-contain`. One item, sections per platform where it matters.

| kind | tests | `action_effect` | from |
|---|---|---|---|
| `state` | a configuration or condition holds (Audit) | `read-only` | HARDEN `verify`, CLEAR verification claims |
| `detect` | a technique is detected and its look-alike is not (Evaluate) | `changes` (runs an emulation) | HUNT test cases (`data/testcases/`), Atomic Red Team GUIDs at a pinned commit (HUNT `docs/testing.md`) |
| `restore` | a backup restores clean and in time | `changes` | PR.DS-11, CLEAR R14 |
| `exercise` | people, gates, comms and hand-offs work (Evaluate) | `read-only` (tabletop) | CLEAR scenarios, CASE storylines |
| `program` | a measure over incidents meets its target (Sustainment) | `read-only` | CLEAR metrics (gap-analysis backlog 5), CASE ledgers |
| `sustain` | a state check re-run on a schedule, or a due date met | `read-only` | HARDEN Normalize decisions, CLEAR monitoring period |

Sections: `claim` (the statement, one line, testable), `evidence` (HUNT evidence ids, as HUNT plans name them, so
bindings resolve them), `procedure` (steps, no command lines in public content; a `detect` check references the Atomic
GUID and commit, never copies the test), `pass`, `fail`, `unknown` (what makes the answer "cannot tell" — missing
evidence is `unknown`, never `pass`, as CASE's criterion rule "A step left out ... gives `unknown`, never `conform`"),
`scope` (what an executor must have agreed before running: lab, named hosts, window), `cadence` (for `sustain`),
`csf`, `sources`.

### 3.2 Composed documents

- `assess-plan/1` (private): from a CLEAR plan's `handover.assess[]` (re-testable statements, techniques with no alert,
  the monitoring period with exit criteria), a `harden-plan/1`'s verify ids, and a binding, an ordered set of check
  instances on named entities with a schedule. Read-only checks first; emulation checks only inside a declared scope.
- `assess-result/1` (TOML, filled by the executor; code checks it, like `hunt-outcome/1`): check id, platform, the
  plan hash it ran from, entity, time UTC, result `pass | fail | unknown`, evidence locators, binding hash.
- `assess-report/1` (JSON, code): results folded over a period: pass rates, overdue sustainment, unknowns, by CSF id.

## 4. Following the shared contract

Same as HARDEN: copy HUNT's `contract.py` (token `assess`), `describe.py`, `mcp.py`, `tests/test_contract.py`.

- `assess get detect:T1053.005 --section pass --platform windows [--json]`; `list`, `find`, `check`.
- `assess catalogue --json` (items with honest `action_effect`; a `detect` item is `changes`), `describe --json`.
- `assess plan --from clear-plan.json [--harden harden-plan.json] [--binding B] --json` -> `assess-plan/1`.
- `assess result new ID` (template) and `assess result check FILE [--json]` (contract s16 hand-off rules).
- `assess report --results DIR --from D --to D --json` (dates are arguments; no clock, contract s9).
- MCP `assess_describe`, `assess_get`, `assess_list`, `assess_find`, `assess_gaps` (claims with no check),
  `assess_plan`, `assess_report`; read-only; no tool records a result as passed.

## 5. What it takes from the other libraries

| From | What | Becomes |
|---|---|---|
| HUNT test cases and `tested` records | technique, platform, Atomic GUIDs at a commit, look-alike case | `detect` checks; HUNT keeps its own `tested` status, ASSESS re-runs it in production scope |
| HUNT bindings and evidence modules | which evidence a binding has | `unknown` rather than `fail` where the evidence is missing; a coverage check per binding |
| HUNT `rules coverage` | candidate vs deployed rules per technique | DE.AE-02 rule coverage checks |
| HUNT `gaps` | missing data types | checks that telemetry HARDEN enabled now arrives |
| CLEAR `handover.assess[]` | verification claims, no-alert techniques, monitoring period and exit criteria | `state`, `detect` and `sustain` instances |
| CLEAR plan + ledger | step times, refusals, re-plans | `program` checks (with CLEAR metrics) |
| HARDEN `verify` ids and Normalize due dates | what should now be true, until when | `state` and `sustain` checks |
| Strat2Task measures | MOE/MOP with targets, `recorded_by` | `program` checks with the target as pass criterion; results go back as `s2t-outcome/1` |
| CASE registers | exceptions and POA&M items | an excepted item is reported as excepted, never as pass; a POA&M closure needs a pass (CASE: "a claim that an item is fixed is closed by measurement") |

## 6. What it hands on

- **To HARDEN:** each `fail` of a `state` or `detect` check, as a requirement (`improvement/1`, gap-analysis backlog 3).
- **To HUNT:** techniques run with no detection (`detect` fail): candidates for rules and plan review.
- **To CLEAR:** the end of the monitoring period met or not; CLEAR's own `tested` for a response needs exactly this.
- **To CASE:** POA&M open on fail, closure evidence on pass (through a person's signed gate; ASSESS writes nothing to a register).
- **To Strat2Task:** measure values as outcomes, so a strategy's "how we will know" has numbers (GV.OV).

## 7. Scope boundaries

- Plans and checks only; runs nothing. An emulation is referenced, never copied; the executor runs it at the pinned
  commit, in a lab or an agreed scope, after a person's gate. `detect` and `restore` items are `changes`, not
  `read-only`, and say so.
- Never declares a system secure. Says which checks passed, on what evidence, when, under which binding.
- Not an audit standard: it may tag CSF ids; it does not reproduce other frameworks' text.
- No offensive detail in public content (HUNT's rule).

## 8. Trust and review

Two different things, kept apart:

- **The check's own trust** (per item and platform, hash-bound, HUNT words): `skeleton`, `drafted`, `reviewed`,
  `tested` (the check itself was shown, in a lab, to pass on a known-good and fail on a known-bad setup). A check
  that never failed on a known-bad setup proves nothing.
- **A result's standing**: `pass`, `fail`, `unknown`, `stale` (older than its cadence, or its binding or plan changed).
  A result is a record named by hash, written by an executor, never by a model alone; a model may draft the evidence
  summary, a person accepts the result.

## 9. Risks

- **Emulation on production.** The worst risk in the family. Mitigation: `changes` label, `scope` section, executor
  gate, lab-first rule, references only.
- **Green by absence.** Missing telemetry read as "no detection needed" or a silent query read as pass. Mitigation:
  `unknown` is first-class; a binding without the evidence cannot pass.
- **Check rot.** Atomic commits, OS updates, rule changes: results go `stale` (HUNT `docs/testing.md` lists the
  same triggers for re-running).
- **Metric gaming.** Program measures invite it; report the distribution and the refusals, not just a mean.
- **Overlap with CASE.** CASE already has control-test, control-assessment and `criterion` loops (`docs/registers.md`).
  ASSESS should be the library of checks those loops pull, not a second engine.

## 10. Staged build

| Stage | Contents | Shippable when |
|---|---|---|
| **A1 (first slice)** | `state` and `sustain` kinds only (read-only); `assess plan --from clear-plan.json` turning `handover.assess[]` into check instances with the monitoring schedule; `assess-result/1` new/check; `get`, `list`, `catalogue`, `describe`, MCP, contract test | a CLEAR scenario's plan yields an assess plan whose every verification claim has a check and an exit criterion |
| A2 | `detect` kind from HUNT test cases (references, pinned commit, scope section); HARDEN `verify` ids resolve here | HUNT's eight pilot techniques have `detect` checks |
| A3 | `program` kind over CLEAR metrics and Strat2Task measures; `assess report` | a month of synthetic CASE cases reports by CSF id |
| A4 | `exercise` kind: tabletop packs from CLEAR scenarios (injects, decisions expected, measures); CASE white cell runs them | one ransomware tabletop end to end |
| A5 | `restore` kind; CASE registers closure by pass | after HARDEN H4 |

## 11. Owner decisions needed

1. ID scheme `<kind>:<subject>` (recommended) or numbered ids.
2. Whether `detect` checks live in ASSESS or stay HUNT test cases that ASSESS only schedules (recommended: HUNT keeps
   the test case, ASSESS owns the production re-check and its cadence).
3. Lab-only for `changes` checks in the first year?
4. Whether ASSESS or CASE owns the `program` roll-up (recommended: ASSESS computes, CASE displays).
5. Default cadences for `sustain` (e.g. monitoring period 30 days per CLEAR decisions; quarterly for HARDEN measures).
6. Package and command names (`attackassess`, `assess`), public repository.
