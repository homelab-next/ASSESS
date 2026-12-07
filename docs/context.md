# The private folder: what ASSESS reads from it

The family uses one private folder, outside every repository, named by `--context DIR` or by `FAMILY_PRIVATE_DIR`. The flag
wins, and `--context ""` is no folder and is never replaced by the variable. ASSESS reads the shared top level and its own
subfolder `assess/`, nothing else. It never writes into the folder and follows no link: every name is opened without
following a link and its kind is asked of the open file.

`--context` belongs to `plan` alone. `lint` takes none and never reads a pack: it rebuilds the plain plan from the inputs and
compares. No MCP tool takes a folder; the server's own environment names it.

## What is read

```
private-folder/
  context.toml  acceptances.toml  proposals/   the shared top level: not read in this slice, each listed under context.unused
  assess/binding.toml                          ASSESS's own
```

| Table of `assess/binding.toml` | Gives | Without it |
|---|---|---|
| `[check."<item id>"]` `how`, `window` | shown on every step of that item (`how`, `window`) | `how` is null: "not said here" |
| `[role.<role>]` `holder` | `approver_holder` beside the role on its steps | the role's title |
| `[sustain]` `cadence_days` | a cadence, used only where shorter than the plan's | the rules' |
| `[sustain]` `monitor_days` | a monitoring period, used only where longer than the plan's | the plan's |

## What a pack may add, and nothing else

A pack can only add caution (rule A21). The linter compares the whole plan with the plain plan and refuses every difference
that is not one of: the `context` block; `how`, `window` and `approver_holder` of a step; a shorter `cadence.days` with its
`cadence.why`; a longer `period.days` with `days_source` and the dates; the lines of `context.notes`. No step, claim, edge,
decision or option is added or removed, and no gate, status, scope, evidence, order or text changes. Without a folder every
output is byte for byte what it is with none.

## What is refused, and what that costs

Nothing a pack holds can refuse a plan. An item that cannot be used is left out alone and named under `context.refused`
with the default it stands for; a file that cannot be used is left out with a line under `context.notes`.

- A key that would relax anything (`gate`, `status`, `action_effect`, `effect`, `result`, `pass`, `skip`, `default`,
  `required`, `not_before`) refuses that item.
- A text is one printable line of at most 300 characters (a cut is noted) and passes the screen of design 7. A `how` may
  hold a command; a `how` that holds a word that changes something, fetches and runs, hides text, instructs, wipes,
  weakens a defence or grants access is left out. Every other text (`window`, `holder`) must hold no class at all.
- A cadence longer than the rules', and a period shorter than the rules' or than the plan's, are refused. A shorter cadence
  and a longer period are used, each with a line in `context.used` (`N cadences shortened to D days`, `the period lengthened
  to D days`).
- A file that is not TOML, is over 200,000 bytes or is nested over 32 levels is left out. An item whose ID the library does
  not have is left out. Over 200 items of a kind, the rest are counted in a note.
- If the plan made with a pack ever failed the linter, the pack is left out as a whole and the plan is the plain one with its
  `context` block saying so; the tests hold that this never happens for the seeded packs.

## What the plan says about it

`context` is `{pack_sha256, fit, used, defaults, refused, unused, notes}`. `pack_sha256` is the SHA-256 of `binding.toml`
wherever the plan holds anything the pack added, and `null` for a folder with nothing usable. `fit` is `generic`,
`partly-fitted` (something was used) or `fitted` (every item of the plan has a `how` and a `window`). `defaults` says what the
plan does without: `how` not said, the role's title only, the rules' cadence, the plan's period. A plan with a pack says in
`context.notes` that it holds text from the private folder and is kept out of any public place. The linter's answer for such
a plan carries one fixed line: `pack text is not verified without the folder`.
