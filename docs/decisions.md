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
