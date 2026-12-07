# ASSESS: Audit Security State, Evaluate Safeguards and Sustainment

Turns what an incident response and a hardening plan claimed into checks with their expected evidence: is the state
what was said, would the detections be seen, was the restore read back, does it stay true. ASSESS takes no action, makes
no network contact and holds no credentials. It writes plans for an executor (a person or an agent framework) to run.

- **ASSESS runs nothing.** A plan states what to check and what would show it. It states no result.
- **Every item is a skeleton or a model's draft:** nothing is reviewed. A skeleton is a claim of its kind with the
  ATT&CK name beside it and the evidence words; a draft is written and passes its checks, and no person has read it.
- **A review record is a claim written in a file.** No record in a data file raises a status; `drafted` is the highest
  word of this slice.
- **Missing evidence is `unknown`, never `pass`.** `pass-stated` is a claim in a file, not a pass.
- MITRE's text is never an instruction: ASSESS stores MITRE's names and IDs only.

> Status: stage A, the library by ID (`get`, `list`, `gaps`, `hash`, `check`, `catalogue`, `describe`, and a read-only MCP
> server). The planner is not built yet. See `docs/decisions.md`, `docs/design.md` and `docs/plan.md`.

Python 3.11 or later, standard library only.

```
python3 -m attackassess get state:M1032 --section claim --json
python3 -m attackassess list --kind detect --json
python3 -m attackassess gaps
python3 -m attackassess check
python3 -m attackassess describe --json
python3 -m attackassess catalogue --json
```

## MITRE ATT&CK

The files under `attackassess/data/attack/` reproduce names and IDs of MITRE ATT&CK (Enterprise 20.1) (no description), https://attack.mitre.org.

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
