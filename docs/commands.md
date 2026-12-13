# Commands, each run by a test

Python 3.11 or later, standard library only. Run from a clone of this repository. Each block below is run by
`tests/test_docs.py`. A line `# exit N` states the exit code of the command above it (default 0). A line `#> text` shows
a line the command prints.

Exit codes: 0 done, 1 a fault (a plan refused, a check failed), 2 bad input, 3 served but incomplete.

Look up the library:

```
python3 -m attackassess get state:M1032 --section claim --json
#> "title": "Multi-factor Authentication"
python3 -m attackassess list --kind detect --json
#> "id": "detect:T1001"
python3 -m attackassess gaps
#> state: 44
python3 -m attackassess check
#> clean
```

Make a plan from the shipped pair of a response plan and a hardening plan, check it, and see one hand-over part:

```
assessplan plan --from tests/fixtures/clear/phished-workstation.json --harden tests/fixtures/harden/phished-workstation.json --as-of 2026-12-01
#> This plan states what to check and what would show it. It states no result.
#> ## Monitoring period
assessplan plan --from tests/fixtures/clear/phished-workstation.json --harden tests/fixtures/harden/phished-workstation.json --as-of 2026-12-01 --format json > plan.json
assessplan lint plan.json --from tests/fixtures/clear/phished-workstation.json --harden tests/fixtures/harden/phished-workstation.json --as-of 2026-12-01
#> clean
assessplan handover plan.json --to harden --from tests/fixtures/clear/phished-workstation.json --harden tests/fixtures/harden/phished-workstation.json --as-of 2026-12-01
#> "mitigation": "M1018"
```

A file that is no JSON is bad input:

```
assessplan plan --from plan.json --harden plan.json
# exit 2
```

Run every shipped scenario:

```
assessplan scenarios
#> phished-workstation: ok
```

Make a result template for one step and check it. An empty template is a fault of the file:

```
assessplan result new plan.json state:claim@device:fs-02/c-03b52da1ef75 > result.toml
assessplan result check result.toml --plan plan.json
#> result: is no word of the list
# exit 1
assessplan result check tests/fixtures/results/pass-part.toml --plan tests/fixtures/results/plan.json
#> result: stated pass, folds to unknown: scope is not whole
```

A stated pass with a part scope is not an error of the file. It is reported as folding to unknown, and the fold does so:

```
assessplan fold tests/fixtures/fold/plan.json tests/fixtures/fold/pass.toml tests/fixtures/fold/fail.toml
#> counts: pass-stated 1, fail 1, unknown 0, stale 0, not-run 0
assessplan handback tests/fixtures/fold/plan.json tests/fixtures/fold/pass.toml tests/fixtures/fold/fail.toml
# exit 3
#> "schema": "assess-handback/1"
assessplan improvement new --plan tests/fixtures/fold/plan.json --result tests/fixtures/fold/fail.toml > improvement.toml
assessplan improvement check improvement.toml
#> lessons: is empty
# exit 1
assessplan improvement check tests/fixtures/fold/improvement.toml --plan tests/fixtures/fold/plan.json
#> clean
```

Read the plan with a private folder:

```
assessplan plan --from tests/fixtures/clear/phished-workstation.json --harden tests/fixtures/harden/phished-workstation.json --as-of 2026-12-01 --context tests/fixtures/context/good
#> private
```

The MCP server is `assessplan-mcp` (or `python3 -m attackassess.mcp`). It speaks over stdio, reads only, and takes no
folder from a caller.
