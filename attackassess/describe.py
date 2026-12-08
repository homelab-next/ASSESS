"""What ASSESS emits, as library-describe/1: its schemas, commands, tools and words.

It reads no data folder, so it is public and the same wherever it is asked. A schema or a command of a later stage is listed
only when its code exists.
"""

from . import __version__, contract, model

# weakest first: (word, tier, what it means); the words are status.py's
STATUS = (
    ("skeleton", "none", "generated: a claim of its kind, the evidence words, and nothing written for the platform"),
    ("rejected", "none", "a written item fails its checks, and the skeleton is served in its place"),
    ("drafted", "draft", "written and passes its checks; a model's draft that no person has read, the highest word in this slice"),
    ("reviewed", "checked", "a person other than the author passed this version and the caller authenticated the record; "
                            "none can be in this slice"),
    ("tested", "proven", "the check itself was run, by an authenticated record, on a setup known to be good and on one "
                         "known to be bad; not reachable in this slice"),
)
TITLES = {"claim": "The claim", "proves": "What it proves", "evidence": "Expected evidence", "procedure": "Procedure",
          "pass": "What passes it", "fail": "What fails it", "unknown": "What leaves the answer open", "scope": "Scope",
          "cadence": "Re-check cadence", "csf": "CSF references", "sources": "Sources"}
PER_PLATFORM = ("procedure", "pass", "fail", "scope")
EVIDENCE = {
    "observation": "a dated reading of the state, on each entity of the scope",
    "reach": "proof that the look could have seen it: something known to be there, found by the same look in the same place",
    "prior-step": "the line of the other plan's ledger that records the step in not_before done",
    "record": "an entry in a system of record that says who did or decided what, and when",
    "rule": "the identity of a deployed detection for the technique",
    "telemetry": "records of the evidence the hunt plan requires, arriving from the scope",
    "period": "the start and the end of what was watched, in UTC",
}
KIND_MEANS = {
    "state": "a condition holds now (Audit)",
    "detect": "a technique would be seen: coverage only, a detection is deployed and its telemetry arrives",
    "restore": "a restore works: the record only, a restore was done from the copy and the files were read",
    "sustain": "it stays true: the monitoring period, watched entities, temporary measures, a re-check cadence",
}
PROVES_MEANS = {"in-place": "read from a configuration or a record", "works": "shown by an attempt or a test"}
RESULT_MEANS = {"pass": "stated by an executor", "fail": "stated by an executor", "unknown": "nothing, or not enough, was seen"}
STANDING_MEANS = {
    "not-run": "no record names the step", "stale": "the latest record names another plan or another version of the check",
    "unknown": "the record says unknown, or says pass without what a pass needs", "fail": "the record says fail",
    "pass-stated": "the record says pass for the whole scope with every required locator: a claim written in a file",
    "passed": "declared and reachable in no slice: a record a person accepted"}
WHY_MEANS = {
    "changes-a-system": "the check would change something, so it is not planned", "not-planned-by-harden": "named, and not planned by HARDEN",
    "only-suspected": "named as only suspected", "unknown-id": "an ID the skeleton does not have",
    "unusable-row": "a row that cannot be read", "over-the-cap": "left out at a cap"}

# the closed lists of fields that CLEAR and HARDEN plans hold, as read by the plan tool
CLEAR_READS = (
    "schema", "library", "version", "sha256", "record_id", "record_sha256", "record_confirmed", "attack_version",
    "as_of", "incomplete", "return_to_hunt", "declaration.severity", "standing.weakest", "hardening.source_sha256",
    "handover.assess.claims[].claim", "handover.assess.claims[].target", "handover.assess.claims[].after_step",
    "handover.assess.undetected", "handover.assess.monitor.days", "handover.assess.monitor.exit",
    "handover.assess.monitor.watched", "handover.assess.monitor.also_watch", "handover.harden[].techniques",
    "steps[].id", "steps[].action", "steps[].target", "steps[].title", "steps[].approver",
)
HARDEN_READS = (
    "schema", "library", "version", "sha256", "as_of", "input.clear_plan_sha256", "standing.weakest", "incomplete",
    "handover.assess[].claim", "handover.assess[].subject", "handover.assess[].after_step",
    "measures[].mitigation", "measures[].name", "measures[].techniques", "measures[].where",
    "normalize[].subject", "normalize[].clear_step", "normalize[].action", "normalize[].target",
    "normalize[].owner", "normalize[].due", "normalize[].clear_lifts",
    "steps[].id", "steps[].action", "steps[].subject", "steps[].approver",
)

SCHEMAS = {
    "library-catalogue/1": {"private": False, "maps": ["items[].status"],
                            "hash": {"field": "content_sha256", "without": ["content_sha256", "taken"]}},
    contract.DESCRIBE: {"private": False, "hash": None},
    # "private" here is of the schema; each answer says its own
    contract.ANSWER: {"private": False, "hash": None, "maps": ["trust.status", "data.items[].status", "data.steps"]},
    "assess-plan/1": {"private": True, "hash": {"field": "sha256", "without": ["sha256"]}, "maps": ["standing.counts"]},
    # a TOML record an executor writes from a template this library prints; it is read, never emitted
    "assess-result/1": {"private": True, "hash": None, "emitted": False, "format": "toml"},
    "assess-handback/1": {"private": True, "hash": {"field": "sha256", "without": ["sha256"]}},
    "clear-plan/1": {"private": True, "hash": {"field": "sha256", "without": ["sha256"]}, "reads": list(CLEAR_READS), "emitted": False},
    "harden-plan/1": {"private": True, "hash": {"field": "sha256", "without": ["sha256"]}, "reads": list(HARDEN_READS), "emitted": False},
}

COMMANDS = (
    {"name": "describe", "emits": contract.DESCRIBE, "arguments": [], "example": ["describe", "--json"],
     "unknown": ["describe", "--json", "--bogus"]},
    {"name": "catalogue", "emits": "library-catalogue/1", "arguments": ["date"], "example": ["catalogue", "--json"],
     "unknown": ["catalogue", "--json", "--bogus"]},
    {"name": "get", "emits": contract.ANSWER, "arguments": ["id", "section", "platform"],
     "example": ["get", "state:M1032", "--section", "claim", "--json"], "unknown": ["get", "state:M9999", "--json"]},
    {"name": "list", "emits": contract.ANSWER, "arguments": ["kind", "technique", "mitigation", "status", "platform"],
     "example": ["list", "--kind", "detect", "--technique", "T1021.001", "--json"],
     "unknown": ["list", "--kind", "nonsense", "--json"]},
    {"name": "gaps", "emits": contract.ANSWER, "arguments": [], "example": ["gaps", "--json"],
     "unknown": ["gaps", "--json", "--bogus"]},
    {"name": "hash", "emits": contract.ANSWER, "arguments": ["id"], "example": ["hash", "state:M1032", "--json"],
     "unknown": ["hash", "state:M9999", "--json"]},
    {"name": "check", "emits": contract.ANSWER, "arguments": [], "example": ["check", "--json"],
     "unknown": ["check", "--json", "--bogus"]},
    {"name": "plan", "emits": "assess-plan/1", "arguments": ["from", "harden", "as-of", "min-status", "format"],
     "example": ["plan", "--from", "tests/fixtures/clear/hunt-outcome-only.json", "--harden",
                 "tests/fixtures/harden/hunt-outcome-only.json", "--as-of", "2026-12-07", "--json"],
     "unknown": ["plan", "--from", "tests/fixtures/plans/absent.json", "--json"]},
    {"name": "lint", "emits": contract.ANSWER, "arguments": ["plan", "from", "harden", "as-of", "min-status"],
     "example": ["lint", "tests/fixtures/plans/hunt-outcome-only.plan.json", "--from",
                 "tests/fixtures/clear/hunt-outcome-only.json", "--harden",
                 "tests/fixtures/harden/hunt-outcome-only.json", "--as-of", "2026-12-07", "--json"],
     "unknown": ["lint", "tests/fixtures/plans/absent.json", "--json"]},
    {"name": "handover", "emits": contract.ANSWER, "arguments": ["plan", "to", "from", "harden", "as-of", "min-status"],
     "example": ["handover", "tests/fixtures/plans/hunt-outcome-only.plan.json", "--to", "clear", "--from",
                 "tests/fixtures/clear/hunt-outcome-only.json", "--harden",
                 "tests/fixtures/harden/hunt-outcome-only.json", "--as-of", "2026-12-07", "--json"],
     "unknown": ["handover", "tests/fixtures/plans/absent.json", "--to", "clear", "--json"]},
    {"name": "result", "emits": contract.ANSWER, "arguments": ["action", "plan", "step", "file"],
     "example": ["result", "check", "tests/fixtures/results/valid-pass.toml", "--plan", "tests/fixtures/results/plan.json",
                 "--json"],
     "unknown": ["result", "check", "tests/fixtures/results/valid-pass.toml", "--plan", "tests/fixtures/results/absent.json",
                 "--json"]},
    {"name": "fold", "emits": contract.ANSWER, "arguments": ["plan", "results"],
     "example": ["fold", "tests/fixtures/fold/plan.json", "tests/fixtures/fold/pass.toml",
                 "tests/fixtures/fold/fail.toml", "--json"],
     "unknown": ["fold", "tests/fixtures/results/absent.json", "--json"]},
    {"name": "handback", "emits": "assess-handback/1", "arguments": ["plan", "results"],
     "example": ["handback", "tests/fixtures/fold/plan.json", "tests/fixtures/fold/pass.toml", "tests/fixtures/fold/fail.toml",
                 "--json"],
     "unknown": ["handback", "tests/fixtures/results/absent.json", "--json"]},
    {"name": "improvement", "emits": contract.ANSWER, "arguments": ["action", "plan", "result", "file"],
     "example": ["improvement", "check", "tests/fixtures/fold/improvement.toml", "--plan", "tests/fixtures/fold/plan.json",
                 "--json"],
     "unknown": ["improvement", "check", "tests/fixtures/fold/improvement.toml", "--plan",
                 "tests/fixtures/results/absent.json", "--json"]},
)

# the MCP server's tools, each with the command it answers as
TOOLS = ("describe", "find", "fold", "gaps", "get", "lint", "list", "plan")

# design 8: what the private folder gives; only `plan` reads it.
CONTEXT = {
    "flag": "--context", "variable": "FAMILY_PRIVATE_DIR", "folder": "assess", "read_by": ["plan"], "built": True,
    "reads": ["assess/binding.toml"],
    "capabilities": [
        {"read": "check.<item id>.how, .window", "gives": "shown on the steps of that item as how and window",
         "counts": "as written, screened: a command is allowed in how only; a how that would change something, fetch and "
                   "run, hide text or instruct is left out",
         "without": "how is null"},
        {"read": "role.<role>.holder", "gives": "approver_holder beside the role", "counts": "as written, screened",
         "without": "the role's title"},
        {"read": "sustain.cadence_days, sustain.monitor_days", "gives": "a cadence, used only where shorter than the "
         "rules'; a period, used only where longer than the plan's", "counts": "as written", "without": "the rules'"},
    ],
    "relaxing_keys": ["gate", "status", "action_effect", "effect", "result", "pass", "skip", "default", "required",
                      "not_before"],
    "rule": "a pack only adds caution (A21); a key that would relax anything refuses that item; without a folder the "
            "output is byte for byte what it is with none; no tool takes a folder: the server's environment names it",
}


def document():
    return {
        "schema": contract.DESCRIBE, "contract": contract.CONTRACT, "library": contract.TOKEN,
        "version": __version__, "title": "Checks by ID: what to check, and the evidence that would show it",
        "schemas": {name: dict(rule) for name, rule in SCHEMAS.items()},
        "commands": [dict(command) for command in COMMANDS],
        "tools": [{"name": f"{contract.TOKEN}_{command}", "command": command} for command in TOOLS],
        "vocab": {
            "status": [{"word": word, "tier": tier, "means": means} for word, tier, means in STATUS],
            "status_scope": "platform",
            "kinds": [{"word": word, "means": KIND_MEANS[word]} for word in model.KINDS],
            "kinds_later": list(model.LATER_KINDS),
            "sections": [{"name": name, "title": TITLES[name], "per_platform": name in PER_PLATFORM}
                         for name in model.SECTIONS],
            "action_effect": list(model.EFFECTS),
            "reversible": list(model.REVERSIBLE),
            "gates": list(model.GATES),
            "roles": list(model.ROLES),
            "phases": list(model.PHASES),
            "evidence": [{"word": word, "means": EVIDENCE[word]} for word in model.EVIDENCE],
            "results": [{"word": word, "means": RESULT_MEANS[word]} for word in model.RESULTS],
            "standings": [{"word": word, "means": STANDING_MEANS[word]} for word in model.STANDINGS],
            "proves": [{"word": word, "means": PROVES_MEANS[word]} for word in model.PROVES],
            "scopes": list(model.SCOPES),
            "why": [{"word": word, "means": WHY_MEANS[word]} for word in model.WHY],
        },
        "context": CONTEXT,
        "private_inputs": ["--data", "--from", "--harden", "FAMILY_PRIVATE_DIR"],
        "exit": {"0": "done", "1": "refused or a failed check", "2": "input it does not know",
                 "3": "served, with something left out"},
        "limits": {"text": 60_000, "list": 200},
    }
