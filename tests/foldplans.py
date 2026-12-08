"""A hand-made plan and records for the tests of the fold and the hand-back (tasks 26 and 27). Invented names only."""

import copy

from attackassess import contract

H = "0123456789abcdef" * 4
OTHER = "fedcba9876543210" * 4
STATE_EVIDENCE = ("observation", "reach", "prior-step")
DETECT_EVIDENCE = ("rule", "telemetry", "reach")
EXIT_EVIDENCE = ("period", "observation")


def _hash(name):
    return contract.sha256(["item", name])


def step(step_id, item, kind, entities, evidence, library, source, cut=0, required=True):
    return {"id": step_id, "item": item, "kind": kind, "claim": "c-aaaaaaaaaaaa", "title": "EXAMPLE-TITLE", "do": "EXAMPLE-DO",
            "how": None, "pass": "EXAMPLE-PASS", "fail": "EXAMPLE-FAIL",
            "evidence": [{"id": w, "ref": None, "required": required, "what": "example"} for w in evidence],
            "ref": {"library": "assess", "id": item, "item_sha256": _hash(item)},
            "scope": {"cut": cut, "entities": list(entities), "environment": "as-agreed"},
            "source": {"library": library, "source": source, "plan_sha256": H}}


def plan():
    """A plan of one step of each kind that matters, with a hash, and a step that is no check."""
    steps = [
        step("state:verify-host@device:fs-02", "state:verify-host", "state", ["device:fs-02"], STATE_EVIDENCE, "clear", "clear:claims"),
        step("state:M1032@plan", "state:M1032", "state", ["device:fs-02", "device:fs-03"], STATE_EVIDENCE, "harden", "harden:assess"),
        step("restore:claim@device:fs-02/c-b5ec447c26f2", "restore:claim", "restore", ["device:fs-02"], STATE_EVIDENCE, "clear", "clear:claims"),
        step("sustain:watch@device:fs-02", "sustain:watch", "sustain", ["device:fs-02"], EXIT_EVIDENCE, "clear", "clear:watched"),
        step("sustain:temporary@isolate-host@device:fs-02", "sustain:temporary", "sustain", ["device:fs-02"], STATE_EVIDENCE, "harden",
             "harden:normalize"),
        step("detect:T1003.001@plan", "detect:T1003.001", "detect", [], DETECT_EVIDENCE, "clear", "clear:undetected"),
        step("sustain:exit@plan/c-35bd83d55324", "sustain:exit", "sustain", [], EXIT_EVIDENCE, "clear", "clear:exit"),
        {"id": "hand-back@plan", "item": None, "kind": "conclude", "claim": None, "title": "hand back", "do": "", "how": None,
         "pass": "", "fail": "", "evidence": [], "ref": None, "scope": {"cut": 0, "entities": [], "environment": "as-agreed"},
         "source": None},
    ]
    body = {"schema": "assess-plan/1", "library": "assess", "version": "0", "steps": steps}
    return {**body, "sha256": contract.sha256(body)}


PLAN = plan()
CHECKS = [s["id"] for s in PLAN["steps"] if s["ref"] is not None]


def by_id(step_id, the_plan=None):
    for s in (the_plan or PLAN)["steps"]:
        if s["id"] == step_id:
            return s
    raise KeyError(step_id)


def record(step_id, result="pass", the_plan=None, **over):
    """A good record of a step of the plan: every expected evidence has a locator, the whole scope was looked at."""
    the_plan = the_plan or PLAN
    s = by_id(step_id, the_plan)
    base = {"schema": "assess-result/1", "step": step_id, "plan_sha256": the_plan["sha256"],
            "item_sha256": s["ref"]["item_sha256"], "result": result, "scope": "whole", "runner": "person:analyst-a",
            "started": "2026-12-07T09:30:00Z", "ended": "2026-12-07T09:45:00Z", "note": "read it",
            "evidence": [{"id": e["id"], "locator": f"loc-{e['id']}", "sha256": ""} for e in s["evidence"]]}
    base.update(over)
    return base


def copy_of(value):
    return copy.deepcopy(value)


def toml_of(data):
    """A record as the TOML a person would write: texts, and one [[evidence]] for each entry."""
    import json

    def one(key, value):
        return f"{key} = {json.dumps(value, ensure_ascii=True)}"
    lines = [one(k, v) for k, v in data.items() if k != "evidence"]
    for entry in data.get("evidence", []):
        lines += ["", "[[evidence]]"] + [one(k, v) for k, v in entry.items()]
    return "\n".join(lines) + "\n"


def write_plan(folder, the_plan=None):
    import json
    from pathlib import Path
    path = Path(folder) / "plan.json"
    path.write_text(json.dumps(the_plan or PLAN), encoding="utf-8")
    return str(path)


def write_records(folder, records, prefix="r"):
    """The paths of the record files written, in the order given (names sort the same way)."""
    from pathlib import Path
    paths = []
    for number, one in enumerate(records):
        path = Path(folder) / f"{prefix}{number:03d}.toml"
        path.write_text(toml_of(one), encoding="utf-8")
        paths.append(str(path))
    return paths
