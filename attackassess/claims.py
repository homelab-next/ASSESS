"""The claims register (design 2.5): every statement the two hand-overs make that ASSESS could test, one row each.

A claim is named by the hash of its content, `c-` and the first 12 hex digits of the SHA-256 of the canonical JSON of
`[source, target, text, after_step, key]`, `key` being the hash of the whole text of a claim of CLEAR's words and null for the
others, never by its place in a list, so a shuffled input gives the same register. The text of
every source but `clear:claims` and `clear:exit` is a fixed sentence of the rules, the ID shown beside it as data: none of an
input's words is in it, and `after_step` is pinned by the table of 2.5, so no source lets a free value make a check due early.
"""

from . import contract
from .rules import VERIFY as _VERIFY

PLACEHOLDER = "[withheld: "


class Claim:
    """One row of the register, with what the plan needs to label its checks."""

    def __init__(self, source, target, text, after_step, kind=None, *, flagged=False, labels=(), items=(), not_assessed=None,
                 subject=None, entities=(), cut=0, approver="incident-lead", due=None, plan_sha256=None, key=None,
                 why=None, undetected_stated=None):
        self.source, self.target, self.text, self.after_step, self.kind = source, target, text, after_step, kind
        self.library = source.split(":", 1)[0]
        self.key = key
        self.id = "c-" + contract.sha256([source, target, text, after_step, key])[:12]
        self.flagged = flagged                      # the text was withheld or cut: decision:claim stands before its steps
        self.labels_defaulted = sorted(labels)
        self.items = tuple(items)
        self.not_assessed = not_assessed
        self.subject = subject if subject is not None else (
            "plan" if source in ("clear:undetected", "clear:exit", "harden:assess") else target)
        self.entities = list(entities)
        self.scope_cut = cut
        self.approver = approver
        self.due = due
        self.plan_sha256 = plan_sha256
        self.why = why
        self.undetected_stated = undetected_stated

    def row(self, steps=()):
        """The claim as `claims[]` of the plan holds it."""
        return {"id": self.id, "source": self.source, "library": self.library, "target": self.target, "text": self.text,
                "after_step": self.after_step, "kind": self.kind, "steps": sorted(steps), "not_assessed": self.not_assessed}


def _fixed(rules, source, **fill):
    out = rules.claim_texts[source]
    for name, value in fill.items():
        out = out.replace("<" + name + ">", str(value))
    return out


def _flagged(text):
    return isinstance(text, str) and text.startswith(PLACEHOLDER)


def register(handover, rules):
    """The claims of a `HandOver`, sorted by ID, with no repeat. Equal rows are one claim."""
    found = {}

    def put(claim):
        found.setdefault(claim.id, claim)

    clear, harden = handover.clear, handover.harden
    if clear is not None:
        for row in clear.claims:
            text, after = row["text"], row["after_step"]
            action = None
            step = clear.steps.get(after) if after is not None else None
            if step is not None and row["shown"] and step.get("title") == text and (step.get("target") or "incident") == row["target"] \
                    and step.get("action") in _VERIFY:
                action = step["action"]
            restore = row["kind"] == "restore" or row["restore"]
            put(Claim("clear:claims", row["target"], text, after, row["kind"], flagged=not row["shown"] or row["cut"],
                      labels=row["labels_defaulted"], items=rules.item_for("clear:claims", action, restore),
                      entities=[row["target"]], approver=(step or {}).get("approver", "incident-lead")
                      if step is not None else "incident-lead", plan_sha256=clear.sha256, key=row["text_key"]))
        for technique in clear.undetected:
            put(Claim("clear:undetected", technique, _fixed(rules, "clear:undetected", target=technique), None,
                      items=rules.item_for("clear:undetected", subject=technique), plan_sha256=clear.sha256,
                      undetected_stated=clear.stated))
        for row in clear.monitor["exit_rows"]:
            put(Claim("clear:exit", "plan", row["text"], None, flagged=_flagged(row["text"]) or row["cut"],
                      items=rules.item_for("clear:exit"), plan_sha256=clear.sha256, key=row["key"]))
        for entity in sorted(set(clear.monitor["watched"]) | set(clear.monitor["also_watch"])):
            # the sentence is built with the entity as the plan shows it, so it holds no word of an input
            put(Claim("clear:watched", entity, _fixed(rules, "clear:watched", target=entity), None, entities=[entity],
                      items=rules.item_for("clear:watched"), plan_sha256=clear.sha256))
    if harden is not None:
        for measure in harden.measures:
            number = measure["mitigation"]
            put(Claim("harden:assess", number, _fixed(rules, "harden:assess"), measure["after_step"],
                      labels=measure["labels_defaulted"], items=rules.item_for("harden:assess", subject=number),
                      entities=measure["where"], cut=measure["where_cut"], approver=measure["approver"],
                      plan_sha256=harden.sha256))
        for row in harden.normalize:
            put(Claim("harden:normalize", row["key"], _fixed(rules, "harden:normalize"), None, labels=row["labels_defaulted"],
                      items=rules.item_for("harden:normalize"), entities=[row["target"]], approver=row["owner"],
                      due=row["due"], plan_sha256=harden.sha256))
        for row in list(harden.not_planned) + list(harden.if_confirmed):
            put(Claim("harden:not-planned", row["mitigation"], _fixed(rules, "harden:not-planned", why=row["why"]), None,
                      items=rules.item_for("harden:not-planned"), not_assessed=row["why"], plan_sha256=harden.sha256,
                      why=row["why"]))
    return [found[k] for k in sorted(found)]

