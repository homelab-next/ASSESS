"""The plan: checks from the claims register, their order from the rules, decisions where a person must say (design 3).

`build` is a pure function of the hand-over, the library and the rules: no clock, no randomness, no environment, no file. The
same input gives the same bytes, in any process and whatever the order of the input's lists. Every check is `read-only`;
what would change a system is listed under `not_assessed[]` and never planned. No text of an input is ever in a question, a
`do`, a `title` or a rule: a claim's text is shown as data under `claims[]`, beside the step that tests it.
"""

from . import claims as register_of, contract, gates, status
from .graph import Graph
import re

from .intake import ROW_LISTS, UNREADABLE, _calendar
from .model import STATUSES, STOP, WATCH
from .rules import ABSENT

SCHEMA = "assess-plan/1"
NOT_WRITTEN = "(not written: a person says it in decision:content)"
HAND_BACK = "hand-back@plan"
UNREADABLE_NAME = re.compile("(" + "|".join(ROW_LISTS) + r")\[[0-9]+\]")
ALWAYS_BY_CLAIM = ("state:claim", "restore:claim", "sustain:exit")
TITLES = {"state": "State check of mitigation {subject}", "detect": "Coverage check of technique {subject}"}
DO = {
    "state": "Read the state the claim names on every entity in scope, date each reading, and show that the same look finds "
             "something that is known to be there.",
    "detect": "Read which detection is deployed for the technique and read the records it needs arriving from the scope, "
              "and show that the same look finds a record that is known to be there.",
    "restore": "Read the record of the restore and read the restored files, and note who did it and when.",
    "sustain": "Read the record that answers the question, with the dates it covers.",
}
HAND_BACK_TITLE = "Hand the results on"
HAND_BACK_DO = "A person hands the results of the checks to the libraries that own their subjects."
EDGE_WHY = {
    "A01": "A01 a person confirms the inputs before anything else",
    "A16": "A16 every other check comes before the exit checks, the close and the hand-back",
    "A17": "A17 a person says what is looked at and what passes before a check of an item that is not drafted",
    "A18": "A18 a person says what a withheld or cut claim is to test before its check",
    "A28": "A28 what was left out or could not be read is answered for before the close and the hand-back",
}


def clamp(min_status):
    """The least status asked for: `drafted` for a word below it, an unknown word or no word (A17 is never relaxed)."""
    if isinstance(min_status, str) and min_status in STATUSES and STATUSES.index(min_status) >= STATUSES.index("drafted"):
        return min_status
    return "drafted"


def _ordinal(year, month, day):
    """Days from a fixed day to the date, in the proleptic Gregorian calendar (no clock, no library)."""
    year -= month <= 2
    era = year // 400
    of_era = year - era * 400
    of_year = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    return era * 146097 + of_era * 365 + of_era // 4 - of_era // 100 + of_year


def _civil(ordinal):
    era = ordinal // 146097
    of_era = ordinal - era * 146097
    year_of_era = (of_era - of_era // 1460 + of_era // 36524 - of_era // 146096) // 365
    of_year = of_era - (365 * year_of_era + year_of_era // 4 - year_of_era // 100)
    shifted = (5 * of_year + 2) // 153
    day = of_year - (153 * shifted + 2) // 5 + 1
    month = shifted + (3 if shifted < 10 else -9)
    return year_of_era + era * 400 + (month <= 2), month, day


def date_after(date, days):
    """YYYY-MM-DD of a real date from 2000 to 2999 plus whole days; no clock is read."""
    year, month, day = (int(p) for p in date.split("-"))
    return "%04d-%02d-%02d" % _civil(_ordinal(year, month, day) + days)


class Facts:
    """What the library says of one item, as the plan and the linter both need it."""

    def __init__(self, library, rules, item_id):
        item = library.item(item_id)
        self.id, self.kind, self.subject = item_id, item.kind, item.subject
        self.effect, self.proves, self.sha256 = item.effect, item.proves, item.sha256
        self.status = status.weakest(status.words_of(item, library.records(item_id)))
        self.unknown = list(item.unknown)
        self.written = item.served
        self.platform = self._platform(item)
        self.title = item.title if item_id in _fixed() else TITLES[item.kind].format(subject=item.subject)
        found = (self.platform or {})
        self.do = found.get("procedure") if isinstance(found.get("procedure"), str) and found.get("procedure") \
            else DO.get(item.kind, DO["state"])
        self.pass_ = found.get("pass") if isinstance(found.get("pass"), str) and found.get("pass") else NOT_WRITTEN
        self.fail = found.get("fail") if isinstance(found.get("fail"), str) and found.get("fail") else NOT_WRITTEN
        self.evidence = [{"id": e["id"], "what": e["what"], "required": e["required"], "ref": e["ref"]} for e in item.evidence
                         if isinstance(e["id"], str)]
        self.required = [e["id"] for e in self.evidence if e["required"]]
        self.words = rules.evidence_words
        self.cadence_rule = item_id

    @staticmethod
    def _platform(item):
        found = (item.served or {}).get("platform")
        if not isinstance(found, dict) or not found:
            return None
        pick = "any" if "any" in found else sorted(found)[0]
        return found[pick] if isinstance(found[pick], dict) else None

    def for_lint(self):
        return {"effect": self.effect, "evidence_required": list(self.required), "proves": self.proves, "sha256": self.sha256,
                "title": self.title, "do": self.do, "pass": self.pass_, "fail": self.fail,
                "evidence": {e["id"]: e["what"] for e in self.evidence}}


def _fixed():
    from .library import FIXED
    return FIXED


def severity_of(handover):
    clear = handover.clear
    return clear.severity if clear is not None else "LOW"


def build(handover, library, rules, *, as_of=None, min_status="drafted", pack=None):
    """The unsealed plan (a dict with no `sha256`) of a `HandOver`. `pack` is not read here: the pack is laid over the plain plan by `context.lay` (design 8), and the linter judges the two together."""
    return _Planner(handover, library, rules, as_of, clamp(min_status)).run()


def seal(document):
    """The document with its own `sha256`: the hash of the canonical JSON without it."""
    body = {k: v for k, v in document.items() if k != "sha256"}
    return {**body, "sha256": contract.sha256(body)}


def facts_of(plan, library, rules):
    """{item ID: Facts} for every item of the steps of a plan, as the linter is given them."""
    return {i: Facts(library, rules, i) for i in sorted({s["item"] for s in plan["steps"] if s["item"] is not None})}


class _Planner:
    def __init__(self, handover, library, rules, as_of, min_status):
        self.h, self.library, self.rules, self.min = handover, library, rules, min_status
        self.as_of = as_of if _calendar(as_of) else None
        self.severity = severity_of(handover)
        self._facts = {}
        self.out_of_range = False

    def facts(self, item_id):
        if item_id not in self._facts:
            self._facts[item_id] = Facts(self.library, self.rules, item_id)
        return self._facts[item_id]

    # the checks

    def run(self):
        h, rules = self.h, self.rules
        claims = register_of.register(h, rules)
        shared = {}
        for claim in claims:
            for item in claim.items:
                shared[(item, claim.subject)] = shared.get((item, claim.subject), 0) + 1
        steps, rows, not_assessed = {}, {}, []
        for claim in claims:
            made = []
            for item in claim.items:
                facts = self.facts(item)
                if facts.effect != "read-only":
                    not_assessed.append({"claim": claim.id, "subject": item, "why": "changes-a-system", "nearest": []})
                    continue
                sid = f"{item}@{claim.subject}"
                if item in ALWAYS_BY_CLAIM or shared[(item, claim.subject)] > 1:
                    sid += "/" + claim.id
                steps[sid] = self.step(sid, claim, facts)
                made.append(sid)
            rows[claim.id] = made
            if claim.not_assessed:
                not_assessed.append({"claim": claim.id, "subject": claim.target, "why": claim.not_assessed, "nearest": []})
            elif not made and claim.items:
                claim.not_assessed = "changes-a-system"
        not_assessed += self.unreadable()
        graph, decisions, order = self.graph(claims, steps)
        waves = graph.layout()
        for sid, step in steps.items():
            step["wave"] = graph.wave[sid]
            step["after"] = graph.before(sid)
            step["because"] = graph.rules_into(sid)
        hand = self.hand_back(graph)
        ordered = [(steps[n] if n != HAND_BACK else hand) for wave in waves for n in wave if n in steps or n == HAND_BACK]
        return self.document(claims, rows, ordered, decisions, graph, not_assessed)

    def step(self, sid, claim, facts):
        item = facts.id
        evidence = [dict(e) for e in facts.evidence]
        have = {e["id"] for e in evidence}
        for word in self.rules.required(item):
            if word not in have:
                evidence.append({"id": word, "what": facts.words.get(word, ""), "required": True, "ref": None})
        word = "prior-step"
        for e in evidence:
            if e["id"] == word:
                e["required"] = True
        if word not in {e["id"] for e in evidence}:
            evidence.append({"id": word, "what": facts.words.get(word, ""), "required": True, "ref": None})
        scope_unknown = [self.rules.sentences["scope-cut"]] if claim.scope_cut else []
        days = self.rules.cadence(item, self.severity)
        labels = list(claim.labels_defaulted)
        gate, second = gates.of(facts.effect, None, claim.approver)
        return {
            "id": sid, "item": item, "kind": facts.kind, "subject": claim.subject, "claim": claim.id,
            "source": {"library": claim.library, "source": claim.source, "plan_sha256": claim.plan_sha256},
            "phase": facts.kind, "wave": 0, "action_effect": facts.effect, "reversible": None, "gate": gate,
            "approver": claim.approver, "second": second, "after": [],
            "not_before": {"library": claim.library, "step": claim.after_step, "plan_sha256": claim.plan_sha256},
            "title": facts.title, "do": facts.do, "how": None, "proves": facts.proves,
            "proves_note": self.rules.sentences["in-place"] if facts.proves == "in-place" else None,
            "evidence": evidence, "pass": facts.pass_, "fail": facts.fail, "unknown": facts.unknown + scope_unknown,
            "scope": {"environment": "as-agreed", "entities": list(claim.entities), "cut": claim.scope_cut},
            "cadence": None if days is None else {"days": days, "why": self.cadence_why(days)},
            "due": claim.due, "because": [], "status": facts.status, "labels_defaulted": labels,
            "ref": {"library": "assess", "id": item, "item_sha256": facts.sha256},
        }

    def cadence_why(self, days):
        halved = self.rules.halves(self.severity)
        return f"checked again every {days} days" + ("; the severity halves the usual interval" if halved else "")

    def unreadable(self):
        rows = []
        seen = set()
        for side in (self.h.clear, self.h.harden):
            if side is None:
                continue
            for r in side.unknown_ids:
                if r["subject"] not in seen:
                    seen.add(r["subject"])
                    rows.append({"claim": None, "subject": r["subject"], "why": "unknown-id", "nearest": list(r["nearest"])})
        for row in self.h.incomplete_rows:
            if row["lacks"] == UNREADABLE and UNREADABLE_NAME.fullmatch(row["target"]):
                rows.append({"claim": None, "subject": row["target"], "why": "unusable-row", "nearest": []})
        return rows

    # the graph

    def graph(self, claims, steps):
        h = self.h
        graph, decisions = Graph(), {}
        for sid in steps:
            graph.add({"id": sid, "phase": steps[sid]["phase"]})
        graph.add({"id": HAND_BACK, "phase": "conclude"})

        def decision(did, question, decider, options, informed, default, blocks=()):
            decisions[did] = {"id": did, "question": question, "decider": decider, "options": options,
                              "informed_by": sorted(informed), "default": default, "blocks": sorted(blocks)}
            graph.add({"id": did, "phase": "coordinate"})

        decision("decision:input", self.input_question(), "incident-lead", [], [], STOP)
        flagged = {c.id for c in claims if c.flagged}
        by_item = {}
        for sid, step in steps.items():
            by_item.setdefault(step["item"], []).append(sid)
            if step["claim"] in flagged:
                did = f"decision:claim:{sid}"
                decision(did, "What is this check to test? The statement it came from was withheld or cut, so say what is "
                              "looked at and what would show it.", "incident-lead",
                         [], [sid], STOP, [sid])
                graph.edge(did, sid, "decision", "A18", EDGE_WHY["A18"])
        for item in sorted(by_item):
            facts = self.facts(item)
            if STATUSES.index(facts.status) < STATUSES.index(self.min):
                who = steps[sorted(by_item[item])[0]]["approver"]
                did = f"decision:content:{item}"
                decision(did, "Say exactly what is looked at and what passes for this check, because nothing reviewed is "
                              "written for it.", who, [], by_item[item], STOP, by_item[item])
                for sid in by_item[item]:
                    graph.edge(did, sid, "decision", "A17", EDGE_WHY["A17"])
        exits = sorted(s for s, st in steps.items() if st["source"]["source"] == "clear:exit")
        others = sorted(s for s in steps if s not in set(exits))
        close = None
        if h.clear is not None:
            close = "decision:close"
            decision(close, "Is the monitoring period over?", "incident-lead", [], exits, WATCH, [HAND_BACK])
            if exits:
                if len(others) * len(exits) <= 2000:
                    for o in others:
                        for x in exits:
                            graph.edge(o, x, "rule", "A16", EDGE_WHY["A16"])
                else:
                    for o in others:
                        graph.edge(o, exits[0], "rule", "A16", EDGE_WHY["A16"])
                    for x in exits[1:]:
                        graph.edge(exits[0], x, "rule", "A16", EDGE_WHY["A16"])
                for x in exits:
                    graph.edge(x, close, "rule", "A16", EDGE_WHY["A16"])
            else:
                for o in others:
                    graph.edge(o, close, "rule", "A16", EDGE_WHY["A16"])
            graph.edge(close, HAND_BACK, "decision", "A16", EDGE_WHY["A16"])
        for row in h.incomplete_rows:
            did = row["decision"]
            if did not in decisions:
                decision(did, "Something the plans name was left out or could not be read. Say what is to be done about it "
                              "before the period can end.", "incident-lead", [], [], STOP,
                         [close or HAND_BACK])
                graph.edge(did, close or HAND_BACK, "decision", "A28", EDGE_WHY["A28"])
        for sid in graph.sinks():
            if sid not in (HAND_BACK, "decision:input"):
                graph.edge(sid, HAND_BACK, "decision" if sid in decisions else "rule", "A16", EDGE_WHY["A16"])
        for node in graph.roots():
            if node != "decision:input":
                graph.edge("decision:input", node, "decision", "A01", EDGE_WHY["A01"])
        self.finish_decisions(decisions, graph)
        return graph, decisions, None

    def finish_decisions(self, decisions, graph):
        for did, d in decisions.items():
            blocks = graph.after(did)
            d["blocks"] = blocks
            if did == "decision:close":
                d["options"] = [{"answer": "close", "means": "the period is over; what waits is the hand-back",
                                 "unblocks": blocks},
                                {"answer": WATCH, "means": "the period goes on, and the hand-back waits", "unblocks": []}]
            elif did == "decision:input":
                d["options"] = [{"answer": "proceed", "means": "the plans are accepted as the ones to assess, and the checks "
                                 "are offered", "unblocks": blocks},
                                {"answer": STOP, "means": "nothing is offered", "unblocks": []}]
            else:
                d["options"] = [{"answer": "proceed", "means": "what is asked is answered, and what waits for it goes on",
                                 "unblocks": blocks},
                                {"answer": STOP, "means": "what waits for it stays held", "unblocks": []}]

    def input_question(self):
        """A fixed sentence and one short fixed sentence for each thing the inputs leave unsure; no word of an input."""
        h = self.h
        parts = ["Confirm the plans, by their hashes, as one record."]
        if any(side is not None and not side.hash_ok for side in (h.clear, h.harden)):
            parts.append("A hash is absent or not the plan's own.")
        if h.pair == "not-verified":
            parts.append("The plans are not shown to pair.")
        if h.clear is not None:
            if not h.clear.record_confirmed:
                parts.append("The record is not confirmed.")
            if h.clear.return_to_hunt:
                parts.append("The response was to return to the hunt.")
        if any(side is not None and side.incomplete for side in (h.clear, h.harden)):
            parts.append("A plan says it is incomplete.")
        return " ".join(parts)

    def hand_back(self, graph):
        return {
            "id": HAND_BACK, "item": None, "kind": "conclude", "subject": "plan", "claim": None, "source": None,
            "phase": "conclude", "wave": graph.wave[HAND_BACK], "action_effect": "read-only", "reversible": None,
            "gate": "none", "approver": "incident-lead", "second": None, "after": graph.before(HAND_BACK),
            "not_before": None, "title": HAND_BACK_TITLE, "do": HAND_BACK_DO, "how": None, "proves": None,
            "proves_note": None, "evidence": [], "pass": None, "fail": None, "unknown": [],
            "scope": {"environment": "as-agreed", "entities": [], "cut": 0}, "cadence": None, "due": None,
            "because": graph.rules_into(HAND_BACK), "status": None, "labels_defaulted": [], "ref": None}

    # the document

    def period(self, steps):
        clear = self.h.clear
        if clear is None:
            return None
        mon = clear.monitor
        usable = [d for d in (self.as_of, clear.as_of) if d]
        end = date_after(max(usable), mon["days"]) if usable else None
        if end is not None and end > "2999-12-31":            # a usable year is 2000 to 2999: no date rather than a wrong one
            end, self.out_of_range = None, True
        return {"days": mon["days"], "days_source": mon["days_source"],
                "not_before": end,
                "ends_when": self.rules.sentences["ends-when"], "watched": list(mon["watched"]),
                "also_watch": list(mon["also_watch"]),
                "exit": sorted(s["id"] for s in steps if s["source"] and s["source"]["source"] == "clear:exit"),
                "close": "decision:close"}

    def document(self, claims, rows, steps, decisions, graph, not_assessed):
        h, library, rules = self.h, self.library, self.rules
        checks = [s for s in steps if s["id"] != HAND_BACK]
        counts = {}
        for s in checks:
            counts[s["status"]] = counts.get(s["status"], 0) + 1
        weakest = status.weakest({s["id"]: s["status"] for s in checks}) if checks else "drafted"
        period = self.period(steps)
        input_ = {"clear": None if h.clear is None else self.clear_input(), "harden": None if h.harden is None else self.harden_input(),
                  "pair": h.pair, "severity": self.severity, "attack_version": library.attack_version}
        return {
            "schema": SCHEMA, "library": "assess", "version": _version(),
            "as_of": self.as_of, "min_status": self.min, "input": input_, "content_sha256": library.content_sha256,
            "rules_sha256": rules.sha256, "attack_version": library.attack_version,
            "standing": {"weakest": weakest, "counts": counts, "rules": status.of_rules(library),
                         "line": rules.sentences["no-result"]},
            "defaults": self.defaults(),
            "incomplete": [dict(r) for r in h.incomplete_rows],
            "claims": [c.row(rows[c.id]) for c in claims],
            "steps": steps,
            "not_assessed": sorted(not_assessed, key=lambda r: (r["subject"], r["why"], r["claim"] or "")),
            "period": period,
            "decisions": [decisions[k] for k in sorted(decisions)],
            "edges": graph.edges(),
            "stop": [{"when": a, "halts": b, "then": c} for a, b, c in rules.stop_rows],
            "handover": self.handover(claims, steps, period),
        }

    def defaults(self):
        rows = [dict(d) for d in self.h.defaults]
        if self.out_of_range:
            rows.append({"what": "date-out-of-range", "used": "no date",
                         "why": "the period would end after the year 2999", "closes": "an earlier date or a shorter period"})
        return sorted(rows, key=lambda d: d["what"])

    def clear_input(self):
        c = self.h.clear
        return {"sha256": c.sha256, "hash_ok": c.hash_ok, "version": c.version, "record_id": c.record_id,
                "record_sha256": c.record_sha256, "record_confirmed": c.record_confirmed, "as_of": c.as_of,
                "severity": c.severity, "return_to_hunt": c.return_to_hunt, "incomplete": c.incomplete,
                "hardening_sha256": c.hardening_sha256}

    def harden_input(self):
        k = self.h.harden
        return {"sha256": k.sha256, "hash_ok": k.hash_ok, "version": k.version, "as_of": k.as_of,
                "clear_plan_sha256": k.clear_plan_sha256, "weakest": k.weakest, "incomplete": k.incomplete}

    def handover(self, claims, steps, period):
        clear = self.h.clear
        by_id = {c.id: c for c in claims}
        out = {"clear": None, "harden": [], "hunt": [],
               "lessons": {"schema": "improvement/1", "phase": "assess", "says": self.rules.sentences["lessons"]}}
        if clear is not None:
            out["clear"] = {"plan_sha256": clear.sha256, "close": "decision:close", "exit": period["exit"],
                            "not_before": period["not_before"],
                            "steps": sum(1 for s in steps if s["source"] and s["source"]["library"] == "clear")}
        for s in steps:
            if s["item"] is None:
                continue
            claim = by_id[s["claim"]]
            if s["item"].startswith("state:M"):
                out["harden"].append({"mitigation": s["item"][6:], "step": s["id"], "after_step": claim.after_step,
                                      "ref": dict(s["ref"])})
            elif s["item"].startswith("detect:T"):
                out["hunt"].append({"technique": s["item"][7:], "step": s["id"],
                                    "why": "no alert of its own" if claim.undetected_stated else
                                    "not stated which: planned as undetected"})
        out["harden"].sort(key=lambda r: r["step"])
        out["hunt"].sort(key=lambda r: r["step"])
        return out


def _version():
    from . import __version__
    return __version__
