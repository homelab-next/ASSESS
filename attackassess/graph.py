"""The graph of a plan: nodes (steps and decisions) and the edges between them, laid out in waves.

A wave is the length of the longest chain of edges before a node, counted from 0, decisions counted as nodes. Inside a wave
the order is by phase, then by ID. Edges are indexed by their target once, so laying out is linear in nodes and edges. A
cycle is never laid out: `Cycle` names the rules whose edges are in it.
"""

from .model import PHASES


class Cycle(Exception):
    """The edges form a cycle; the message names the rules of the edges that are left."""

    def __init__(self, rules):
        self.rules = tuple(sorted(rules))
        super().__init__("a cycle among the rules: " + (", ".join(self.rules) or "none named"))


class Graph:
    def __init__(self):
        self._nodes = {}          # id -> phase
        self._into = {}           # target -> {source: (kind, rule, why)}
        self._out = {}            # source -> set of targets
        self._rules = {}          # target -> set of rules of every edge into it

    def add(self, node):
        """A node is a dict with `id` and `phase`. A second node of one ID is the same node."""
        found = node["id"]
        if found not in self._nodes:
            self._nodes[found] = node.get("phase")
            self._into[found] = {}
            self._out[found] = set()
            self._rules[found] = set()

    def has(self, node_id):
        return node_id in self._nodes

    def edge(self, a, b, kind, rule, why):
        """An edge a -> b. One edge for a pair: the first stated stands, and the rule of a later one is still remembered."""
        if a not in self._nodes or b not in self._nodes:
            raise KeyError("an edge between nodes that were not added")
        self._rules[b].add(rule)
        if a not in self._into[b]:
            self._into[b][a] = (kind, rule, why)
            self._out[a].add(b)

    def nodes(self):
        return sorted(self._nodes)

    def edges(self):
        """[{from, to, kind, rule, why}] in order of (from, to)."""
        out = []
        for target in self._into:
            for source, (kind, rule, why) in self._into[target].items():
                out.append({"from": source, "to": target, "kind": kind, "rule": rule, "why": why})
        return sorted(out, key=lambda e: (e["from"], e["to"]))

    def before(self, node_id):
        """The IDs of the nodes with an edge to this one, sorted."""
        return sorted(self._into.get(node_id, ()))

    def after(self, node_id):
        return sorted(self._out.get(node_id, ()))

    def rules_into(self, node_id):
        return sorted(self._rules.get(node_id, ()))

    def roots(self):
        return sorted(n for n, sources in self._into.items() if not sources)

    def sinks(self):
        return sorted(n for n, targets in self._out.items() if not targets)

    def layout(self):
        """[[node IDs of wave 0], [of wave 1], ...]: longest-path layering, each wave by phase then ID. Cycle where there is one."""
        left = {n: len(s) for n, s in self._into.items()}
        wave = {n: 0 for n in self._nodes}
        ready = [n for n, c in left.items() if c == 0]
        done = 0
        while ready:
            node = ready.pop()
            done += 1
            for target in self._out[node]:
                if wave[node] + 1 > wave[target]:
                    wave[target] = wave[node] + 1
                left[target] -= 1
                if left[target] == 0:
                    ready.append(target)
        if done != len(self._nodes):
            stuck = {n for n, c in left.items() if c > 0}
            raise Cycle({rule for n in stuck for source, (_, rule, _) in self._into[n].items() if source in stuck})
        self.wave = wave
        order = {p: i for i, p in enumerate(PHASES)}
        waves = []
        for node in sorted(self._nodes, key=lambda n: (wave[n], order.get(self._nodes[n], len(PHASES)), n)):
            while len(waves) <= wave[node]:
                waves.append([])
            waves[wave[node]].append(node)
        return waves

    def ancestors(self, node_id):
        """Every node that comes before this one, by any chain of edges, as a set."""
        seen, stack = set(), list(self._into.get(node_id, ()))
        while stack:
            found = stack.pop()
            if found not in seen:
                seen.add(found)
                stack.extend(self._into[found])
        return seen
