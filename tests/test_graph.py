"""The graph (design 3.1, 5.2 I03, 1.4): longest-path layering, order in a wave, a cycle named by its rules, linear time."""
import time
import unittest

from attackassess.graph import Cycle, Graph


def node(name, phase="state"):
    return {"id": name, "phase": phase}


def graph_of(nodes, edges):
    g = Graph()
    for n in nodes:
        g.add(n if isinstance(n, dict) else node(n))
    for a, b, *rest in edges:
        g.edge(a, b, "rule", rest[0] if rest else "A16", "A16 why")
    return g


class Layout(unittest.TestCase):
    def test_a_wave_is_the_longest_chain_before_a_node_not_the_shortest(self):
        g = graph_of("abcd", [("a", "b"), ("b", "c"), ("a", "c"), ("a", "d")])
        self.assertEqual(g.layout(), [["a"], ["b", "d"], ["c"]])
        self.assertEqual(g.wave, {"a": 0, "b": 1, "c": 2, "d": 1})

    def test_decisions_are_counted_like_any_node(self):
        g = Graph()
        g.add({"id": "decision:input", "phase": "coordinate"})
        g.add(node("s"))
        g.add({"id": "decision:close", "phase": "coordinate"})
        g.edge("decision:input", "s", "decision", "A01", "A01 x")
        g.edge("s", "decision:close", "rule", "A16", "A16 x")
        self.assertEqual(g.layout(), [["decision:input"], ["s"], ["decision:close"]])

    def test_in_a_wave_the_order_is_phase_then_id(self):
        g = Graph()
        for name, phase in (("z", "state"), ("b", "sustain"), ("a", "sustain"), ("m", "detect"), ("d", "coordinate")):
            g.add(node(name, phase))
        self.assertEqual(g.layout(), [["d", "z", "m", "a", "b"]])

    def test_a_cycle_names_the_rules_of_its_edges(self):
        g = graph_of("abc", [("a", "b", "A17"), ("b", "c", "A16"), ("c", "b", "A18")])
        with self.assertRaises(Cycle) as caught:
            g.layout()
        self.assertEqual(caught.exception.rules, ("A16", "A18"))
        self.assertIn("A16", str(caught.exception))

    def test_ancestors_are_every_node_before_by_any_chain(self):
        g = graph_of("abcd", [("a", "b"), ("b", "c"), ("d", "c")])
        self.assertEqual(g.ancestors("c"), {"a", "b", "d"})
        self.assertEqual(g.ancestors("a"), set())

    def test_one_edge_for_a_pair_but_every_rule_is_remembered(self):
        g = graph_of("ab", [("a", "b", "A17"), ("a", "b", "A18")])
        self.assertEqual(len(g.edges()), 1)
        self.assertEqual(g.rules_into("b"), ["A17", "A18"])

    def test_an_edge_to_a_node_that_is_not_there_is_refused(self):
        with self.assertRaises(KeyError):
            graph_of("a", [("a", "nowhere")])


class Bounds(unittest.TestCase):
    def test_20000_nodes_and_60000_edges_lay_out_within_the_bound(self):
        n = 20000
        g = Graph()
        for i in range(n):
            g.add(node(f"n{i:05d}"))
        for i in range(1, n):
            for back in (1, 2, 3):
                if i - back >= 0:
                    g.edge(f"n{i - back:05d}", f"n{i:05d}", "rule", "A16", "A16 x")
        self.assertGreaterEqual(len(g.edges()), 59990)
        start = time.perf_counter()
        waves = g.layout()
        self.assertLess(time.perf_counter() - start, 10 * 3)
        self.assertEqual(len(waves), n)

    def test_the_work_doubles_when_the_size_doubles(self):
        def count(n):
            g = Graph()
            for i in range(n):
                g.add(node(f"n{i}"))
            for i in range(1, n):
                g.edge(f"n{i - 1}", f"n{i}", "rule", "A16", "A16 x")
            return sum(map(len, g.layout())) + len(g.edges())
        self.assertLessEqual(count(4000) / count(2000), 2.2)


if __name__ == "__main__":
    unittest.main()
