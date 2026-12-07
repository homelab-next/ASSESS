"""Bounds of the planner (design 1.4): counts, never a clock in the code; one timing test of the worst case with 3x slack."""
import copy
import time
import unittest
from unittest import mock

from attackassess import danger, serve

from .planning import AS_OF, LIBRARY, built, document, encode, seal

CLEAR, HARDEN = document("clear", "phished-workstation"), document("harden", "phished-workstation")


def clear_of(n):
    clear = copy.deepcopy(CLEAR)
    clear["steps"] = [{"id": f"verify-host@device:h{i}", "action": "verify-host", "target": f"device:h{i}",
                       "title": f"Verify {i}", "approver": "incident-lead"} for i in range(n)]
    clear["handover"]["assess"]["claims"] = [{"claim": f"Verify {i}", "target": f"device:h{i}",
                                              "after_step": f"verify-host@device:h{i}"} for i in range(n)]
    clear["handover"]["assess"]["monitor"]["watched"] = [f"user:u{i}" for i in range(n // 10)]
    return seal(clear)


class Counts(unittest.TestCase):
    def work(self, n):
        with mock.patch.object(danger.Screen, "classes", autospec=True, side_effect=danger.Screen.classes) as spy:
            doc = built(clear_of(n), None)
        return spy.call_count, len(doc["steps"]), len(doc["edges"])

    def test_the_screen_is_called_about_twice_as_often_for_twice_the_input(self):
        small, big = self.work(400), self.work(800)
        for a, b in zip(small[:2], big[:2]):
            self.assertLessEqual(b / a, 2.3, (small, big))
            self.assertGreaterEqual(b / a, 1.7, (small, big))
        self.assertLessEqual(big[2] / small[2], 2.3)       # the edges never grow faster (they are fewer where the exits fan out)

    def test_the_edges_grow_with_the_steps_not_with_their_square(self):
        _, s1, e1 = self.work(300)
        _, s2, e2 = self.work(600)
        self.assertLessEqual(e2 / e1, 2.3)
        self.assertLessEqual(e1 / s1, 40)


class Worst(unittest.TestCase):
    def test_the_worst_case_inside_the_caps_is_served_in_under_30_seconds(self):
        mits, techniques = sorted(LIBRARY.index["mitigations"]), sorted(LIBRARY.index["techniques"])[:700]
        clear, harden = copy.deepcopy(CLEAR), copy.deepcopy(HARDEN)
        clear["steps"] = [{"id": f"verify-host@device:h{i}", "action": "verify-host", "target": f"device:h{i}",
                           "title": f"Verify {i}", "approver": "incident-lead"} for i in range(20000)]
        a = clear["handover"]["assess"]
        a["claims"] = [{"claim": f"Verify {i}", "target": f"device:h{i % 5000}", "after_step": f"verify-host@device:h{i}"}
                       for i in range(2000)]
        a["undetected"] = techniques
        a["monitor"]["watched"] = [f"user:u{i}" for i in range(300)]
        a["monitor"]["exit"] = [f"Exit sentence {i}" for i in range(300)]
        harden["measures"] = [{"mitigation": m, "techniques": [], "where": [f"device:{m}-{i}" for i in range(500)]}
                              for m in mits]
        harden["normalize"] = [{"subject": "x", "clear_step": "y", "action": f"act{i}", "target": f"device:t{i}",
                                "owner": "system-owner", "due": "2027-01-01", "clear_lifts": False} for i in range(1200)]
        harden["steps"] = [{"id": f"verify-rollout@{mits[i % 44]}-{i}", "action": "verify-rollout", "subject": mits[i % 44],
                            "approver": "incident-lead"} for i in range(20000)]
        start = time.perf_counter()
        doc, verdict, lines = serve.build(LIBRARY, encode(seal(clear)), encode(seal(harden)), as_of=AS_OF)
        took = time.perf_counter() - start
        self.assertIn(verdict, ("clean", "incomplete"), lines[:3])
        self.assertLess(took, 30)
        self.assertGreater(len(doc["steps"]), 1000)


if __name__ == "__main__":
    unittest.main()
