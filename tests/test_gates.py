"""Gates and approvers (design 3.2 A19, 3.4): only ever the stricter."""
import unittest

from attackassess import gates
from attackassess.model import ROLES


class Gates(unittest.TestCase):
    def test_read_only_is_none_with_no_second(self):
        self.assertEqual(gates.of("read-only", None), ("none", None))
        self.assertEqual(gates.of("read-only", "yes"), ("none", None))

    def test_anything_else_is_two_person_with_the_incident_lead_as_second(self):
        for effect in ("changes", "destructive", "wipes", "", None, 5, "READ-ONLY"):
            self.assertEqual(gates.of(effect, "partly"), ("two-person", "incident-lead"), effect)

    def test_the_second_is_never_the_approver(self):
        self.assertNotEqual(gates.of("changes", "yes", "incident-lead")[1], "incident-lead")
        self.assertEqual(gates.of("changes", "yes", "forensics"), ("two-person", "incident-lead"))
        for role in ROLES:
            self.assertNotEqual(gates.of("destructive", "no", role)[1], role)

    def test_an_approver_that_is_a_role_is_kept(self):
        for role in ROLES:
            self.assertEqual(gates.approver(role), (role, False))

    def test_an_approver_that_is_no_role_is_the_incident_lead_and_defaulted(self):
        for value in ("wizard", "", None, 5, ["system-owner"], "System-Owner", " legal"):
            self.assertEqual(gates.approver(value), ("incident-lead", True), value)


if __name__ == "__main__":
    unittest.main()
