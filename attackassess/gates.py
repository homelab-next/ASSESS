"""Gates and approvers, computed from the labels and only ever the stricter (design 3.2 A19, 3.4).

No tool, flag, pack or model passes a gate: `read-only` is `none`, and anything else, a word the code does not know included,
is `two-person` with a second person who is not the approver.
"""

from .model import ROLES

FIRST_SECOND, OTHER_SECOND = "incident-lead", "system-owner"


def of(effect, reversible=None, approver=None):
    """(gate, second): `("none", None)` for a read-only effect; else `("two-person", a role that is never the approver)`."""
    if effect == "read-only":
        return "none", None
    return "two-person", (OTHER_SECOND if approver == FIRST_SECOND else FIRST_SECOND)


def approver(value):
    """(role, defaulted): the role itself where it is one, else the incident lead, defaulted."""
    if isinstance(value, str) and value in ROLES:
        return value, False
    return "incident-lead", True
