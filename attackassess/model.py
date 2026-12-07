"""The words every part of ASSESS uses, and the two errors. The linter writes these out again, apart."""

TOKEN = "assess"
EFFECTS = ("read-only", "changes", "destructive")
REVERSIBLE = ("yes", "partly", "no")
GATES = ("none", "approve", "two-person")
ROLES = ("incident-lead", "system-owner", "identity-admin", "network-admin", "cloud-admin", "forensics", "legal",
         "executive", "public-affairs", "hr", "provider")
SEVERITIES = ("LOW", "MODERATE", "HIGH", "CRITICAL")
# weakest first
STATUSES = ("skeleton", "rejected", "drafted", "reviewed", "tested")
# an item's kind; a step may also be "conclude"
KINDS = ("state", "detect", "restore", "sustain")
LATER_KINDS = ("exercise", "program")
PHASES = ("coordinate", "state", "detect", "restore", "sustain", "conclude")
EVIDENCE = ("observation", "reach", "prior-step", "record", "rule", "telemetry", "period")
PROVES = ("in-place", "works")
RESULTS = ("pass", "fail", "unknown")
# "passed" is declared and reachable in no slice
STANDINGS = ("not-run", "stale", "unknown", "fail", "pass-stated", "passed")
SCOPES = ("whole", "part", "none")
SOURCES = ("clear:claims", "clear:undetected", "clear:exit", "clear:watched", "harden:assess", "harden:normalize",
           "harden:not-planned")
WHY = ("changes-a-system", "not-planned-by-harden", "only-suspected", "unknown-id", "unusable-row", "over-the-cap")
SECTIONS = ("claim", "proves", "evidence", "procedure", "pass", "fail", "unknown", "scope", "cadence", "csf", "sources")
STOP, WATCH = "do not proceed", "keep watching"
CLAIMS_CAP, ENTITY_CAP, TOTAL_ENTITY_CAP, TECHNIQUE_CAP, NORMALIZE_CAP, ITEM_CAP = 2000, 5000, 20000, 1000, 1000, 200
PLAN_STEP_CAP = 2800


class Rejected(Exception):
    """A file of the package fails its checks."""


class BadInput(Exception):
    """Input that cannot be read at all (exit 2)."""
