"""How far an item can be trusted: computed from records that name a hash, never typed (design 9).

skeleton: generated, no procedure, no pass or fail criterion. rejected: a written item fails its checks. drafted: written and
passes its checks; a model's draft that no person has read, and the highest word of this slice. reviewed: the latest review
of this hash passes, by a `person:` who is not the author, AND the caller has authenticated the record: a review is a claim
written in a file and ASSESS cannot tell who wrote it, so by default nothing is reviewed. tested: the check itself was run, by
an authenticated record, on a setup known to be good (it passed) and on one known to be bad (it failed); a check that never
failed on a known-bad setup proves nothing.
"""

import unicodedata

from .model import STATUSES

TIERS = {"skeleton": "none", "rejected": "none", "drafted": "draft", "reviewed": "checked", "tested": "proven"}


def _name(who):
    """A name as far as it tells two apart: its letters and digits, whatever the case or form."""
    return "".join(c for c in unicodedata.normalize("NFKC", str(who)).casefold() if c.isalnum())


def _person(who):
    """The name of a `person:` principal, else None: a model or a bare name is never a person's."""
    who = unicodedata.normalize("NFKC", str(who)).strip()
    kind, _, rest = who.partition(":")
    return _name(rest) if kind.strip().casefold() == "person" and _name(rest) else None


def _reviewed(entries, sha256, author):
    """Whether this hash stands reviewed: read the reviews in order. A pass counts only from a `person:` other than the
    author. A fail by anyone stands until a counting pass by a reviewer who is none of those who failed; a pass that does not
    count, or is by one who failed, changes nothing."""
    own = _name(author) if isinstance(author, str) else ""
    own = _person(author) or own
    passed, failers = False, set()
    for entry in entries:
        if entry.get("sha256") != sha256:
            continue
        who = _person(entry.get("reviewer"))
        if entry.get("verdict") != "pass":
            passed = False
            failers.add(who or "?" + _name(entry.get("reviewer")))
        elif who not in (None, own) and who not in failers:
            passed, failers = True, set()
    return passed


def _tested(entries, sha256):
    """Whether the latest test record of this hash shows the check passing a known-good setup and failing a known-bad one."""
    latest = None
    for entry in entries:
        if entry.get("sha256") == sha256:
            latest = entry
    return latest is not None and latest.get("passed_known_good") is True and latest.get("failed_known_bad") is True


def of(item, platform, records, authenticated=frozenset()):
    """The status word of an item on a platform. `authenticated` is the set of item IDs whose records the caller has
    authenticated; no record is authenticated by what it says, so with none given the highest word is `drafted`."""
    if item.problems:
        return "rejected"
    written = item.written
    if written is None:
        return "skeleton"
    platforms = written.get("platform")
    if str(platform).casefold() not in {str(p).casefold() for p in (platforms if isinstance(platforms, dict) else {})}:
        return "skeleton"
    records = records or {}
    if item.id in authenticated:
        if _reviewed(records.get("review", []), item.sha256, written.get("author")) \
                and _tested(records.get("test", []), item.sha256):
            return "tested"
        if _reviewed(records.get("review", []), item.sha256, written.get("author")):
            return "reviewed"
    return "drafted"


def words_of(item, records, authenticated=frozenset()):
    """{platform in lower case: word} for every platform the item lists."""
    return {p: of(item, p, records, authenticated) for p in item.platforms}


def tier(word):
    return TIERS.get(word, "none") if isinstance(word, str) else "none"


def weakest(words):
    """The weakest word of {scope: word}; an unknown word is weaker than every known one."""
    given = list(words.values())
    if not given:
        return "skeleton"
    return min(given, key=lambda w: STATUSES.index(w) if w in STATUSES else -1)


def of_rules(library, authenticated=frozenset()):
    """The status of the rules folder as a whole: skeleton with none, else drafted; reviewed only where `rules` is
    authenticated and the latest review of the rules hash passes, by a person other than the rules' author."""
    if not library.rules:
        return "skeleton"
    author = library.rules_author
    return "reviewed" if "rules" in authenticated and _reviewed(library.records("rules").get("review", []),
                                                                library.rules_sha256, author) else "drafted"


def ignored(library, authenticated=frozenset()):
    """What `check` reports: a line for every record of a data file that was read and rests on nothing, one line each. A
    record in a data file authenticates nothing; it raises no status unless the caller authenticated that subject."""
    out = []
    for item_id in ("rules",) + library.ids():
        records = library.records(item_id)
        count = sum(len(rows) for kind, rows in records.items() if kind in ("review", "test"))
        if count and item_id not in authenticated:
            out.append(f"records: {item_id}: {count} review or test record(s) ignored: a record in a data file "
                       "authenticates nothing")
    return out
