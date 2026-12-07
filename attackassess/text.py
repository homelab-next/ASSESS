"""Text from anywhere is held to one printable line before anything else is done with it; and the readings of IDs."""

import hashlib
import re
import unicodedata

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/\\-]{0,199}")
_MITIGATION = re.compile(r"M[0-9]{4}")
_TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
_PLACEHOLDER = re.compile(r"\[withheld: [a-z-]+\]")


def one_line(value, cap=300):
    """(one printable line, whether it was cut). A value that is not a text gives ("", False).

    NFKC; every white-space character, a new line included, becomes one space; control and format characters (a
    zero-width space, a right-to-left mark) and lone surrogates are removed; the line is cut at cap, exactly there: a space
    the cut leaves at its end is kept (the linter, written apart from the design alone, reads the cut so).
    """
    if not isinstance(value, str):
        return "", False
    value = unicodedata.normalize("NFKC", value)
    kept = "".join(" " if c.isspace() else c for c in value
                   if c.isspace() or unicodedata.category(c) not in ("Cc", "Cf", "Cs"))
    line = " ".join(kept.split())
    if len(line) <= cap:
        return line, False
    return line[:cap], True


def fold(value):
    """One line of lower case with nothing hidden in it, for matching: spacing, case and invisible characters hide
    nothing."""
    return one_line(value, cap=10 ** 9)[0].casefold()


def shape_text(value):
    """The text as the screen's patterns are matched (design 7): NFKC, lower case, control characters other than tab and
    line feed out, each `[withheld: <class>]` placeholder a space."""
    if not isinstance(value, str):
        return ""
    kept = "".join(c for c in unicodedata.normalize("NFKC", value).lower()
                   if c in "\t\n" or unicodedata.category(c) != "Cc")
    return _PLACEHOLDER.sub(" ", kept)


def safe_id(value):
    """An ID or a target of an input as part of one of ours: itself when it is plainly an ID, else `x-` and the first 16
    hex digits of the SHA-256 of its text, so the same text is always the same and two texts that differ in a hidden
    character are two."""
    text = value if isinstance(value, str) else repr(value)
    if _ID.fullmatch(text):
        return text
    return "x-" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _id(value, shape, letter):
    """The ID a text reads as, after ASCII spaces and tabs at either end are set aside and the letter is put in upper
    case; else None. No other reading exists."""
    if not isinstance(value, str):
        return None
    value = value.strip(" \t")
    if value[:1] == letter.lower():
        value = letter + value[1:]
    return value if shape.fullmatch(value) else None


def mitigation(value):
    """`M1032` for ` m1032\t`; None for anything else."""
    return _id(value, _MITIGATION, "M")


def technique(value):
    """`T1003.001` for `t1003.001 `; None for anything else."""
    return _id(value, _TECHNIQUE, "T")
