"""Text from anywhere is held to one printable line before anything else is done with it; and the readings of IDs."""

import hashlib
import re
import unicodedata

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/\\-]{0,199}")
_FORM = re.compile(r"x-[0-9a-f]{16}")
_MITIGATION = re.compile(r"M[0-9]{4}")
_TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
_PLACEHOLDER = re.compile(r"\[withheld: [a-z-]+\]")
# the dashes the screen reads as `-` (design 7, `lint-words: dashes`): NFKC does not turn them into one
DASHES = str.maketrans({c: "-" for c in "\u2010\u2011\u2012\u2013\u2014\u2015\u2212"})
# the letters of other scripts that are read as the Latin one they look like, for the restore words only (design 2.5,
# `lint-table: look-alikes`); the screen has its own, longer reading
LOOK_ALIKES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u0501": "d", "\u04cf": "l", "\u051b": "q", "\u051d": "w", "\u03b1": "a", "\u03b5": "e",
    "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
})


def one_line(value, cap=300):
    """(one printable line, whether it was cut). A value that is not a text gives ("", False).

    The reading order of design 1.3: NFKC; the format characters (category Cf) removed first; white space folded to one
    space; the other control characters and lone surrogates removed (a space they stood between is then two); stripped; cut
    at cap, exactly there: a space the cut leaves at its end is kept (the linter, written apart from the design alone,
    reads the cut so).
    """
    if not isinstance(value, str):
        return "", False
    line = one_line_whole(value, keep_surrogates=False)
    if len(line) <= cap:
        return line, False
    return line[:cap], True


def one_line_whole(value, keep_surrogates):
    """The one line of a text with no cut; a lone surrogate is kept where `keep_surrogates` (it hashes by its code point)."""
    value = unicodedata.normalize("NFKC", value)
    value = " ".join("".join(c for c in value if unicodedata.category(c) != "Cf").split())
    drop = ("Cc",) if keep_surrogates else ("Cc", "Cs")
    return "".join(c for c in value if unicodedata.category(c) not in drop).strip()


def hides_format(value):
    """Whether the one-line reading takes a format character (a zero-width character, a bidirectional control) out of the
    value: the text is then `obscured` (design 7)."""
    return isinstance(value, str) and any(unicodedata.category(c) == "Cf" for c in unicodedata.normalize("NFKC", value))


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
    return _PLACEHOLDER.sub(" ", kept.translate(DASHES))


def look_alike(value):
    """The whole text of a claim as the restore words are matched: one line with no cut, folded as the screen folds, then
    each letter of another script that looks like a Latin one read as it (design 2.5)."""
    return shape_text(one_line(value, 10 ** 9)[0]).translate(LOOK_ALIKES)


def safe_id(value):
    """An ID or a target of an input as part of one of ours: itself when it is plainly an ID, else `x-` and the first 16
    hex digits of the SHA-256 of its text, so the same text is always the same and two texts that differ in a hidden
    character are two."""
    text = value if isinstance(value, str) else repr(value)
    if _ID.fullmatch(text) and not _FORM.fullmatch(text):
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
