"""A written item and what is checked about it. A file that fails is `rejected` and is not served."""

import tomllib
from pathlib import Path

FILE_CAP = 100_000
KEYS = ("author", "kind", "subject", "claim", "proves", "effect", "reversible", "evidence", "platform", "unknown",
        "cadence_days", "csf", "source")


def load(path):
    """(the parsed file, None) or (None, why not). A link is not followed."""
    path = Path(path)
    try:
        if path.is_symlink() or not path.is_file():
            return None, "the file is not a plain file"
        if path.stat().st_size > FILE_CAP:
            return None, "the file is too large"
        return tomllib.loads(path.read_bytes().decode("utf-8")), None
    except (ValueError, RecursionError):
        return None, "the file is not valid TOML"
    except OSError:
        return None, "the file cannot be read"


def item_problems(data, item_id, index, denied, screen):
    """What is wrong with a written item, one line each; [] for a sound one."""
    if not isinstance(data, dict):
        return ["the file is not a table"]
    return [f"file: unknown key {str(k)[:40]!r}" for k in sorted(data, key=str) if k not in KEYS]
