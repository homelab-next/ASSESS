"""Reading the package's data folder: a link is never followed, so a data folder cannot lead the reader outside itself."""

from pathlib import Path

DATA = Path(__file__).resolve().parent / "data"
# the bytes of one file read
FILE_CAP = 2_000_000


def linked(path, root):
    """Whether the path, or any folder between root (excluded) and it, is a link; a path outside root counts as one."""
    try:
        inside = path.relative_to(root)
    except ValueError:
        return True
    current = root
    for part in inside.parts:
        current = current / part
        if current.is_symlink():
            return True
    return False


def regular(path, root):
    """The file's bytes, or None where it is not a plain file or is too large."""
    try:
        if linked(path, root) or not path.is_file() or path.stat().st_size > FILE_CAP:
            return None
        return path.read_bytes()
    except OSError:
        return None


def folder(path, root):
    """The sorted entries of a folder, none where it is a link or no folder."""
    try:
        return [] if linked(path, root) or not path.is_dir() else sorted(path.iterdir())
    except OSError:
        return []
