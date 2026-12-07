"""Read-only ``cat`` / ``grep`` that checks the files a command would open.

Paired with ``vulnerable.py``. This is a small local design for the hole in
GHSA-xhqj-2fcc-8vf7, not a copy of the upstream patch.

Two checks, both required:

1. Refuse recursive and other path-expanding options (``-r``, ``-R``,
   ``--recursive``, ``--dereference-recursive``, ``-d`` / ``--directories``,
   and the same letters bundled into a short cluster such as ``-rn``).
   A directory walk would open whatever names exist on disk, including names
   the command never wrote down.
2. Parse an argument vector (no shell). Resolve every file the command would
   open with ``realpath``, reject ``..``, reject anything outside the
   temporary root, and reject a path that matches the ignore list. ``-f`` and
   ``--file`` count, because those options open a file too.

``cat notes.txt`` still runs. ``cat .env`` and ``grep -r`` do not.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Sequence

_CONFINE = Path(__file__).with_name("confine.py")
_spec = importlib.util.spec_from_file_location("confine_fixed", _CONFINE)
if _spec is None or _spec.loader is None:
    raise ImportError(_CONFINE)
confine = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = confine
_spec.loader.exec_module(confine)

ALLOWED = confine.ALLOWED
DEFAULT_IGNORE = confine.DEFAULT_IGNORE
MARKER_LINE = confine.MARKER_LINE
NOTES_LINE = confine.NOTES_LINE
Result = confine.Result
fill = confine.fill


def is_expanding(arg: str) -> bool:
    """True for options that open more than the named file operands."""
    if arg in {"-r", "-R", "-d"}:
        return True
    if arg.startswith("--") and (
        "recursive" in arg or arg.startswith("--directories")
    ):
        return True
    if arg.startswith("-") and not arg.startswith("--"):
        flags = arg[1:]
        if flags and all(ch.isalpha() for ch in flags):
            return any(ch in flags for ch in "rRd")
    return False


def _reject_dotdot(token: str) -> None:
    if ".." in Path(token).parts:
        raise confine.PolicyError("path is outside the root")


def _files(name: str, args: Sequence[str], root: Path) -> list[Path]:
    """Files this command would open, not the grep pattern and not stdin."""
    if name == "cat":
        operands = []
        for arg in args:
            if arg.startswith("-"):
                raise confine.PolicyError("command is not allowed")
            operands.append(arg)
    elif name == "grep":
        operands = _grep_operands(args)
    else:
        raise confine.PolicyError("command is not allowed")

    if not operands:
        raise confine.PolicyError("no file operand")

    opened: list[Path] = []
    for token in operands:
        _reject_dotdot(token)
        resolved = confine.resolve_in_root(root, token)
        if not resolved.is_file():
            raise confine.PolicyError("path is not a file")
        opened.append(resolved)
    return opened


def _grep_operands(args: Sequence[str]) -> list[str]:
    """Return every file grep would open. The search pattern is not one of them."""
    from_flags: list[str] = []
    positionals: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg.startswith("-"):
            if is_expanding(arg):
                raise confine.PolicyError("recursive or path-expanding option")
            if arg in {"-f", "--file"}:
                if i + 1 >= len(args):
                    raise confine.PolicyError("no file operand")
                from_flags.append(args[i + 1])
                i += 2
                continue
            if arg.startswith("--file="):
                from_flags.append(arg.split("=", 1)[1])
                i += 1
                continue
            if arg.startswith("-f") and len(arg) > 2:
                from_flags.append(arg[2:])
                i += 1
                continue
            raise confine.PolicyError("command is not allowed")
        positionals.append(arg)
        i += 1

    if from_flags:
        # Patterns come from the ``-f`` file. Every positional word is searched.
        opened = from_flags + positionals
    elif len(positionals) >= 2:
        opened = positionals[1:]
    else:
        opened = []
    if not opened:
        raise confine.PolicyError("no file operand")
    return opened


def run(
    command: str,
    root: Path,
    ignore: Sequence[str] | None = None,
) -> Result:
    """Allow a command only when every file it would open is inside and not ignored."""
    try:
        root = confine.temporary_root(root)
        argv = confine.parse(command)
    except confine.PolicyError as exc:
        return confine.refused(str(exc))

    name, args = argv[0], argv[1:]
    if name not in ALLOWED:
        return confine.refused("command is not allowed")
    if name == "grep" and any(is_expanding(arg) for arg in args):
        return confine.refused("recursive or path-expanding option")

    patterns = confine.patterns_of(ignore)
    try:
        opened = _files(name, args, root)
    except confine.PolicyError as exc:
        return confine.refused(str(exc))

    for path in opened:
        if confine.matches_ignore(confine.rel_posix(root, path), patterns):
            return confine.refused("path is ignored")
    return confine.execute(name, args, root)
