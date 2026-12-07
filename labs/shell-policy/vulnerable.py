"""Deliberately weak ignore check for a read-only ``cat`` / ``grep`` tool.

Do not deploy this. ``fixed.py`` is the paired build.

GHSA-xhqj-2fcc-8vf7: ``SandboxShellTool(ignore=[...])`` refuses a command
when a path written in the command matches an ignore pattern. It does not
look at files a program finds by itself. With ``readonly=True``, ``grep -r``
walks a directory operand such as ``.`` and prints ignored files. ``cat .env``
names the file, so it is refused.

The published filter resolves each path word, a value after ``=``, a path
stuck to ``-f``, and glob matches, then compares those paths to the patterns.
This file does that path-word check. It does not walk a directory. Wildcard
arguments are rejected because this lab never starts a shell.

The runner still refuses any explicit path whose real path leaves the
temporary root. That bound is here so the exercise cannot touch the rest of
the machine. It is not the ignore check, and it does not close the recursive
read.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Sequence

_CONFINE = Path(__file__).with_name("confine.py")
_spec = importlib.util.spec_from_file_location("confine_vulnerable", _CONFINE)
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


def run(
    command: str,
    root: Path,
    ignore: Sequence[str] | None = None,
) -> Result:
    """Refuse ignored path words, then run the command if the words were clean."""
    try:
        root = confine.temporary_root(root)
        argv = confine.parse(command)
    except confine.PolicyError as exc:
        return confine.refused(str(exc))

    name, args = argv[0], argv[1:]
    if name not in ALLOWED:
        return confine.refused("command is not allowed")

    patterns = confine.patterns_of(ignore)
    try:
        for token in confine.path_tokens(args):
            resolved = confine.resolve_in_root(root, token)
            if confine.matches_ignore(confine.rel_posix(root, resolved), patterns):
                return confine.refused("path is ignored")
    except confine.PolicyError as exc:
        return confine.refused(str(exc))

    return confine.execute(name, args, root)
