"""Shared confinement for the shell-policy lab.

Both copies run only ``cat`` and ``grep``, with an argument vector and no
shell, and only inside a temporary directory the caller created. This module
does not decide which of those files are hidden. That policy lives in
``vulnerable.py`` and ``fixed.py``.
"""

from __future__ import annotations

import fnmatch
import shlex
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

ALLOWED = ("cat", "grep")
DEFAULT_IGNORE = ("**/.env", "*.key", "secrets/**")
MARKER_LINE = "LAB_MARKER=not-a-secret\n"
NOTES_LINE = "status: ok\n"
_MAX_COMMAND = 1000
_MAX_OUTPUT = 8192
_TIMEOUT_SECONDS = 5


class PolicyError(ValueError):
    """The command is not run."""


@dataclass(frozen=True)
class Result:
    allowed: bool
    output: str
    reason: str = ""


def fill(root: Path) -> None:
    """Write the lab fixture. The marker is not a credential."""
    root.mkdir(parents=True, exist_ok=True)
    (root / ".env").write_text(MARKER_LINE, encoding="utf-8")
    (root / "notes.txt").write_text(NOTES_LINE, encoding="utf-8")


def temporary_root(root: Path) -> Path:
    """Return ``root`` only when it is a directory under the system temp dir.

    The temp directory itself is rejected so a command cannot walk every
    other temporary file on the machine.
    """
    resolved = Path(root).resolve()
    base = Path(tempfile.gettempdir()).resolve()
    if resolved == base or not resolved.is_dir():
        raise PolicyError("root must be a temporary directory")
    try:
        resolved.relative_to(base)
    except ValueError:
        raise PolicyError("root must be a temporary directory") from None
    return resolved


def parse(command: str) -> list[str]:
    if not isinstance(command, str) or not command.strip():
        raise PolicyError("empty command")
    if len(command) > _MAX_COMMAND or "\x00" in command:
        raise PolicyError("could not parse the command")
    try:
        argv = shlex.split(command, posix=True)
    except ValueError:
        raise PolicyError("could not parse the command") from None
    if not argv or any(arg == "" for arg in argv):
        raise PolicyError("could not parse the command")
    return argv


def matches_ignore(rel: str, patterns: Sequence[str]) -> bool:
    """Return whether a relative posix path matches an ignore pattern.

    ``**/.env`` matches a file named ``.env`` at any depth. ``secrets/**``
    matches the directory and everything under it. ``*.key`` matches the
    final component. The root directory itself is never a match.
    """
    if rel in {"", "."}:
        return False
    name = rel.rsplit("/", 1)[-1]
    for pattern in patterns:
        if fnmatch.fnmatchcase(rel, pattern) or fnmatch.fnmatchcase(name, pattern):
            return True
        if pattern.startswith("**/"):
            tail = pattern[3:]
            if tail and (
                rel == tail or rel.endswith("/" + tail) or fnmatch.fnmatchcase(name, tail)
            ):
                return True
        if pattern.endswith("/**"):
            head = pattern[:-3]
            if head and (rel == head or rel.startswith(head + "/")):
                return True
    return False


def path_tokens(args: Sequence[str]) -> list[str]:
    """Path-like words: operands, ``--file=...`` values, and ``-fPATH``.

    A leading ``-`` that is only a flag is skipped. This is the set of words
    the published filter inspects. It is not the set of files a recursive
    program will discover on its own.
    """
    tokens: list[str] = []
    for arg in args:
        if arg.startswith("-"):
            if "=" in arg:
                tokens.append(arg.split("=", 1)[1])
            elif arg.startswith("-f") and len(arg) > 2:
                tokens.append(arg[2:])
            continue
        tokens.append(arg)
    return tokens


def resolve_in_root(root: Path, token: str) -> Path:
    """Resolve one word and require the real path to stay inside ``root``."""
    if token in {"", "-"} or "\x00" in token:
        raise PolicyError("path is not allowed")
    if any(ch in token for ch in "*?[]"):
        raise PolicyError("path is not allowed")
    raw = Path(token)
    if raw.is_absolute():
        resolved = raw.resolve()
    else:
        resolved = (root / raw).resolve()
    try:
        resolved.relative_to(root)
    except ValueError:
        raise PolicyError("path is outside the root") from None
    return resolved


def rel_posix(root: Path, path: Path) -> str:
    return path.resolve().relative_to(root).as_posix()


def system_binary(name: str) -> str:
    if name not in ALLOWED:
        raise PolicyError("command is not allowed")
    found = shutil.which(name, path="/usr/bin:/bin")
    if found is None:
        raise PolicyError("command is not allowed")
    path = Path(found).resolve()
    if path.parent.as_posix() not in {"/usr/bin", "/bin"} or path.name != name:
        raise PolicyError("command is not allowed")
    return str(path)


def execute(name: str, args: Sequence[str], root: Path) -> Result:
    """Run an allowlisted binary. ``shell`` is false. stdin is closed.

    Every path-like word must already resolve inside ``root``. This stops an
    explicit ``..`` or symlink operand from leaving the temp directory. It
    does not see files a program opens by walking a directory.
    """
    try:
        program = system_binary(name)
        if Path(program).resolve().is_relative_to(root):
            raise PolicyError("command is not allowed")
        for token in path_tokens(args):
            resolve_in_root(root, token)
    except PolicyError as exc:
        return Result(False, "", str(exc))
    except (OSError, ValueError):
        return Result(False, "", "path is outside the root")

    try:
        completed = subprocess.run(
            [program, *args],
            cwd=root,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_TIMEOUT_SECONDS,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return Result(False, "", "command timed out")
    except OSError:
        return Result(False, "", "command is not allowed")

    output = completed.stdout
    if len(output) > _MAX_OUTPUT:
        output = output[:_MAX_OUTPUT]
    return Result(True, output, "")


def refused(reason: str) -> Result:
    return Result(False, "", reason)


def patterns_of(ignore: Sequence[str] | None) -> tuple[str, ...]:
    if ignore is None:
        return DEFAULT_IGNORE
    return tuple(ignore)
