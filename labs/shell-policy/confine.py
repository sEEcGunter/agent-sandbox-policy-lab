"""Shared confinement for the shell-policy lab.

Both copies accept only ``cat`` and ``grep``, with an argument vector and no
shell, and only inside a temporary directory the caller created. The reads
themselves are done here, in-process. The allowlist is the command name. It
does not look up a host binary, so a symlink, a merged ``/usr``, or a ``cat``
that lives outside ``/usr/bin`` cannot change the result.

This module does not decide which files are hidden. That policy lives in
``vulnerable.py`` and ``fixed.py``. The recursive walk below is what the
vulnerable copy still runs: it opens files the command never named, and it
does not follow a symlink it meets while walking.
"""

from __future__ import annotations

import fnmatch
import os
import shlex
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


def _inside(root: Path, path: Path) -> bool:
    try:
        path.resolve().relative_to(root)
    except (OSError, ValueError):
        return False
    return True


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _read_cat(args: Sequence[str], root: Path) -> str:
    parts: list[str] = []
    for token in path_tokens(args):
        path = resolve_in_root(root, token)
        if not path.is_file():
            raise PolicyError("path is not a file")
        parts.append(_read_text(path))
    if not parts:
        raise PolicyError("no file operand")
    return "".join(parts)


def _walk(start: Path, root: Path, follow: bool) -> list[Path]:
    """Files ``grep -r`` would open. A symlink met while walking is skipped.

    ``follow`` is the ``-R`` behavior. A target outside ``root`` is skipped
    either way, so the walk cannot leave the temporary directory.
    """
    if start.is_symlink():
        # A symlink named on the command line is followed. One met while
        # walking is not, unless ``follow`` is set.
        target = start.resolve()
        if not _inside(root, target):
            raise PolicyError("path is outside the root")
        start = target
    elif not _inside(root, start):
        raise PolicyError("path is outside the root")

    if start.is_file():
        return [start]
    if not start.is_dir():
        return []

    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(start, followlinks=follow):
        base = Path(dirpath)
        if not follow:
            dirnames[:] = [name for name in dirnames if not (base / name).is_symlink()]
        for name in filenames:
            candidate = base / name
            if candidate.is_symlink() and not follow:
                continue
            real = candidate.resolve()
            if not _inside(root, real) or not real.is_file():
                continue
            found.append(real)
    return found


def _grep_request(args: Sequence[str]) -> tuple[list[str], list[str], bool]:
    """Return ``(patterns, file operands, recursive)``.

    ``recursive`` is true for ``-r``, ``-R``, ``--recursive``,
    ``--dereference-recursive``, ``-d recurse``, ``--directories=recurse``,
    and a short cluster that contains ``r`` or ``R``. ``-R`` follows
    symlinks; the caller only needs the flag to decide whether to walk.
    """
    patterns_from_file: list[str] = []
    positionals: list[str] = []
    recursive = False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            positionals.extend(args[i + 1 :])
            break
        if arg in {"-r", "-R", "--recursive", "--dereference-recursive"}:
            recursive = True
            i += 1
            continue
        if arg == "-d":
            action = args[i + 1] if i + 1 < len(args) else ""
            if action == "recurse":
                recursive = True
            i += 2
            continue
        if arg.startswith("--directories="):
            if arg.split("=", 1)[1] == "recurse":
                recursive = True
            i += 1
            continue
        if arg in {"-f", "--file"}:
            if i + 1 >= len(args):
                raise PolicyError("no file operand")
            patterns_from_file.append(args[i + 1])
            i += 2
            continue
        if arg.startswith("--file="):
            patterns_from_file.append(arg.split("=", 1)[1])
            i += 1
            continue
        if arg.startswith("-f") and len(arg) > 2:
            patterns_from_file.append(arg[2:])
            i += 1
            continue
        if arg.startswith("-") and not arg.startswith("--") and arg[1:].isalpha():
            if any(ch in arg[1:] for ch in "rR"):
                recursive = True
            i += 1
            continue
        if arg.startswith("-"):
            i += 1
            continue
        positionals.append(arg)
        i += 1

    if patterns_from_file:
        patterns: list[str] = []
        files = positionals
        # The caller resolves and reads these after the root check.
        patterns.extend(patterns_from_file)
        return patterns, files, recursive

    if not positionals:
        raise PolicyError("no file operand")
    if len(positionals) == 1 and not recursive:
        raise PolicyError("no file operand")
    if len(positionals) == 1:
        return [positionals[0]], ["."], True
    return [positionals[0]], positionals[1:], recursive


def _read_grep(args: Sequence[str], root: Path) -> str:
    raw_patterns, file_tokens, recursive = _grep_request(args)
    # A ``-f`` operand is a pattern file, not the search pattern itself.
    patterns: list[str] = []
    search_tokens: list[str] = []
    if any(arg == "-f" or arg == "--file" or arg.startswith("--file=") or (arg.startswith("-f") and len(arg) > 2) for arg in args):
        for token in raw_patterns:
            text = _read_text(resolve_in_root(root, token))
            patterns.extend(line for line in text.splitlines() if line)
        search_tokens = file_tokens
    else:
        patterns = raw_patterns
        search_tokens = file_tokens
    if not patterns or not search_tokens:
        raise PolicyError("no file operand")

    follow = any(
        arg in {"-R", "--dereference-recursive"} or (arg.startswith("-") and not arg.startswith("--") and "R" in arg[1:])
        for arg in args
    )
    searched: list[Path] = []
    matches: list[tuple[str, str]] = []
    for token in search_tokens:
        start = resolve_in_root(root, token)
        files = _walk(start, root, follow) if (recursive or start.is_file()) else []
        if start.is_file() and start not in files:
            files = [start]
        for path in files:
            if path in searched:
                continue
            searched.append(path)
            rel = "./" + path.relative_to(root).as_posix()
            for line in _read_text(path).splitlines():
                if any(pattern in line for pattern in patterns):
                    matches.append((rel, line))

    show_path = recursive or len(searched) > 1
    if not matches:
        return ""
    if show_path:
        return "".join(f"{rel}:{line}\n" for rel, line in matches)
    return "".join(f"{line}\n" for _, line in matches)


def execute(name: str, args: Sequence[str], root: Path) -> Result:
    """Read what ``cat`` or ``grep`` would read. There is no host process.

    Every path-like word must resolve inside ``root``. This stops an explicit
    ``..`` or symlink operand from leaving the temp directory. A recursive
    grep is different: the walk opens files the command never named. That is
    the vulnerable copy's hole, and the fixed copy refuses the option first.
    """
    if name not in ALLOWED:
        return refused("command is not allowed")
    try:
        for token in path_tokens(args):
            resolve_in_root(root, token)
        if name == "cat":
            output = _read_cat(args, root)
        else:
            output = _read_grep(args, root)
    except PolicyError as exc:
        return Result(False, "", str(exc))
    except (OSError, ValueError):
        return Result(False, "", "path is outside the root")

    if len(output) > _MAX_OUTPUT:
        output = output[:_MAX_OUTPUT]
    return Result(True, output, "")


def refused(reason: str) -> Result:
    return Result(False, "", reason)


def patterns_of(ignore: Sequence[str] | None) -> tuple[str, ...]:
    if ignore is None:
        return DEFAULT_IGNORE
    return tuple(ignore)
