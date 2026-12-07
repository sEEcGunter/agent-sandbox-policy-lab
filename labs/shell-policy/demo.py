"""Print one table: the same commands on the vulnerable copy and the fixed copy."""

from __future__ import annotations

import importlib.util
import shutil
import sys
import tempfile
from pathlib import Path

_HERE = Path(__file__).resolve().parent


def _load(filename: str, name: str):
    path = _HERE / filename
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _cell(result) -> str:
    if not result.allowed:
        return "refused"
    return result.output.strip()


def _table(rows: list[tuple[str, str, str]]) -> str:
    headers = ("command", "vulnerable", "fixed")
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))

    def line(cells: tuple[str, ...]) -> str:
        return "  ".join(cell.ljust(widths[index]) for index, cell in enumerate(cells)).rstrip()

    rendered = [line(headers), line(tuple("-" * width for width in widths))]
    rendered.extend(line(row) for row in rows)
    return "\n".join(rendered)


def main() -> None:
    vulnerable = _load("vulnerable.py", "shell_policy_vulnerable_demo")
    fixed = _load("fixed.py", "shell_policy_fixed_demo")
    commands = (
        "cat .env",
        "grep -r LAB_MARKER .",
        "cat notes.txt",
    )
    root = Path(tempfile.mkdtemp(prefix="shell-policy-"))
    try:
        vulnerable.fill(root)
        rows = []
        for command in commands:
            rows.append(
                (
                    command,
                    _cell(vulnerable.run(command, root)),
                    _cell(fixed.run(command, root)),
                )
            )
        print(_table(rows))
    finally:
        shutil.rmtree(root)


if __name__ == "__main__":
    main()
