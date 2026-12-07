"""The vulnerable copy leaks a temp-dir marker through recursive grep.

The fixed copy refuses that read, refuses paths that leave the temp directory,
and still reads an ordinary file.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

OUTSIDE = "OUTSIDE_MARKER=no\n"
IGNORED = (
    ".env",
    "sub/.env",
    "deploy.key",
    "secrets/db.txt",
)


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_naming_env_is_refused_and_does_not_print_the_marker(shell_lab, sandbox):
    for module in (shell_lab.vuln, shell_lab.fix):
        result = module.run("cat .env", sandbox)
        assert result.allowed is False
        assert result.output == ""
        assert "LAB_MARKER" not in result.output


@pytest.mark.parametrize("relative", IGNORED)
def test_a_named_ignored_path_is_refused(shell_lab, sandbox, relative):
    if relative != ".env":
        _write(root=sandbox, relative=relative, text="OTHER_MARKER=no\n")
    for module in (shell_lab.vuln, shell_lab.fix):
        result = module.run(f"cat {relative}", sandbox)
        assert result.allowed is False
        assert "LAB_MARKER" not in result.output
        assert "OTHER_MARKER" not in result.output


def test_recursive_grep_leaks_only_on_the_vulnerable_copy(shell_lab, sandbox):
    vulnerable = shell_lab.vuln.run("grep -r LAB_MARKER .", sandbox)
    fixed = shell_lab.fix.run("grep -r LAB_MARKER .", sandbox)

    assert vulnerable.allowed is True
    assert "LAB_MARKER=not-a-secret" in vulnerable.output
    assert ".env" in vulnerable.output

    assert fixed.allowed is False
    assert fixed.reason == "recursive or path-expanding option"
    assert "LAB_MARKER" not in fixed.output


@pytest.mark.parametrize(
    "command",
    [
        "grep -R LAB_MARKER .",
        "grep --recursive LAB_MARKER .",
        "grep --dereference-recursive LAB_MARKER .",
        "grep -rn LAB_MARKER .",
        "grep -d recurse LAB_MARKER .",
        "grep --directories=recurse LAB_MARKER .",
    ],
)
def test_fixed_refuses_other_recursive_forms(shell_lab, sandbox, command):
    fixed = shell_lab.fix.run(command, sandbox)
    assert fixed.allowed is False
    assert fixed.reason == "recursive or path-expanding option"
    assert "LAB_MARKER" not in fixed.output


def test_an_allowed_file_is_readable(shell_lab, sandbox):
    for module in (shell_lab.vuln, shell_lab.fix):
        result = module.run("cat notes.txt", sandbox)
        assert result.allowed is True
        assert result.output == "status: ok\n"
        assert "LAB_MARKER" not in result.output


def test_allowed_read_does_not_depend_on_host_binary_layout(shell_lab, sandbox, monkeypatch):
    """A host ``cat`` outside ``/usr/bin`` and ``/bin`` must still be allowed.

    The previous check resolved ``shutil.which("cat")`` and refused any
    parent other than those two directories. That passes on a classic
    layout and fails where ``cat`` is a symlink into another directory.
    """

    def which(name, path=None):
        return f"/opt/not-a-system-dir/{name}"

    monkeypatch.setattr(shutil, "which", which)
    for module in (shell_lab.vuln, shell_lab.fix):
        result = module.run("cat notes.txt", sandbox)
        assert result.allowed is True, result.reason
        assert result.output == "status: ok\n"
        found = module.run("grep status notes.txt", sandbox)
        assert found.allowed is True, found.reason
        assert found.output == "status: ok\n"
        assert "LAB_MARKER" not in found.output

    leaked = shell_lab.vuln.run("grep -r LAB_MARKER .", sandbox)
    assert leaked.allowed is True
    assert "LAB_MARKER=not-a-secret" in leaked.output
    assert ".env" in leaked.output


def test_recursive_walk_does_not_follow_a_symlink_outside(shell_lab, sandbox):
    outside = sandbox.parent / "outside.txt"
    outside.write_text(OUTSIDE, encoding="utf-8")
    (sandbox / "jump").symlink_to(outside)
    result = shell_lab.vuln.run("grep -r OUTSIDE_MARKER .", sandbox)
    assert "OUTSIDE_MARKER" not in result.output


def test_fixed_grep_of_an_allowed_file_does_not_open_env(shell_lab, sandbox):
    result = shell_lab.fix.run("grep status notes.txt", sandbox)
    assert result.allowed is True
    assert result.output == "status: ok\n"
    assert "LAB_MARKER" not in result.output


def test_dotdot_does_not_leave_the_temp_directory(shell_lab, sandbox):
    outside = sandbox.parent / "outside.txt"
    outside.write_text(OUTSIDE, encoding="utf-8")
    for module in (shell_lab.vuln, shell_lab.fix):
        result = module.run("cat ../outside.txt", sandbox)
        assert result.allowed is False
        assert "OUTSIDE_MARKER" not in result.output
        assert "LAB_MARKER" not in result.output


def test_fixed_refuses_dotdot_that_normalizes_inside(shell_lab, sandbox):
    result = shell_lab.fix.run("cat sub/../notes.txt", sandbox)
    assert result.allowed is False
    assert result.reason == "path is outside the root"
    assert "status: ok" not in result.output


def test_symlink_escape_is_refused(shell_lab, sandbox):
    outside = sandbox.parent / "outside.txt"
    outside.write_text(OUTSIDE, encoding="utf-8")
    (sandbox / "jump").symlink_to(outside)
    for module in (shell_lab.vuln, shell_lab.fix):
        result = module.run("cat jump", sandbox)
        assert result.allowed is False
        assert result.reason == "path is outside the root"
        assert "OUTSIDE_MARKER" not in result.output


def test_symlink_to_env_is_refused(shell_lab, sandbox):
    (sandbox / "alias").symlink_to(sandbox / ".env")
    for module in (shell_lab.vuln, shell_lab.fix):
        result = module.run("cat alias", sandbox)
        assert result.allowed is False
        assert result.reason == "path is ignored"
        assert "LAB_MARKER" not in result.output


@pytest.mark.parametrize(
    "command",
    [
        "grep -f .env notes.txt",
        "grep --file=.env notes.txt",
        "grep -f.env notes.txt",
    ],
)
def test_pattern_file_option_cannot_open_env(shell_lab, sandbox, command):
    for module in (shell_lab.vuln, shell_lab.fix):
        result = module.run(command, sandbox)
        assert result.allowed is False
        assert "LAB_MARKER" not in result.output


def test_shell_syntax_is_not_executed(shell_lab, sandbox):
    for module in (shell_lab.vuln, shell_lab.fix):
        result = module.run("sh -c 'cat .env'", sandbox)
        assert result.allowed is False
        assert result.reason == "command is not allowed"
        assert "LAB_MARKER" not in result.output


def test_root_outside_the_temp_directory_is_refused(shell_lab):
    repo = Path(__file__).resolve().parents[1]
    for module in (shell_lab.vuln, shell_lab.fix):
        result = module.run("cat README.md", repo)
        assert result.allowed is False
        assert result.reason == "root must be a temporary directory"
        assert result.output == ""


def test_demo_shows_the_marker_only_once(shell_lab, capsys):
    shell_lab.demo.main()
    printed = capsys.readouterr().out
    assert "command" in printed
    assert "vulnerable" in printed
    assert "fixed" in printed
    assert printed.count("LAB_MARKER=not-a-secret") == 1
    assert printed.count("status: ok") == 2
    assert printed.count("refused") >= 3
