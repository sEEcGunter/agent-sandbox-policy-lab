# Lab — shell ignore list versus the files a command opens

Local copy of the bug class in [GHSA-xhqj-2fcc-8vf7](https://github.com/advisories/GHSA-xhqj-2fcc-8vf7) (CVE-2026-141554).

Published range: PyPI `ag2` `>= 0.13.3, <= 1.3.3`, first patched version `1.3.4`. PyPI `autogen` `>= 0.13.3, <= 0.14.1`, with no patched version. CWE-863 (Incorrect Authorization). The advisory's CVSS 3.1 score is 3.1 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N`).

`SandboxShellTool(ignore=[...])` compares paths that appear in the command with the ignore list. `readonly=True` still allows `grep` and `diff`. `grep -r` on a directory operand such as `.` opens every file under that directory, so ignored names are printed even though `cat .env` is refused. The same shape applies to `egrep`, `fgrep`, and `diff -r`.

## What is vulnerable

`vulnerable.py` resolves each path word (including a value after `=` and a path attached to `-f`) and refuses the command when that path matches `**/.env`, `*.key`, or `secrets/**`. It does not look at files a program discovers by walking a directory. `cat .env` is refused. `grep -r LAB_MARKER .` runs, and the marker comes back.

The published filter also expanded globs before the compare. This lab rejects wildcard arguments instead, because it never starts a shell. The published bypass does not need a wildcard.

Both copies refuse an explicit path whose real path leaves the temporary directory, including `..` that lands outside it and a symlink that points outside it. That bound is so the exercise cannot read the rest of the machine. It is not the ignore check. The vulnerable copy still prints the marker for a recursive grep of `.`.

## What is fixed

The advisory's own suggested fix is to refuse recursive `grep` / `diff` when a directory operand contains an ignored path, or to document the gap. `fixed.py` is a stricter local design, not a copy of the `1.3.4` patch:

- Only `cat` and `grep`, as an argument vector. `shell` is false. The reads
  are in-process, so the result does not depend on where the host puts those
  programs. The vulnerable copy still walks a directory and prints a match
  from a file the command did not name. It does not follow a symlink it
  meets while walking.
- Refuse recursive and other path-expanding options (`-r`, `-R`, `--recursive`, `--dereference-recursive`, `-d` / `--directories`, and bundled forms such as `-rn`).
- Resolve every file the command would open (`realpath`), reject `..`, reject anything outside the temporary root, and reject an ignored path. A file passed with `-f` or `--file` counts.

`cat notes.txt` still runs.

`diff` is not on the allowlist, so `diff -r` never runs here. The same class applies to it.

## Run

From the repository root: `make test` and `make demo`. The demo creates a temporary directory, writes `LAB_MARKER=not-a-secret` into `.env`, and deletes the directory when it finishes. Captured demo output is in the root README.
