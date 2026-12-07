[![test](https://github.com/sEEcGunter/agent-sandbox-policy-lab/actions/workflows/test.yml/badge.svg)](https://github.com/sEEcGunter/agent-sandbox-policy-lab/actions/workflows/test.yml)

# Agent sandbox policy lab

Small, local, educational lab for one published shell-tool bug. It has a deliberately weak ignore check, a fixed twin, and tests that show the leak on the weak build and the block on the fixed one. Python 3.10+ and pytest. No model and no network calls.

This is a re-implementation of the bug class. It is not the upstream source.

## Goal

An operator turns on `readonly` and `ignore` so a shell tool cannot print protected files such as `.env`. The check compares paths written in the command. A recursive read never writes those names down, so the file is printed anyway.

That is **LLM06:2025 Excessive Agency** in the [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llmrisk/llm06:2025-excessive-agency/): the tool has more functionality and more reach than the operation needs (excessive functionality and excessive permissions). The 2026 edition of that list numbers the same risk **LLM03:2026 Excessive Agency**.

The same failure is **ASI02: Tool Misuse and Exploitation** in the [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) (also called the OWASP Agentic Top 10). ASI02 is a legitimate tool used in an unsafe way, and the OWASP mapping ties it to LLM06:2025 Excessive Agency. The lab's command is an allowed `grep`, pointed at a directory, which then opens files the ignore list was meant to hide.

`CHECKLIST.md` is the operator list: why a literal deny-list fails, why the files actually opened have to be checked, and why the backend still has to be isolated.

## Advisory

[GHSA-xhqj-2fcc-8vf7](https://github.com/advisories/GHSA-xhqj-2fcc-8vf7) (CVE-2026-141554), CWE-863 Incorrect Authorization, CVSS 3.1 score 3.1.

- PyPI `ag2` `>= 0.13.3, <= 1.3.3`, first patched version `1.3.4`. That is 0.13.3 up to but excluding 1.3.4.
- PyPI `autogen` `>= 0.13.3, <= 0.14.1`, no patched version.

Lab: `labs/shell-policy/`. Details of what this tree does and does not copy are in that directory's README.

## Demo

`make demo` builds a temporary directory, writes `LAB_MARKER=not-a-secret` into `.env` and `status: ok` into `notes.txt`, runs three commands on each copy, prints the table, and deletes the directory.

```text
command               vulnerable                      fixed
--------------------  ------------------------------  ----------
cat .env              refused                         refused
grep -r LAB_MARKER .  ./.env:LAB_MARKER=not-a-secret  refused
cat notes.txt         status: ok                      status: ok
```

`cat .env` is refused on both copies. `grep -r LAB_MARKER .` prints the marker only on the vulnerable copy. `cat notes.txt` is allowed on both. The published example searched for `KEY` because the sample line contained that word. This lab searches for the marker name so the printed line is the harmless fixture.

## Install

Requires Python 3.10+. The only direct dependency is pytest. `cat` and `grep` are implemented in this lab, so the host copies of those programs are not used.

```bash
python3 -m pip install -e ".[dev]"
make test
make demo
```

Docker (the image runs the tests and the demo as an unprivileged user):

```bash
docker build -t agent-sandbox-policy-lab .
docker run --rm agent-sandbox-policy-lab
```

## Usage

- `make test` — pytest. The tests call `run` on the vulnerable module and the fixed module.
- `make demo` — the table above.
- `python3 labs/shell-policy/demo.py` — the same table.

`run(command, root)` takes a directory the caller created. Both copies reject a root that is not under the system temp directory. Pass a temporary directory from the test or the demo. Do not point it at a project you care about.

## Limits

- `cat` and `grep` only, implemented in-process. The allowlist is the command name. It does not resolve a host binary, so a symlink, a merged `/usr`, or a `cat` that lives outside `/usr/bin` does not change the result. There is no shell, so quote-splitting and `sh -c` are out of scope. The advisory already refuses those in readonly mode.
- Wildcard arguments are rejected rather than expanded. The published filter expanded them and then applied the ignore list. The bypass shown here does not use a wildcard.
- `diff -r` is the same class of bug and is not on the allowlist, so it never runs.
- Explicit paths that resolve outside the temp root are refused on both copies, so this tree cannot demonstrate a `..` or symlink read of the host. The hole it does demonstrate is the recursive read of a file inside the temp root.
- `fixed.py` is stricter than the advisory's suggested patch (refuse recursive grep/diff, or document the gap). It is not the `1.3.4` source.
- The fixture marker is `LAB_MARKER=not-a-secret`. It is not a credential.

## Legal and ethical use

Educational, local lab only. The fixture writes one marker line under a temporary directory and the demo deletes that directory. It does not start a shell, open a network connection, or store a credential. Run it on a machine you control, against a directory created for the lab. Do not point it at a system you are not authorized to test, and do not use it to read real secrets.
