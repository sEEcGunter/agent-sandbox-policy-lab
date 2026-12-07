# Shell-tool ignore checklist

Use this when a tool is supposed to keep an agent from reading protected files
(`.env`, key files, a secrets directory) while still allowing a small set of
read commands. The lab in this repo is a reduced local copy of the bug class
in GHSA-xhqj-2fcc-8vf7. This list is the operator habit that goes with it.

## A literal deny-list of command text fails

- Matching the words written in the command is a deny-list of paths the caller
  typed. `cat .env` contains the ignored name, so it is refused. `grep -r KEY .`
  does not. The directory word `.` matches none of `**/.env`, `*.key`, or
  `secrets/**`, and a recursive grep with no path word has nothing to compare.
- The program, not the filter, decides which files it opens. `grep -r`,
  `grep -R`, `--recursive`, `-d recurse`, `--directories=recurse`, bundled
  forms such as `-rn`, and the same flags on `egrep`, `fgrep`, and `diff -r`
  walk a directory and open names that never appeared in the command.
- Globs, quote tricks, and a path stuck to a flag (`-f.env`, `--file=.env`)
  are the same class of problem when the check looks at raw text. Resolving
  the words that are present is necessary and still not sufficient: a walk
  has no such word.
- Add a regression that names the ignored file (must be refused) and a second
  one that only names the directory (must not print the file). A test with
  only `cat .env` stays green while `grep -r` prints it.

## Check the files that will actually be opened

- Parse an argument vector. Do not pass the command through a shell.
- Keep a fixed allowlist of command names. Do not decide membership by where
  a binary happens to sit: `/bin` versus `/usr/bin`, a symlink, a merged
  `/usr`, or another layout will refuse a real `cat` on one machine and
  allow it on another. If you exec, resolve that program separately and
  refuse one taken from the working directory. This lab does not exec.
  `cat` and `grep` are implemented in-process, and the vulnerable copy
  still walks a directory the way recursive grep does.
- Refuse options that expand into more files than the ones named: recursion,
  directory-walk flags, and anything else that means "open whatever is here".
- For every remaining file operand, including a file read by `-f` / `--file`,
  resolve the real path (`realpath` follows `..` and symlinks) and then decide.
- Reject a real path outside the root you meant to expose. Reject a real path
  that matches the ignore list, after resolution, so a symlink to `.env` is
  the same decision as `.env`.
- Apply that decision at the call that would run the program. Building a
  cleaned string earlier and then executing the original command is how a
  check gets skipped.
- If the list or the root cannot be loaded, do not run the command.

## Isolate the backend

A correct filter is not a sandbox. The process can still be wrong, and a
later option can open a file the filter did not predict. Put the tool where
a mistake cannot see the host.

- Run it in a container or a microVM, not in the operator's session on the
  host. The lab image is only a way to run these tests; a deployment wants a
  runtime whose filesystem is the boundary.
- Mount the workspace read-only when the tool is only supposed to read.
  Mount nothing else. Do not bind the host home directory, the Docker socket,
  or the system secret store into that mount.
- Do not put secrets in the workspace the tool can see. An ignore list is a
  second line of defense for files that should not have been there. Keep
  credentials in a store the process cannot open.
- Least privilege for the process: a user that is not the host admin, no extra
  capabilities, a dropped environment (no copied tokens), and a working
  directory that is the jail root. `readonly=True` on a tool is a policy
  flag. It does not do any of this by itself.
- Prefer a purpose-built read of one allowed path over a general shell. A
  general shell keeps growing options that walk, follow links, or run a
  second program.

## Versions

- `ag2` `>= 0.13.3, <= 1.3.3` is affected by GHSA-xhqj-2fcc-8vf7. `1.3.4` is
  the first patched release. `autogen` `>= 0.13.3, <= 0.14.1` is in the same
  advisory and has no patched version.
- The advisory's suggested mitigation is to refuse recursive `grep` and `diff`
  when an ignored path sits under the directory operand, or to document that
  those commands read ignored files. Treat a documentation note as a gap, not
  as a fix, if the tool still runs the command.
- This lab does not depend on `ag2` or `autogen`. Upgrading the real package
  is the deployment fix for `ag2`. `autogen` has no fixed release in the
  advisory; do not treat "we set `ignore`" as the control.
