#!/usr/bin/env bash
# Git-gate ratchet (after gitomic's write-gate check).
#
# Counts, in production code outside src/git.rs (plumbing) and src/gate.rs (the write gate):
#   - git processes built directly (`Command::new("git")`): use git::cmd / git::git_out / git::run;
#   - ref writes, merges and commits passed as the leading git verb of an argument list
#     (["update-ref", ...], ["merge", ...], ["commit", ...]): submit them to the gate instead;
#   - the toboggan ref namespace written as a literal: take it from gate::ns.
# The count must never rise. It is at zero; keep it there.
set -u
cd "$(dirname "$0")/.."
NAME=git-gate
BASELINE_FILE=ci/git-gate-baseline.txt
PATTERN='Command::new\("git"\)|\["(update-ref|merge|branch|pull|symbolic-ref|commit|reset)"|"(refs/heads/)?toboggan(/|-secure)[^ "*]*"|"refs/toboggan/[^ "*]*"'
FILES=$(ls src/*.rs src/bin/*.rs | grep -vE 'src/(gate|git)\.rs')
HINT="route git through src/git.rs and repository writes through src/gate.rs (docs/git-gate.md)"
. ci/ratchet.sh
