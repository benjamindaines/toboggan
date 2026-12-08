// Shared stack operations for the flows that apply commits in order onto a base and build the
// result: integrate, and squish's continue mode.
//
// A stack is the list of commits applied so far, oldest first, with the work-tree head after each.
// The breaker search assumes the build is monotonic over prefixes: the base builds, the full stack
// does not, and once a prefix breaks every longer prefix breaks. It then bisects over prefixes,
// resetting the work tree to a prefix's head and building it, so a stack of n commits costs about
// log2(n) builds instead of n.

use anyhow::Result;
use std::path::{Path, PathBuf};

use crate::build::BuildOutcome;
use crate::git::{self, Direction, StackStep};

/// One applied commit: the source sha and the work tree's head after applying it.
#[derive(Debug, Clone)]
pub struct Applied {
    pub source: String,
    pub head: String,
}

/// Why a commit was left out of a stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// It did not apply on the stack so far.
    Conflict { files: Vec<String> },
    /// The first commit whose prefix does not build: the failing build's exit code, the error
    /// excerpt of its log, and the log.
    Breaks {
        code: i32,
        excerpt: String,
        log: PathBuf,
    },
}

/// How a commit left the stack in `build_dropping_breakers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Left {
    /// Dropped, and why.
    Dropped(Reason),
    /// Applied again above a dropped breaker, it turned out already present: nothing committed.
    Empty,
}

/// What a build of the stack is for, passed to the build callback (labels, progress).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// The whole stack, `n` commits.
    Whole { n: usize },
    /// A prefix of `n` commits, in the breaker search.
    Bisect { n: usize },
}

/// What the search found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Search {
    /// Index into the stack of the first commit whose prefix does not build, with the failing
    /// build that had it on top (exit code, log).
    Breaker {
        index: usize,
        code: i32,
        log: PathBuf,
    },
    /// A build in the search was interrupted or timed out; the search stopped.
    Stopped(BuildOutcome),
}

/// How `build_dropping_breakers` ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// The stack builds (it may be empty: every commit dropped or already present).
    Built,
    /// A build was interrupted or timed out.
    Stopped(BuildOutcome),
}

/// Apply `sha` onto the work tree as a pick with message `msg`; a committed change joins `stack`.
pub fn apply(wt: &Path, stack: &mut Vec<Applied>, sha: &str, msg: &str) -> Result<StackStep> {
    let step = git::stack_commit(wt, sha, Direction::Pick, msg)?;
    if step == StackStep::Committed {
        stack.push(Applied {
            source: sha.to_string(),
            head: git::worktree_head(wt)?,
        });
    }
    Ok(step)
}

/// Bisect `stack` for the first commit that breaks the build. The full stack is known to fail
/// with `full` (exit code, log). `build(head, probe)` builds the work tree, already reset to
/// `head`, and returns the outcome and its log. The base builds by assumption.
pub fn find_breaker(
    wt: &Path,
    stack: &[Applied],
    full: (i32, PathBuf),
    mut build: impl FnMut(&str, Probe) -> Result<(BuildOutcome, PathBuf)>,
) -> Result<Search> {
    // Invariant: prefix lo (exclusive) builds, prefix hi (inclusive) breaks, and `fail` is the
    // failing build of prefix hi.
    let (mut lo, mut hi) = (0usize, stack.len() - 1);
    let mut fail = full;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        git::reset_to(wt, &stack[mid].head)?;
        match build(&stack[mid].head, Probe::Bisect { n: mid + 1 })? {
            (BuildOutcome::Ok, _) => lo = mid + 1,
            (BuildOutcome::Failed { code }, log) => {
                hi = mid;
                fail = (code, log);
            }
            (other, _) => return Ok(Search::Stopped(other)),
        }
    }
    Ok(Search::Breaker {
        index: lo,
        code: fail.0,
        log: fail.1,
    })
}

/// Build the stack; on a break, bisect for the breaker, drop it, apply what was above it again
/// onto the prefix below it (a commit that now conflicts is dropped too, one now empty is
/// reported) and build again, until the stack builds or nothing is left. A breaker's error excerpt
/// keeps at most `excerpt_lines` lines. `message(sha)` gives the commit message to re-apply `sha`
/// with; `left(sha, how)` reports each commit that left the stack. The work tree ends at the top of what is left (`base` when nothing is).
pub fn build_dropping_breakers(
    wt: &Path,
    base: &str,
    stack: &mut Vec<Applied>,
    excerpt_lines: usize,
    mut build: impl FnMut(&str, Probe) -> Result<(BuildOutcome, PathBuf)>,
    mut message: impl FnMut(&str) -> Result<String>,
    mut left: impl FnMut(&str, Left) -> Result<()>,
) -> Result<End> {
    loop {
        let Some(top) = stack.last() else {
            git::reset_to(wt, base)?;
            return Ok(End::Built);
        };
        let head = top.head.clone();
        git::reset_to(wt, &head)?;
        let full = match build(&head, Probe::Whole { n: stack.len() })? {
            (BuildOutcome::Ok, _) => return Ok(End::Built),
            (BuildOutcome::Failed { code }, log) => (code, log),
            (other, _) => return Ok(End::Stopped(other)),
        };
        let (k, code, log) = match find_breaker(wt, stack, full, &mut build)? {
            Search::Breaker { index, code, log } => (index, code, log),
            Search::Stopped(other) => return Ok(End::Stopped(other)),
        };
        let breaker = stack[k].source.clone();
        let excerpt = crate::build::error_excerpt(&log, excerpt_lines);
        left(
            &breaker,
            Left::Dropped(Reason::Breaks { code, excerpt, log }),
        )?;
        // Apply what was above the breaker again onto the prefix below it.
        let above: Vec<String> = stack[k + 1..].iter().map(|a| a.source.clone()).collect();
        stack.truncate(k);
        let restart = stack.last().map_or(base.to_string(), |a| a.head.clone());
        git::reset_to(wt, &restart)?;
        for sha in above {
            let msg = message(&sha)?;
            match apply(wt, stack, &sha, &msg)? {
                StackStep::Committed => {}
                StackStep::Empty => left(&sha, Left::Empty)?,
                StackStep::Conflict { files } => {
                    left(&sha, Left::Dropped(Reason::Conflict { files }))?
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bisects_to_the_first_breaking_prefix_in_log_builds() {
        let dir = tempfile::tempdir().unwrap();
        let wt = dir.path();
        let run = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(wt)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{args:?}");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        run(&["init", "-q"]);
        run(&["config", "user.email", "t@e"]);
        run(&["config", "user.name", "t"]);
        std::fs::write(wt.join("f"), "base").unwrap();
        run(&["add", "f"]);
        run(&["commit", "-qm", "base"]);
        let mut stack = Vec::new();
        for i in 0..16 {
            std::fs::write(wt.join("f"), i.to_string()).unwrap();
            run(&["commit", "-qam", &format!("c{i}")]);
            stack.push(Applied {
                source: format!("c{i}"),
                head: run(&["rev-parse", "HEAD"]),
            });
        }
        for breaker in [0usize, 5, 15] {
            let mut builds = 0;
            let heads: Vec<String> = stack.iter().map(|a| a.head.clone()).collect();
            let full = (1, PathBuf::from("full.log"));
            let found = find_breaker(wt, &stack, full, |head, _| {
                builds += 1;
                let idx = heads.iter().position(|h| h == head).unwrap();
                let log = PathBuf::from(format!("{idx}.log"));
                Ok(if idx >= breaker {
                    (BuildOutcome::Failed { code: 1 }, log)
                } else {
                    (BuildOutcome::Ok, log)
                })
            })
            .unwrap();
            // The log is that of the failing build with the breaker on top: the full stack's
            // when the breaker is the last commit.
            let log = if breaker == 15 {
                PathBuf::from("full.log")
            } else {
                PathBuf::from(format!("{breaker}.log"))
            };
            assert_eq!(
                found,
                Search::Breaker {
                    index: breaker,
                    code: 1,
                    log
                }
            );
            assert!(builds <= 4, "{builds} builds for 16 commits");
        }
    }
}
