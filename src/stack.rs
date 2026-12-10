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
use crate::memo;
use crate::verdict::{self, Examination};

/// One applied commit: the source sha and the work tree's head after applying it.
#[derive(Debug, Clone)]
pub struct Applied {
    pub source: String,
    pub head: String,
}

/// Why a commit was left out of a stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// It did not apply on the stack so far. `exam` is the hunk-by-hunk examination of the failed
    /// apply (`verdict::examine`), when it could be made.
    Conflict {
        files: Vec<String>,
        exam: Option<Examination>,
    },
    /// The first commit whose prefix does not build: the failing build's exit code, the error
    /// excerpt of its log, and the log.
    Breaks {
        code: i32,
        excerpt: String,
        log: PathBuf,
        /// The diagnosis in terms of commits (`diagnose::diagnose`); empty when none was found.
        why: Vec<String>,
    },
    /// Not built: the same change broke the build before on the same files (`memo`).
    Known(memo::Entry),
}

/// How a commit left the stack in `build_dropping_breakers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Left {
    /// Dropped, and why.
    Dropped(Reason),
    /// Applied again above a dropped breaker, it turned out already present: nothing committed.
    Empty,
    /// The pick conflicted, but the examination found the change already carried by the stack,
    /// possibly in another place (`Verdict::IncludedVerify`): nothing committed.
    Included(Examination),
}

/// What applying one commit onto the stack did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Committed; the commit joined the stack.
    Committed,
    /// The pick was empty: already present.
    Empty,
    /// The pick conflicted and the examination found the change already carried.
    Included(Examination),
    /// The pick conflicted; the examination, when it could be made.
    Conflict {
        files: Vec<String>,
        exam: Option<Examination>,
    },
    /// Not applied: a break is remembered for the same change on the same files.
    Known(memo::Entry),
    /// Committed with a resolution recorded earlier (`toboggan resolve`), replayed by rerere.
    Recorded,
    /// The pick conflicted, but applied ignoring whitespace changes (`-X ignore-space-change`, the
    /// histogram diff): committed, to be verified. `exam` is the examination of the failed pick.
    Fuzzy { exam: Option<Examination> },
    /// The pick conflicted; a reference tree's version of the change was applied in its place and
    /// committed (the commit joined the stack). `exam` is the examination of the failed pick.
    Resolved {
        hit: crate::reference::Hit,
        exam: Option<Examination>,
    },
}

impl Step {
    /// For a commit that joined the stack other than by a clean pick: a short tag for list rows
    /// and a line saying how it was applied.
    pub fn note(&self) -> Option<(&'static str, String)> {
        match self {
            Step::Recorded => Some((
                "rr",
                "applied with a resolution recorded earlier (toboggan resolve)".into(),
            )),
            Step::Fuzzy { .. } => {
                Some(("ws", "applied ignoring whitespace changes; verify".into()))
            }
            Step::Resolved { hit, .. } => Some((
                "ref",
                format!("applied as resolved in {}; verify", hit.line()),
            )),
            _ => None,
        }
    }

    /// How the commit leaves the stack, `None` when it joined it.
    pub fn left(self) -> Option<Left> {
        match self {
            Step::Committed | Step::Recorded | Step::Fuzzy { .. } | Step::Resolved { .. } => None,
            Step::Empty => Some(Left::Empty),
            Step::Included(e) => Some(Left::Included(e)),
            Step::Conflict { files, exam } => Some(Left::Dropped(Reason::Conflict { files, exam })),
            Step::Known(e) => Some(Left::Dropped(Reason::Known(e))),
        }
    }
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
/// A change with a remembered break on the same files is not applied (`memo::recall`). A conflict
/// is examined hunk by hunk (`verdict::examine`) on the clean work tree: a change found already
/// carried is reported as included rather than as a conflict. Otherwise the pick is tried once
/// more ignoring whitespace changes, then the reference trees are consulted (`reference::lookup`),
/// and the first tree's own version of the change that applies is committed in its place, its
/// message naming the tree. Every pick runs with rerere on (`git::RERERE`), so a conflict resolved
/// once with `toboggan resolve` applies from then on (`Step::Recorded`).
pub fn apply(wt: &Path, stack: &mut Vec<Applied>, sha: &str, msg: &str) -> Result<Step> {
    let head = git::worktree_head(wt)?;
    // Another copy of the same mainline commit already below: applying this one would duplicate
    // the change (it may even apply cleanly and then fail to build).
    if let Some((tree, origin)) = crate::survey::carried_in(wt, &head, sha) {
        return Ok(Step::Included(verdict::same_origin(wt, &tree, &origin)));
    }
    if let Some(entry) = memo::recall(wt, sha, &head) {
        return Ok(Step::Known(entry));
    }
    let (step, replayed) = git::stack_commit_with(wt, sha, Direction::Pick, msg, &[])?;
    Ok(match step {
        StackStep::Committed => {
            stack.push(Applied {
                source: sha.to_string(),
                head: git::worktree_head(wt)?,
            });
            if replayed {
                Step::Recorded
            } else {
                Step::Committed
            }
        }
        StackStep::Empty => Step::Empty,
        StackStep::Conflict { files } => {
            let mut exam = verdict::examine(wt, sha, None).ok();
            if let Some(e) = exam.take_if(|e| e.verdict.is_included()) {
                return Ok(Step::Included(e));
            }
            // Whitespace: vendor trees reindent and reflow upstream code.
            let tolerant = [
                "-X",
                "ignore-space-change",
                "-X",
                "diff-algorithm=histogram",
            ];
            match git::stack_commit_with(wt, sha, Direction::Pick, msg, &tolerant)?.0 {
                StackStep::Committed => {
                    stack.push(Applied {
                        source: sha.to_string(),
                        head: git::worktree_head(wt)?,
                    });
                    return Ok(Step::Fuzzy { exam });
                }
                StackStep::Empty => return Ok(Step::Empty),
                StackStep::Conflict { .. } => {}
            }
            let hits = crate::reference::lookup(wt, sha).unwrap_or_default();
            if let Some(e) = exam.as_mut() {
                e.references = hits.clone();
            }
            for hit in hits {
                if hit.found == crate::reference::Found::Reverted || hit.sha == sha {
                    continue;
                }
                let Ok(patch) = crate::reference::patch(wt, &hit.sha) else {
                    continue;
                };
                let note = format!(
                    "{msg}\n[ toboggan: applied as resolved in {} {}; verify ]",
                    hit.tree,
                    git::short(&hit.sha)
                );
                if git::stack_commit_patch(wt, &patch, sha, &note)? {
                    stack.push(Applied {
                        source: sha.to_string(),
                        head: git::worktree_head(wt)?,
                    });
                    return Ok(Step::Resolved { hit, exam });
                }
            }
            Step::Conflict { files, exam }
        }
    })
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
/// with; `left(sha, how)` reports each commit that left the stack. The work tree ends at the top
/// of what is left (`base` when nothing is). Each breaker is remembered (`memo::remember`) with the
/// blobs of its files just below it, so a later stack drops it without building.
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
        let before = if k == 0 {
            base.to_string()
        } else {
            stack[k - 1].head.clone()
        };
        // The diagnosis reads the tree with the breaker on top.
        git::reset_to(wt, &stack[k].head)?;
        let upstream = crate::config::get(crate::config::key::UPSTREAM)
            .unwrap_or_else(|| crate::config::default::UPSTREAM.to_string());
        let upstream = git::resolve(wt, &upstream).ok();
        let why = crate::diagnose::diagnose(wt, &excerpt, upstream.as_deref());
        // A store that cannot be written costs only the saving on a later run.
        let _ = memo::remember(wt, &breaker, &before, code, &excerpt, &log, &why);
        left(
            &breaker,
            Left::Dropped(Reason::Breaks {
                code,
                excerpt,
                log,
                why,
            }),
        )?;
        // Apply what was above the breaker again onto the prefix below it.
        let above: Vec<String> = stack[k + 1..].iter().map(|a| a.source.clone()).collect();
        stack.truncate(k);
        let restart = stack.last().map_or(base.to_string(), |a| a.head.clone());
        git::reset_to(wt, &restart)?;
        for sha in above {
            let msg = message(&sha)?;
            if let Some(how) = apply(wt, stack, &sha, &msg)?.left() {
                left(&sha, how)?;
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

    #[test]
    fn a_dropped_breaker_is_remembered_and_not_built_again() {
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
        run(&["init", "-q", "-b", "main"]);
        run(&["config", "user.email", "t@e"]);
        run(&["config", "user.name", "t"]);
        std::fs::write(wt.join("ok.c"), "ok\n").unwrap();
        std::fs::write(wt.join("bad.c"), "fine\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-qm", "base"]);
        let base = run(&["rev-parse", "HEAD"]);
        run(&["checkout", "-qb", "side"]);
        std::fs::write(wt.join("bad.c"), "fine\nbroken\n").unwrap();
        run(&["commit", "-qam", "breaker"]);
        let breaker = run(&["rev-parse", "HEAD"]);
        std::fs::write(wt.join("ok.c"), "ok\nmore\n").unwrap();
        run(&["commit", "-qam", "good"]);
        let good = run(&["rev-parse", "HEAD"]);
        run(&["checkout", "-q", "--detach", &base]);

        // The build fails while bad.c holds "broken", with an error naming bad.c.
        let logs = tempfile::tempdir().unwrap();
        let log = logs.path().join("b.log");
        std::fs::write(&log, "bad.c:2:1: error: broken\n").unwrap();
        let build = |_: &str, _: Probe| -> Result<(BuildOutcome, PathBuf)> {
            let broken = std::fs::read_to_string(wt.join("bad.c"))
                .unwrap()
                .contains("broken");
            let outcome = if broken {
                BuildOutcome::Failed { code: 2 }
            } else {
                BuildOutcome::Ok
            };
            Ok((outcome, log.clone()))
        };
        let mut stack = Vec::new();
        for sha in [&breaker, &good] {
            assert_eq!(apply(wt, &mut stack, sha, "m").unwrap(), Step::Committed);
        }
        let mut left_out = Vec::new();
        let end = build_dropping_breakers(
            wt,
            &base,
            &mut stack,
            5,
            build,
            |_| Ok("m".to_string()),
            |sha, how| {
                left_out.push((sha.to_string(), how));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(end, End::Built);
        assert_eq!(left_out.len(), 1);
        assert_eq!(left_out[0].0, breaker);

        // A second stack on the same base: the breaker is not applied, the good commit is.
        git::reset_to(wt, &base).unwrap();
        let mut again = Vec::new();
        match apply(wt, &mut again, &breaker, "m").unwrap() {
            Step::Known(e) => assert_eq!(e.code, 2),
            other => panic!("expected a remembered break, got {other:?}"),
        }
        assert!(again.is_empty());
        assert_eq!(apply(wt, &mut again, &good, "m").unwrap(), Step::Committed);
    }
}
