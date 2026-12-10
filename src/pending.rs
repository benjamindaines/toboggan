// Unmerged toboggan work: the upstream commits that the `toboggan/*` side branches (export and
// integrate stacks, the integrated chain) carry and the checked-out branch does not yet hold, written
// as a candidate list that `run --candidates` and `integrate --candidates` (picks) and `export --list`
// (picks and reverts) read back.
//
// A side-branch commit is a copy of an upstream commit (a pick, ending in the trailer
// `(cherry picked from commit X)`) or a revert of a tree commit (`This reverts commit X.`); the
// list holds X, the upstream or tree commit, since a new sweep or stack applies X again. ACK commits
// often carry a mainline `(cherry picked from commit M)` trailer of their own above the one toboggan
// appends, so the LAST provenance line of a message decides. A commit with neither line (a fix written
// on a side branch) has no upstream source; it is listed as a comment, since nothing re-creates it.
//
// "Unmerged" is `git log --cherry-pick --right-only <into>...<branch>`: a commit `into` already holds,
// as the same commit or as a patch-identical copy, is not listed.
//
// List format (one entry per line, `#` starts a comment, text after the revision is a subject for
// the reader): a bare `<sha>` is a pick, `revert <sha>` a revert, `pick <sha>` is accepted as a pick.

use anyhow::Result;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::Path;

use crate::git::{self, Direction};

/// Branch prefix the export, integrate and keep-working flows write under.
pub const PREFIX: &str = crate::gate::ns::BRANCH_PREFIX;

/// One unmerged side-branch commit.
#[derive(Debug, Clone)]
pub struct Entry {
    /// The side-branch commit.
    pub on_branch: String,
    /// The branch it was first found on (branches are read in name order).
    pub branch: String,
    /// The upstream (pick) or tree (revert) commit it carries; `None` for a commit with no
    /// provenance line.
    pub source: Option<String>,
    pub direction: Direction,
    pub subject: String,
}

/// What a `toboggan/*` scan found.
#[derive(Debug, Clone, Default)]
pub struct Pending {
    /// The branches read, in name order, each with its count of unmerged commits.
    pub branches: Vec<(String, usize)>,
    /// For each of `branches`, in the same order: every unmerged commit's source and direction,
    /// oldest first, duplicates across branches included (`entries` keeps the first copy only).
    pub marks: Vec<Vec<(Option<String>, Direction)>>,
    /// Unmerged commits, oldest first within each branch, branches in name order; one entry per
    /// (source, direction), the first branch that carries it.
    pub entries: Vec<Entry>,
}

impl Pending {
    /// Upstream commits to pick, in list order.
    pub fn picks(&self) -> impl Iterator<Item = &str> {
        self.entries
            .iter()
            .filter(|e| e.direction == Direction::Pick)
            .filter_map(|e| e.source.as_deref())
    }
}

/// The source commit and direction a side-branch commit message records: the last line that is a
/// cherry-pick trailer or a revert body. `None` when neither appears.
pub fn provenance(message: &str) -> Option<(String, Direction)> {
    message.lines().map(str::trim).rev().find_map(|l| {
        crate::catalog::sha_after(l, "(cherry picked from commit ")
            .map(|s| (s, Direction::Pick))
            .or_else(|| {
                crate::catalog::sha_after(l, "This reverts commit ").map(|s| (s, Direction::Revert))
            })
    })
}

/// The change a side-branch commit carries: its provenance (source and direction), else its own
/// sha as a pick. The key every flow compares batch commits by, so a revert of a commit and a pick
/// of it are never taken for each other.
pub fn change_of(message: &str, own: &str) -> (String, Direction) {
    provenance(message).unwrap_or_else(|| (own.to_string(), Direction::Pick))
}

/// Scan `toboggan/*` (or only `only`, when non-empty) for commits `into` does not hold.
pub fn scan(repo: &Path, into: &str, only: &[String]) -> Result<Pending> {
    let names = if only.is_empty() {
        git::branches_under(repo, PREFIX)?
    } else {
        only.to_vec()
    };
    let mut out = Pending::default();
    let mut seen: HashSet<(String, bool)> = HashSet::new();
    let mut seen_own: HashSet<String> = HashSet::new();
    for name in names {
        let mut commits = git::log_unmerged(repo, into, &name)?;
        commits.reverse();
        out.branches.push((name.clone(), commits.len()));
        let mut marks = Vec::with_capacity(commits.len());
        for c in commits {
            let prov = provenance(&c.body);
            marks.push(match &prov {
                Some((sha, dir)) => (Some(sha.clone()), *dir),
                None => (None, Direction::Pick),
            });
            let fresh = match &prov {
                Some((sha, dir)) => seen.insert((sha.clone(), *dir == Direction::Pick)),
                None => seen_own.insert(c.commit.sha.clone()),
            };
            if !fresh {
                continue;
            }
            let (source, direction) = match prov {
                Some((s, d)) => (Some(s), d),
                None => (None, Direction::Pick),
            };
            out.entries.push(Entry {
                on_branch: c.commit.sha,
                branch: name.clone(),
                source,
                direction,
                subject: c.commit.subject,
            });
        }
        out.marks.push(marks);
    }
    Ok(out)
}

/// The candidate-list text for `p`. `into` and `into_sha` name what the list is unmerged against.
pub fn render(p: &Pending, into: &str, into_sha: &str) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "# toboggan pending: upstream commits on {PREFIX}* not merged into {into} ({})",
        crate::git::short(into_sha)
    );
    let _ = writeln!(
        s,
        "# Bare <sha> = pick, `revert <sha>` = revert. `export --list` takes both; \
         `run --candidates` and `integrate --candidates` read the picks and skip the reverts."
    );
    for (b, n) in &p.branches {
        let _ = writeln!(s, "#   {b}: {n} unmerged");
    }
    let mut current: Option<&str> = None;
    for e in &p.entries {
        if current != Some(e.branch.as_str()) {
            let _ = writeln!(s, "\n# {}", e.branch);
            current = Some(e.branch.as_str());
        }
        match (&e.source, e.direction) {
            (Some(src), Direction::Pick) => {
                let _ = writeln!(s, "{src} {}", e.subject);
            }
            (Some(src), Direction::Revert) => {
                let _ = writeln!(s, "revert {src} {}", e.subject);
            }
            (None, _) => {
                let short = crate::git::short(&e.on_branch);
                let _ = writeln!(
                    s,
                    "# no upstream source, branch commit {short}: {}",
                    e.subject
                );
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACK: &str = "1111111111111111111111111111111111111111";
    const MAIN: &str = "2222222222222222222222222222222222222222";

    #[test]
    fn last_trailer_wins_over_an_ack_mainline_trailer() {
        let msg = format!(
            "UPSTREAM: foo: fix\n\n(cherry picked from commit {MAIN})\nBug: 1\n\n\
             (cherry picked from commit {ACK})\n"
        );
        assert_eq!(provenance(&msg), Some((ACK.to_string(), Direction::Pick)));
    }

    #[test]
    fn revert_body_is_a_revert() {
        let msg = format!(
            "Revert \"foo\"\n\nThis reverts commit {ACK}.\n\nThe reverted commit \
                           introduces CVE-2024-0001; it is reverted until the fix is backported.\n"
        );
        assert_eq!(provenance(&msg), Some((ACK.to_string(), Direction::Revert)));
    }

    #[test]
    fn pick_of_an_upstream_revert_is_a_pick() {
        let msg = format!(
            "Revert \"bar\"\n\nThis reverts commit {MAIN}.\n\n(cherry picked from commit {ACK})\n"
        );
        assert_eq!(provenance(&msg), Some((ACK.to_string(), Direction::Pick)));
    }

    #[test]
    fn own_commit_has_no_provenance() {
        assert_eq!(provenance("fix build\n\nlocal change\n"), None);
    }
}
