// The state of the work: what the checked-out branch carries beyond its starting point, the tool's
// branches waiting to be finalized, and what was last reported about each.
//
// `gather` reads everything from git and the tool's own directories; nothing is written. The
// browser's overview (`V`) and `toboggan overview` both draw from it, so the two never disagree.
// The intended flow it supports: integrate batches, consolidate them (squish), build the result
// outside the tool and test it on the device, then merge it into the production branch.

use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::git;

/// What the checked-out branch carries beyond the starting point.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Carried {
    /// The starting point as given (a ref or sha).
    pub origin: String,
    /// Commits in `origin..HEAD`.
    pub commits: usize,
    /// Of those, cherry-picks (a `cherry picked from commit` line), reverts (`This reverts
    /// commit`) and merges.
    pub picks: usize,
    pub reverts: usize,
    pub merges: usize,
}

/// One `toboggan/*` branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Branch {
    pub name: String,
    pub tip: String,
    /// Commits the checked-out branch does not hold.
    pub unmerged: usize,
    /// The outcome line of the integrate or squish that wrote it, when one is on record.
    pub outcome: Option<String>,
    /// Whether it was built on the commit now checked out (`Some(false)`: HEAD has moved since, so
    /// the merged tree has not been built as such); `None` when no base is on record.
    pub on_head: Option<bool>,
    /// Each unmerged commit's source and direction, oldest first (`pending::Pending::marks`).
    pub marks: Vec<(Option<String>, git::Direction)>,
}

/// One branch retired to the attic (`refs/toboggan/attic/<leaf>-<stamp>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attic {
    /// The full ref name.
    pub ref_name: String,
    pub tip: String,
    /// The branch it was retired from (`toboggan/<leaf>`).
    pub branch: String,
    /// The squish / integrate run directory of that branch, when it exists: its report, build logs
    /// and any work tree or build output left by versions that built per run.
    pub dir: Option<PathBuf>,
}

impl Attic {
    /// The branch name without the `toboggan/` prefix.
    pub fn leaf(&self) -> &str {
        self.branch
            .strip_prefix(crate::gate::ns::BRANCH_PREFIX)
            .unwrap_or(&self.branch)
    }

    /// Bytes its run directory holds (`reset::du`); 0 without one. Walks the directory, so a
    /// caller drawing a screen reads it off the drawing thread.
    pub fn size(&self) -> u64 {
        self.dir.as_deref().map_or(0, crate::reset::du)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Overview {
    /// The checked-out branch, `None` when HEAD is detached.
    pub head_branch: Option<String>,
    pub head: String,
    pub carried: Option<Carried>,
    /// Newest first by tip date.
    pub branches: Vec<Branch>,
    /// Branches retired to the attic (kept under `refs/toboggan/attic/`), oldest retirement first.
    pub attic: Vec<Attic>,
    /// The newest archived reports' lines (`archive::Entry::label`), newest first.
    pub reports: Vec<String>,
    /// Bytes free where the repository's git directory lives.
    pub free: Option<u64>,
}

/// Read the state of `repo`; `origin` is the starting point to count carried commits from.
pub fn gather(repo: &Path, origin: Option<&str>) -> Result<Overview> {
    let head = git::head(repo)?;
    let head_branch = git::current_branch(repo)?;
    let carried = match origin {
        Some(o) if git::resolve(repo, o).is_ok() => Some(carried(repo, o)?),
        _ => None,
    };
    let pending = crate::pending::scan(repo, &head, &[])?;
    let mut branches = Vec::new();
    for ((name, unmerged), marks) in pending.branches.into_iter().zip(pending.marks) {
        let Ok(tip) = git::resolve(repo, &format!("refs/heads/{name}")) else {
            continue;
        };
        let dir = crate::squish::run_dir(repo, &name).ok();
        let outcome = dir
            .as_ref()
            .and_then(|d| std::fs::read_to_string(d.join("report.txt")).ok())
            .and_then(|t| crate::squish::verdict_line(&t).map(str::to_string));
        let on_head = dir
            .and_then(|d| std::fs::read_to_string(d.join("base")).ok())
            .map(|b| b.trim() == head);
        branches.push(Branch {
            name,
            tip,
            unmerged,
            outcome,
            on_head,
            marks,
        });
    }
    // Newest first: the branch most recently written is the one most likely to finalize.
    let date = |sha: &str| {
        git::git_out(repo, &["log", "-n1", "--format=%ct", sha])
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(0)
    };
    let mut dated: Vec<(i64, Branch)> = branches.into_iter().map(|b| (date(&b.tip), b)).collect();
    dated.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));
    let attic = attic(repo);
    let reports = crate::archive::list(repo)
        .iter()
        .take(3)
        .map(|e| e.label())
        .collect();
    let free = git::common_dir(repo)
        .ok()
        .and_then(|d| crate::config::disk_free(&d));
    Ok(Overview {
        head_branch,
        head,
        carried,
        branches: dated.into_iter().map(|(_, b)| b).collect(),
        attic,
        reports,
        free,
    })
}

/// The attic refs, oldest retirement first (the stamp ends the ref name).
pub fn attic(repo: &Path) -> Vec<Attic> {
    let prefix = format!("{}attic/", crate::gate::ns::PRIVATE_PREFIX);
    let mut out: Vec<Attic> = git::for_each_ref(repo, "%(objectname) %(refname)", &[&prefix])
        .unwrap_or_default()
        .iter()
        .filter_map(|l| l.split_once(' '))
        .map(|(tip, name)| {
            let named = name.strip_prefix(&prefix).unwrap_or(name);
            let branch = crate::gate::ns::branch(strip_stamp(named));
            let dir = crate::squish::run_dir(repo, &branch)
                .ok()
                .filter(|d| d.is_dir());
            Attic {
                ref_name: name.to_string(),
                tip: tip.to_string(),
                branch,
                dir,
            }
        })
        .collect();
    out.sort_by(|a, b| stamp_of(&a.ref_name).cmp(stamp_of(&b.ref_name)));
    out
}

/// `<leaf>-YYYYMMDD-HHMMSS` without the trailing stamp (`export::stamped_dir`'s format); the name
/// unchanged when it does not end in one.
fn strip_stamp(name: &str) -> &str {
    let stamp = stamp_of(name);
    if stamp.is_empty() {
        name
    } else {
        &name[..name.len() - stamp.len() - 1]
    }
}

/// The trailing `YYYYMMDD-HHMMSS` of `name`, empty when there is none.
fn stamp_of(name: &str) -> &str {
    let b = name.as_bytes();
    if b.len() < 16 || b[b.len() - 16] != b'-' {
        return "";
    }
    let tail = &name[name.len() - 15..];
    let ok = tail.bytes().enumerate().all(|(i, c)| {
        if i == 8 {
            c == b'-'
        } else {
            c.is_ascii_digit()
        }
    });
    if ok {
        tail
    } else {
        ""
    }
}

fn carried(repo: &Path, origin: &str) -> Result<Carried> {
    let range = format!("{origin}..HEAD");
    let count = |extra: &[&str]| -> Result<usize> {
        let mut args = vec!["rev-list", "--count"];
        args.extend_from_slice(extra);
        args.push(&range);
        Ok(git::git_out(repo, &args)?.trim().parse().unwrap_or(0))
    };
    Ok(Carried {
        origin: origin.to_string(),
        commits: count(&[])?,
        picks: count(&["--no-merges", "--grep=(cherry picked from commit "])?,
        reverts: count(&["--no-merges", "--grep=This reverts commit "])?,
        merges: count(&["--merges"])?,
    })
}

impl Branch {
    /// One line: name, unmerged count, whether it was built on HEAD, and its outcome.
    pub fn line(&self, width: usize) -> String {
        let built = match self.on_head {
            Some(true) => "built on HEAD",
            Some(false) => "HEAD moved since",
            None => "no build on record",
        };
        format!(
            "{:<width$}  {:>4} unmerged  {:<18}  {}",
            self.name,
            self.unmerged,
            built,
            self.outcome.as_deref().unwrap_or("-")
        )
    }
}

impl Overview {
    /// The summary lines above the branch list.
    pub fn header(&self) -> Vec<String> {
        let mut out = vec![format!(
            "checked out: {} at {}",
            self.head_branch.as_deref().unwrap_or("(detached HEAD)"),
            git::short(&self.head)
        )];
        if let Some(c) = &self.carried {
            out.push(format!(
                "carried since {}: {} commit(s): {} pick(s), {} revert(s), {} merge(s), {} other",
                c.origin,
                c.commits,
                c.picks,
                c.reverts,
                c.merges,
                c.commits.saturating_sub(c.picks + c.reverts + c.merges)
            ));
        }
        out.push(format!(
            "{} toboggan branch(es) waiting, {} retired to the attic{}",
            self.branches.len(),
            self.attic.len(),
            self.free
                .map(|f| format!("; {} free", crate::text::bytes(f)))
                .unwrap_or_default()
        ));
        for r in &self.reports {
            out.push(format!("report: {r}"));
        }
        out
    }

    /// The branch lines, aligned.
    pub fn branch_lines(&self) -> Vec<String> {
        let width = self
            .branches
            .iter()
            .map(|b| b.name.len())
            .max()
            .unwrap_or(0);
        self.branches.iter().map(|b| b.line(width)).collect()
    }

    /// The whole overview as text (`toboggan overview`).
    pub fn render(&self) -> String {
        let mut s = self.header().join("\n");
        s.push('\n');
        if self.branches.is_empty() {
            s.push_str("\nno toboggan/* branches\n");
        } else {
            s.push('\n');
            for l in self.branch_lines() {
                s.push_str(&l);
                s.push('\n');
            }
        }
        if !self.attic.is_empty() {
            s.push_str("\nattic (reclaimable: the run directory of each)\n");
            for a in &self.attic {
                s.push_str(&format!(
                    "{:>6}  {}\n",
                    crate::text::bytes(a.size()),
                    a.ref_name
                ));
            }
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attic_names_lose_their_retire_stamp() {
        assert_eq!(
            strip_stamp("squish-20261209-170201-20261209-180000"),
            "squish-20261209-170201"
        );
        assert_eq!(
            strip_stamp("20261209-170201-20261210-010203"),
            "20261209-170201"
        );
        assert_eq!(strip_stamp("plain"), "plain");
        assert_eq!(stamp_of("x-2026120-170201"), "");
    }
}
