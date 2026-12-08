// The write gate: the single module permitted to change state in the user's repository.
//
// Modelled on gitomic's src/gate.rs. A feature works out the change it intends and submits it here;
// the gate applies the shared checks and refuses anything that would overwrite state it did not
// expect. A refusal leaves the repository exactly as it was.
//
// Rules the gate enforces:
//
// - Refs move only as a compare-and-swap (`git update-ref <name> <new> <old>`): a ref that moved
//   between the caller's read and the write is refused, not overwritten.
// - toboggan owns one namespace (`ns`): branches under `toboggan/`, the secure branch, and private
//   refs under `refs/toboggan/`. Refs in that namespace may be moved anywhere (they are the tool's
//   scratch output) and deleted. Any other branch may only be created, or fast-forwarded, never moved
//   backwards or sideways and never deleted.
// - The only change to the checked-out branch is `merge_into_head`, which refuses a detached HEAD,
//   an operation in progress and uncommitted tracked changes, and aborts a merge that conflicts.
// - Commits the tool creates keep the original author and author date (see `git::stack_commit`);
//   the merge commit carries the identity of whoever ran it.
//
// Work trees the tool creates for its own builds (`worktree.rs`) are scratch space; resetting and
// cherry-picking inside them is plumbing in `git.rs` and does not pass through here.
//
// `ci/git-gate-check.sh` counts git process spawns and ref writes outside `git.rs` and this file;
// the build fails when the count rises above `ci/git-gate-baseline.txt`.

use anyhow::{bail, Result};
use std::path::Path;

use crate::git;

/// toboggan's ref namespace. Every module that names one of these refs takes the name from here.
pub mod ns {
    /// Short-name prefix of the tool's branches (exports, integrate stacks, squish results).
    pub const BRANCH_PREFIX: &str = "toboggan/";
    /// Full-name prefix of the same branches.
    pub const HEADS_PREFIX: &str = "refs/heads/toboggan/";
    /// The branch the secure worker builds its stack on.
    pub const SECURE_BRANCH: &str = "toboggan-secure";
    /// The integrated chain: each `K` after a green integrate moves it to the integrated head.
    pub const CHAIN: &str = "toboggan/integrated";
    /// Private refs (not branches), such as the secure stacks kept per base.
    pub const PRIVATE_PREFIX: &str = "refs/toboggan/";

    /// The tool branch named `toboggan/<leaf>`.
    pub fn branch(leaf: &str) -> String {
        format!("{BRANCH_PREFIX}{leaf}")
    }

    /// Where a retired side branch is kept: `refs/toboggan/attic/<branch leaf>-<stamp>`.
    pub fn attic(branch: &str, stamp: &str) -> String {
        let leaf = branch.strip_prefix(BRANCH_PREFIX).unwrap_or(branch);
        format!("{PRIVATE_PREFIX}attic/{leaf}-{stamp}")
    }

    /// The private ref keeping the secure stack built on `base`.
    pub fn secure_keep(base: &str) -> String {
        format!("{PRIVATE_PREFIX}secure/{}", crate::git::short(base))
    }

    /// Full ref name of a short branch name (`refs/…` names are returned unchanged).
    pub fn full(name: &str) -> String {
        if name.starts_with("refs/") {
            name.to_string()
        } else {
            format!("refs/heads/{name}")
        }
    }

    /// Whether the full ref name is in the tool's namespace.
    pub fn is_tool_ref(full: &str) -> bool {
        full.starts_with(HEADS_PREFIX)
            || full == format!("refs/heads/{SECURE_BRANCH}")
            || full.starts_with(PRIVATE_PREFIX)
    }

    /// The patterns that list every ref in the namespace (`git for-each-ref` arguments).
    pub fn patterns() -> [String; 3] {
        [
            HEADS_PREFIX.to_string(),
            format!("refs/heads/{SECURE_BRANCH}"),
            PRIVATE_PREFIX.to_string(),
        ]
    }
}

/// The result of a write submitted to the gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The write was applied; the ref moved from `old` (`None`: created) to `new`.
    Applied { old: Option<String>, new: String },
    /// Nothing was changed. `reason` says why; `recovery`, when present, names a way forward.
    Refused {
        reason: String,
        recovery: Option<String>,
    },
    /// The repository was already in the requested state.
    NothingToDo,
}

impl Outcome {
    /// A refusal as an error (reason, then recovery), anything else as success.
    pub fn ok(self) -> Result<Outcome> {
        if let Outcome::Refused { reason, recovery } = &self {
            match recovery {
                Some(r) => bail!("{reason}; {r}"),
                None => bail!("{reason}"),
            }
        }
        Ok(self)
    }

    /// The previous value of a ref the write moved.
    pub fn old(&self) -> Option<&str> {
        match self {
            Outcome::Applied { old, .. } => old.as_deref(),
            _ => None,
        }
    }
}

fn refused(reason: String, recovery: Option<&str>) -> Outcome {
    Outcome::Refused {
        reason,
        recovery: recovery.map(str::to_string),
    }
}

fn swap(repo: &Path, full: &str, new: &str, old: Option<&str>, why: &str) -> Result<Outcome> {
    // "Already there" is decided by the ref's actual value, not the caller's expectation: a stale
    // expectation that happens to equal `new` must not report success for a ref that is elsewhere.
    if git::ref_value(repo, full)?.as_deref() == Some(new) {
        return Ok(Outcome::NothingToDo);
    }
    let reflog = format!("toboggan: {why}");
    if git::update_ref_cas(repo, full, new, old, &reflog)? {
        Ok(Outcome::Applied {
            old: old.map(str::to_string),
            new: new.to_string(),
        })
    } else {
        Ok(refused(
            format!("{full} moved while toboggan was writing it"),
            Some("re-run the command to start from where it is now"),
        ))
    }
}

/// Create branch `name` at `sha`. Refused when the branch already exists.
pub fn create_branch(repo: &Path, name: &str, sha: &str, why: &str) -> Result<Outcome> {
    let full = ns::full(name);
    if let Some(cur) = git::ref_value(repo, &full)? {
        return Ok(refused(
            format!("{name} already exists (at {})", git::short(&cur)),
            Some("choose another name or delete it first"),
        ));
    }
    swap(repo, &full, sha, None, why)
}

/// Point branch `name` at `sha`. A tool branch is created or moved wherever `sha` is; any other
/// branch is created, or fast-forwarded, and refused when that would drop commits from it.
pub fn place_branch(repo: &Path, name: &str, sha: &str, why: &str) -> Result<Outcome> {
    let full = ns::full(name);
    let cur = git::ref_value(repo, &full)?;
    if !ns::is_tool_ref(&full) {
        if let Some(c) = &cur {
            if !git::is_ancestor(repo, c, sha)? {
                return Ok(refused(
                    format!(
                        "{name} (at {}) holds commits the new tip {} lacks",
                        git::short(c),
                        git::short(sha)
                    ),
                    Some("choose another branch name, or move or delete that branch yourself"),
                ));
            }
        }
    }
    swap(repo, &full, sha, cur.as_deref(), why)
}

/// Move the tool ref `full` to `sha` provided it still holds `expected` (`None`: it must not
/// exist). For deliberate rewinds of a tool branch, where the caller read the old tip and reports it.
pub fn move_tool_ref(
    repo: &Path,
    full: &str,
    sha: &str,
    expected: Option<&str>,
    why: &str,
) -> Result<Outcome> {
    if !ns::is_tool_ref(full) {
        return Ok(refused(
            format!("{full} is not a toboggan ref"),
            Some("toboggan only rewinds refs under toboggan/ or refs/toboggan/"),
        ));
    }
    swap(repo, full, sha, expected, why)
}

/// Retire the tool branch `name`: keep its tip under `ns::attic(name, stamp)` and delete the
/// branch (both checked: the attic ref must be new, the branch must still be at its tip). Used when
/// a continued squish's result supersedes the branches it was built from.
pub fn retire_branch(repo: &Path, name: &str, stamp: &str) -> Result<Outcome> {
    let full = ns::full(name);
    if !ns::is_tool_ref(&full) {
        return Ok(refused(format!("{name} is not a toboggan branch"), None));
    }
    let Some(tip) = git::ref_value(repo, &full)? else {
        return Ok(Outcome::NothingToDo);
    };
    let kept = swap(repo, &ns::attic(name, stamp), &tip, None, "retire (kept)")?;
    if matches!(kept, Outcome::Refused { .. }) {
        return Ok(kept);
    }
    delete_tool_ref(repo, &full, &tip)
}

/// Delete the tool ref `full`, provided it still holds `expected`.
pub fn delete_tool_ref(repo: &Path, full: &str, expected: &str) -> Result<Outcome> {
    if !ns::is_tool_ref(full) {
        return Ok(refused(format!("{full} is not a toboggan ref"), None));
    }
    if git::delete_ref_cas(repo, full, expected)? {
        Ok(Outcome::Applied {
            old: Some(expected.to_string()),
            new: String::new(),
        })
    } else {
        Ok(refused(format!("{full} moved since it was listed"), None))
    }
}

/// Why the checked-out branch cannot take a merge now, if it cannot.
pub fn merge_blocker(repo: &Path) -> Result<Option<String>> {
    if git::head_ref(repo)?.is_none() {
        return Ok(Some(
            "HEAD is detached; check out the branch to merge into first".into(),
        ));
    }
    let git_dir =
        std::path::PathBuf::from(git::git_out(repo, &["rev-parse", "--absolute-git-dir"])?.trim());
    for (file, what) in [
        ("MERGE_HEAD", "a merge"),
        ("CHERRY_PICK_HEAD", "a cherry-pick"),
        ("REVERT_HEAD", "a revert"),
        ("rebase-merge", "a rebase"),
        ("rebase-apply", "a rebase or git am"),
    ] {
        if git_dir.join(file).exists() {
            return Ok(Some(format!(
                "{what} is in progress; finish or abort it first"
            )));
        }
    }
    let dirty: Vec<String> =
        git::git_out(repo, &["status", "--porcelain", "--untracked-files=no"])?
            .lines()
            .map(|l| l.get(3..).unwrap_or(l).to_string())
            .collect();
    if !dirty.is_empty() {
        let shown: Vec<&str> = dirty.iter().take(5).map(String::as_str).collect();
        return Ok(Some(format!(
            "uncommitted changes to tracked files ({}{}); commit or stash them first",
            shown.join(", "),
            if dirty.len() > 5 { ", ..." } else { "" }
        )));
    }
    Ok(None)
}

/// Merge `branch` into the checked-out branch as a real merge commit (`--no-ff`) carrying
/// `message`. The merge commit's author and committer are whoever runs it; the merged commits keep
/// their own. A conflicting merge is aborted, leaving branch and tree as they were. Returns the
/// merge commit.
pub fn merge_into_head(repo: &Path, branch: &str, message: &str) -> Result<String> {
    if let Some(why) = merge_blocker(repo)? {
        bail!("not merging {branch}: {why}");
    }
    let out = git::run(
        repo,
        &["merge", "--no-ff", "--no-edit", "-m", message, branch],
    )?;
    if !out.status.success() {
        let conflicted = git::git_out(repo, &["diff", "--name-only", "--diff-filter=U"])
            .map(|o| o.trim().replace('\n', ", "))
            .unwrap_or_default();
        let _ = git::run(repo, &["merge", "--abort"]);
        bail!(
            "merging {branch} failed and was aborted ({}){}",
            String::from_utf8_lossy(&out.stderr).trim(),
            if conflicted.is_empty() {
                String::new()
            } else {
                format!("; conflicting paths: {conflicted}")
            }
        );
    }
    git::head(repo)
}

/// Drop git's records of linked work trees whose directories are gone (`git worktree prune`).
pub fn prune_worktrees(repo: &Path) -> Result<()> {
    git::git_out(repo, &["worktree", "prune"])?;
    Ok(())
}

/// Fast-forward a side checkout the tool reads but does not own (the vulns repository). The kernel
/// repository is never pulled or fetched. Errors carry git's last line of output.
pub fn pull_ff(dir: &Path) -> std::result::Result<(), String> {
    let out = git::cmd(dir)
        .args(["pull", "--ff-only", "--quiet"])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr)
            .lines()
            .last()
            .unwrap_or("git pull failed")
            .to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace() {
        assert!(ns::is_tool_ref("refs/heads/toboggan/x"));
        assert!(ns::is_tool_ref("refs/heads/toboggan-secure"));
        assert!(ns::is_tool_ref("refs/toboggan/secure/abc"));
        assert!(!ns::is_tool_ref("refs/heads/main"));
        assert!(!ns::is_tool_ref("refs/heads/toboggan-secure-x"));
        assert_eq!(ns::full("main"), "refs/heads/main");
        assert_eq!(ns::branch("x"), "toboggan/x");
    }
}
