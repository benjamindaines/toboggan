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
// - The only change to the checked-out branch is `merge_into_head`, which refuses a detached HEAD
//   and an operation in progress, computes the merge from commits alone, carries uncommitted
//   edits across, and changes nothing when the merge conflicts.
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

    /// The branch a plain squish (`B`) writes and moves on every run: everything integrate has
    /// combined, for building and booting outside the tool (docs/verbs.md S8).
    pub const PREVIEW: &str = "toboggan/squish-preview";
    /// Leaf prefix of squish results: integrate results (`toboggan/squish-<stamp>`) and the preview.
    pub const RESULT_LEAF: &str = "squish-";

    /// Whether the short branch name is a batch: a `toboggan/*` branch written by exporting marks,
    /// neither a squish result, the preview, nor the integrated chain (docs/verbs.md, Terms).
    pub fn is_batch(short: &str) -> bool {
        short
            .strip_prefix(BRANCH_PREFIX)
            .is_some_and(|leaf| !leaf.starts_with(RESULT_LEAF))
            && short != CHAIN
    }

    /// Whether the short branch name is an integrate (or merge) result: `toboggan/squish-<stamp>`,
    /// not the preview.
    pub fn is_result(short: &str) -> bool {
        short
            .strip_prefix(BRANCH_PREFIX)
            .is_some_and(|leaf| leaf.starts_with(RESULT_LEAF))
            && short != PREVIEW
    }

    /// The tool branch named `toboggan/<leaf>`.
    pub fn branch(leaf: &str) -> String {
        format!("{BRANCH_PREFIX}{leaf}")
    }

    /// Where a retired side branch is kept: `refs/toboggan/attic/<branch leaf>-<stamp>`.
    pub fn attic(branch: &str, stamp: &str) -> String {
        let leaf = branch.strip_prefix(BRANCH_PREFIX).unwrap_or(branch);
        format!("{PRIVATE_PREFIX}attic/{leaf}-{stamp}")
    }

    /// The ref in the reference cache holding the fetched branch of reference tree `name`.
    pub fn reference(name: &str) -> String {
        format!("{PRIVATE_PREFIX}ref/{name}")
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

/// Recreate the checked-out branch when it is a tool branch that no longer exists (deleted while
/// checked out, as a retired squish layer once was). Its tip comes from the newest attic copy, or
/// failing that from the last HEAD reflog entry, which is the commit the work tree was on. The
/// branch must still be absent when written. Returns `(branch, sha)` when restored; `None` when
/// HEAD resolves, is detached, or names a branch outside `toboggan/` (an orphan checkout is left
/// alone).
pub fn restore_head(repo: &Path) -> Result<Option<(String, String)>> {
    let Some(full) = git::head_ref(repo)? else {
        return Ok(None);
    };
    if !ns::is_tool_ref(&full) || git::ref_value(repo, &full)?.is_some() {
        return Ok(None);
    }
    let short = full
        .strip_prefix("refs/heads/")
        .unwrap_or(&full)
        .to_string();
    let tip = git::newest_attic(repo, &short)
        .and_then(|r| git::ref_value(repo, &r).ok().flatten())
        .or_else(|| git::last_head_reflog(repo));
    let Some(tip) = tip else {
        return Ok(None);
    };
    match swap(repo, &full, &tip, None, "restore checked-out branch")? {
        Outcome::Applied { .. } | Outcome::NothingToDo => Ok(Some((short, tip))),
        Outcome::Refused { .. } => Ok(None),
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
    // The integrated chain is long-lived: `K` advances it and the secure worker follows it, so it
    // is never retired, even when a squish result carries everything on it.
    if full == ns::full(ns::CHAIN) {
        return Ok(refused(format!("{name} is the integrated chain"), None));
    }
    if let Some(r) = refuse_checked_out(repo, &full)? {
        return Ok(r);
    }
    let kept = swap(repo, &ns::attic(name, stamp), &tip, None, "retire (kept)")?;
    if matches!(kept, Outcome::Refused { .. }) {
        return Ok(kept);
    }
    delete_tool_ref(repo, &full, &tip)
}

/// A refusal when the branch `full` is checked out in any work tree, `None` otherwise. update-ref
/// deletes a checked-out branch without complaint and leaves that work tree's HEAD on a branch
/// that no longer exists (unborn), so every deletion of a tool branch passes through this check.
fn refuse_checked_out(repo: &Path, full: &str) -> Result<Option<Outcome>> {
    if git::checked_out_branches(repo)?.iter().any(|b| b == full) {
        return Ok(Some(refused(
            format!("{full} is checked out"),
            Some("check out another branch first"),
        )));
    }
    Ok(None)
}

/// Delete the tool ref `full`, provided it still holds `expected`.
pub fn delete_tool_ref(repo: &Path, full: &str, expected: &str) -> Result<Outcome> {
    if !ns::is_tool_ref(full) {
        return Ok(refused(format!("{full} is not a toboggan ref"), None));
    }
    if let Some(r) = refuse_checked_out(repo, full)? {
        return Ok(r);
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

/// Why the checked-out branch cannot take a merge now, if it cannot. Uncommitted edits are not a
/// reason: the merge is made without the work tree and the edits are carried over
/// (`merge_into_head`).
pub fn merge_blocker(repo: &Path) -> Result<Option<String>> {
    if git::head_ref(repo)?.is_none() {
        return Ok(Some(
            "no branch is checked out (detached HEAD); check out the branch to merge into".into(),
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
    Ok(None)
}

/// What happened to uncommitted edits in the checked-out work tree during a merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Edits {
    /// There were none.
    None,
    /// They are still in the work tree, on top of the merge.
    Kept(usize),
    /// They clash with the merged commits and were set aside as the stash entry named here; the
    /// work tree holds the merge as committed.
    SetAside { stash: String, paths: Vec<String> },
}

/// A merge made by `merge_into_head`.
#[derive(Debug, Clone)]
pub struct HeadMerge {
    /// The merge commit, now the checked-out branch's tip.
    pub head: String,
    pub edits: Edits,
}

/// Merge `branch` into the checked-out branch as a real merge commit carrying `message`. The
/// merge commit's author and committer are whoever runs it; the merged commits keep their own.
///
/// The merge is computed from commits alone (`git merge-tree`, `git commit-tree`), so the state of
/// the work tree has no bearing on its result. The checkout is then moved onto it as `git
/// checkout` would move it, keeping uncommitted edits; edits to files the merge also changes are
/// stashed, moved across and re-applied, and left in the stash only when they do not apply on top
/// of the merge. The branch moves by compare-and-swap; on a conflict nothing changes at all.
pub fn merge_into_head(repo: &Path, branch: &str, message: &str) -> Result<HeadMerge> {
    if let Some(why) = merge_blocker(repo)? {
        bail!("not merging {branch}: {why}");
    }
    let Some(into) = git::head_ref(repo)? else {
        bail!("not merging {branch}: no branch is checked out");
    };
    let short = into
        .strip_prefix("refs/heads/")
        .unwrap_or(&into)
        .to_string();
    let old = git::head(repo)?;
    let tip = git::resolve(repo, branch)?;
    let tree = match git::merge_tree(repo, &old, &tip)? {
        Ok(t) => t,
        Err(paths) => bail!(
            "{branch} and {short} change the same lines in {}; nothing was merged",
            paths.join(", ")
        ),
    };
    let new = git::commit_tree(repo, &tree, &[&old, &tip], message)?;
    let edited = git::edited_paths(repo)?;
    let mut edits = if edited.is_empty() {
        Edits::None
    } else {
        Edits::Kept(edited.len())
    };
    let mut stashed = None;
    if let Err(why) = git::move_checkout(repo, &old, &new)? {
        if edited.is_empty() {
            bail!("not merging {branch}: files in the way of the merge ({why})");
        }
        let label = format!("toboggan: uncommitted edits before merging {branch}");
        if !git::stash_push(repo, &label)? {
            bail!("not merging {branch}: {why}");
        }
        if let Err(why) = git::move_checkout(repo, &old, &new)? {
            git::stash_restore(repo, &old)?;
            bail!("not merging {branch}: untracked files in the way of the merge ({why})");
        }
        stashed = Some(label);
    }
    if !git::update_ref_cas(
        repo,
        &into,
        &new,
        Some(&old),
        &format!("toboggan: merge {branch}"),
    )? {
        // The branch moved underneath; put the checkout back where it was.
        let _ = git::move_checkout(repo, &new, &old);
        if stashed.is_some() {
            git::stash_restore(repo, &old)?;
        }
        bail!("{short} moved while merging {branch}; nothing was merged");
    }
    git::set_orig_head(repo, &old)?;
    if let Some(stash) = stashed {
        if !git::stash_restore(repo, &new)? {
            edits = Edits::SetAside {
                stash,
                paths: edited,
            };
        }
    }
    Ok(HeadMerge { head: new, edits })
}

/// Drop git's records of linked work trees whose directories are gone (`git worktree prune`).
pub fn prune_worktrees(repo: &Path) -> Result<()> {
    git::git_out(repo, &["worktree", "prune"])?;
    Ok(())
}

/// The reference cache: a bare repository in `<git-common-dir>/benos-kernel-tool/references.git`
/// that borrows the kernel repository's objects (`objects/info/alternates`), so fetching a related
/// tree transfers only what the kernel lacks and the kernel repository itself is never fetched
/// into. Created on first use.
pub fn reference_cache(repo: &Path) -> Result<std::path::PathBuf> {
    let common = git::common_dir(repo)?;
    let cache = common.join("benos-kernel-tool").join("references.git");
    if !cache.join("HEAD").exists() {
        std::fs::create_dir_all(&cache)?;
        git::git_out(&cache, &["init", "-q", "--bare"])?;
        let objects = common.join("objects").canonicalize()?;
        std::fs::write(
            cache.join("objects").join("info").join("alternates"),
            format!("{}\n", objects.display()),
        )?;
    }
    Ok(cache)
}

/// Fetch `branch` of `url` into the reference cache as `ns::reference(name)`, replacing what was
/// there (the ref is the tool's own). Errors carry git's last line of output.
///
/// The fetch is partial (`--filter=blob:none`): commits and trees arrive, file contents do not.
/// The tree's remote is recorded in the cache as a promisor (`toboggan-<name>`), so a lookup that
/// reads a diff fetches only the blobs of the files that commit touches, on demand. A server that
/// refuses filters gets a full fetch, and the remote is no longer marked as a promisor. Objects the
/// kernel repository already holds are never transferred, since the cache borrows them.
pub fn fetch_reference(
    repo: &Path,
    name: &str,
    url: &str,
    branch: &str,
) -> std::result::Result<String, String> {
    let cache = reference_cache(repo).map_err(|e| e.to_string())?;
    let remote = format!("toboggan-{name}");
    let set = |key: &str, value: &str| {
        git::git_out(
            &cache,
            &["config", &format!("remote.{remote}.{key}"), value],
        )
        .map_err(|e| e.to_string())
    };
    set("url", url)?;
    set("promisor", "true")?;
    set("partialclonefilter", "blob:none")?;
    let spec = format!("+{branch}:{}", ns::reference(name));
    let fetch = |extra: &[&str]| {
        git::cmd(&cache)
            .args(["fetch", "--no-tags", "--quiet"])
            .args(extra)
            .args([remote.as_str(), spec.as_str()])
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| e.to_string())
    };
    let mut out = fetch(&["--filter=blob:none"])?;
    if !out.status.success() {
        // Retried whole: the server may not serve filters.
        out = fetch(&[])?;
        if out.status.success() {
            for key in ["promisor", "partialclonefilter"] {
                let _ = git::git_out(
                    &cache,
                    &["config", "--unset", &format!("remote.{remote}.{key}")],
                );
            }
        }
    }
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr)
            .lines()
            .last()
            .unwrap_or("git fetch failed")
            .to_string());
    }
    git::resolve(&cache, &ns::reference(name)).map_err(|e| e.to_string())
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
