// Merge a tested side branch into the checked-out branch with a real merge commit (`git merge --no-ff`),
// keeping every merged commit with its own author, date and message.
//
// The merge commit itself carries the identity and date of whoever runs it. Its message names the
// branch and lists every commit merged, one per line as `<short sha> <subject>` (the subject
// abbreviated per `text::subject_line`), each followed by an indented link to the commit's source
// write-up when one is known (`provenance_link`). Forgejo also renders each short sha as a link to
// the commit in the repository.
//
// The repository write goes through `gate::merge_into_head`, which refuses a detached HEAD, an
// operation in progress and uncommitted tracked changes, and aborts a conflicting merge. Nothing is
// pushed; the merge is undone with `git reset --hard ORIG_HEAD` until the user pushes it.

use anyhow::{bail, Result};
use std::path::Path;

use crate::gate::{self, ns};
use crate::git;

/// The result of a merge.
#[derive(Debug, Clone)]
pub struct Merged {
    /// The branch merged into (the checked-out branch).
    pub into: String,
    /// The merge commit.
    pub head: String,
    /// Commits the merge brought in (`old HEAD..branch`, merges excluded).
    pub commits: usize,
    /// Whether the checked-out branch had moved past the base the side branch was tested on, so the
    /// merged tree is not the one that was built.
    pub untested: bool,
}

/// The checked-out branch's short name, or an error when HEAD is detached.
pub fn current_branch(repo: &Path) -> Result<String> {
    match git::current_branch(repo)? {
        Some(b) => Ok(b),
        None => bail!("HEAD is detached; check out the branch to merge into first"),
    }
}

/// Why the repository cannot take a merge now, if it cannot (`gate::merge_blocker`).
pub fn blocker(repo: &Path) -> Result<Option<String>> {
    gate::merge_blocker(repo)
}

/// The web link to where `message`'s change was written up: its first `Link:` trailer (a mailing
/// list post, for upstream commits), else the upstream commit it was cherry-picked from
/// (`config::upstream_url`). `None` when neither is present.
pub fn provenance_link(message: &str) -> Option<String> {
    for line in message.lines() {
        if let Some(url) = line.trim().strip_prefix("Link:") {
            let url = url.trim();
            if url.starts_with("http") {
                return Some(url.to_string());
            }
        }
    }
    // The last recorded pick is the one toboggan appended: the upstream (ACK) commit itself.
    let sha = crate::annotate::from_message(message)
        .upstream_shas
        .into_iter()
        .last()?;
    Some(crate::config::upstream_url(&sha))
}

/// The merge commit message for bringing `commits` (oldest first) from `branch` into `into`.
pub fn merge_message(branch: &str, into: &str, commits: &[git::RangeCommit]) -> String {
    let mut m = format!("Merge {branch} into {into}\n\n");
    m.push_str(&format!(
        "{} commit{} merged:\n\n",
        commits.len(),
        if commits.len() == 1 { "" } else { "s" }
    ));
    for c in commits {
        m.push_str(&format!(
            "{} {}\n",
            git::short(&c.commit.sha),
            crate::text::subject_line(&c.commit.subject)
        ));
        if let Some(link) = provenance_link(&c.body) {
            m.push_str(&format!("    {link}\n"));
        }
    }
    m
}

/// Merge `branch` into the checked-out branch with `git merge --no-ff`. `base` is the commit the
/// branch was tested on, when known, to flag a merge whose result was not the tree that was built.
pub fn merge(repo: &Path, branch: &str, base: Option<&str>) -> Result<Merged> {
    if let Some(why) = blocker(repo)? {
        bail!("not merging {branch}: {why}");
    }
    let into = current_branch(repo)?;
    let tip = git::resolve(repo, branch)?;
    let before = git::head(repo)?;
    if git::is_ancestor(repo, &tip, &before)? {
        bail!("{branch} is already merged into {into}");
    }
    let mut commits = git::log_range(repo, &format!("{before}..{tip}"))?;
    commits.reverse();
    let untested = match base {
        Some(b) => git::resolve(repo, b)? != before,
        None => false,
    };
    let message = merge_message(branch, &into, &commits);
    let head = gate::merge_into_head(repo, branch, &message)?;
    Ok(Merged {
        into,
        head,
        commits: commits.len(),
        untested,
    })
}

/// The run name for verdicts against `base` (`base-<first 12 hex>`): a moved base wants a fresh run.
pub fn run_name_for(base: &str) -> String {
    format!("base-{}", git::short(base))
}

/// The branch that records the integrated chain (`gate::ns::CHAIN`): each `K` (keep working) after
/// a green integrate moves it to the integrated head, so it holds every batch integrated so far,
/// stacked in order, and nothing that was not integrated.
pub const CHAIN: &str = ns::CHAIN;

/// The chain head, when the chain branch exists and is strictly ahead of `base` (that is, `base` is
/// an ancestor of it and not the same commit). A chain that `base` already contains, or that does
/// not descend from it, is not returned.
pub fn chain_head(repo: &Path, base: &str) -> Result<Option<String>> {
    let Ok(tip) = git::resolve(repo, &ns::full(CHAIN)) else {
        return Ok(None);
    };
    let base = git::resolve(repo, base)?;
    if tip != base && git::is_ancestor(repo, &base, &tip)? {
        Ok(Some(tip))
    } else {
        Ok(None)
    }
}

/// Move the chain branch to `sha`, creating it when absent.
pub fn set_chain(repo: &Path, sha: &str) -> Result<()> {
    gate::place_branch(repo, CHAIN, sha, "keep working")?.ok()?;
    Ok(())
}

/// The state of the chain against the checked-out branch: its tip and the commits it holds that
/// HEAD does not (merges excluded), or `None` when there is no chain branch.
pub fn chain_pending(repo: &Path) -> Result<Option<(String, usize)>> {
    let Ok(tip) = git::resolve(repo, &ns::full(CHAIN)) else {
        return Ok(None);
    };
    let head = git::head(repo)?;
    let n = git::log_range(repo, &format!("{head}..{tip}"))?.len();
    Ok(Some((tip, n)))
}
