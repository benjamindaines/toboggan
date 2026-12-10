// Merge a tested side branch into the checked-out branch with a real merge commit (`git merge --no-ff`),
// keeping every merged commit with its own author, date and message.
//
// The merge commit itself carries the identity and date of whoever runs it. Its message names the
// branch and lists every commit merged, one per line as `<short sha> <subject>` (the subject
// abbreviated per `text::subject_line`), each followed by an indented link to the commit's source
// write-up when one is known (`provenance_link`). Forgejo also renders each short sha as a link to
// the commit in the repository.
//
// The repository write goes through `gate::merge_into_head`, which refuses a detached HEAD and an
// operation in progress, computes the merge from commits alone (the work tree has no say in it),
// carries uncommitted edits across, and changes nothing when the merge conflicts. Nothing is
// pushed; the merge is undone with `git reset --hard ORIG_HEAD` until the user pushes it.

use anyhow::{bail, Result};
use std::collections::HashSet;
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
    /// Whether the merged tree is one no build has passed (merged with `allow_untested`).
    pub untested: bool,
    /// Branches retired to the attic after the merge, because the checked-out branch now holds
    /// them (docs/verbs.md M4).
    pub retired: Vec<String>,
    /// What became of uncommitted edits in the work tree.
    pub edits: gate::Edits,
}

impl Merged {
    /// One line on uncommitted edits for the user, `None` when there were none.
    pub fn edits_note(&self) -> Option<String> {
        match &self.edits {
            gate::Edits::None => None,
            gate::Edits::Kept(n) => Some(format!("{n} uncommitted edit(s) kept on top")),
            gate::Edits::SetAside { stash, paths } => {
                let shown: Vec<&str> = paths.iter().take(5).map(String::as_str).collect();
                Some(format!(
                    "uncommitted edits to {}{} clash with the merged commits and were set aside \
                     as stash \"{stash}\" (git stash pop brings them back)",
                    shown.join(", "),
                    if paths.len() > 5 { ", ..." } else { "" }
                ))
            }
        }
    }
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

/// Whether merging `branch` into `head` yields a tree a build has passed: a squish or integrate
/// run built its tip, and `head` is an ancestor of it, so the merge commit's tree is the tip's.
pub fn tested(repo: &Path, branch: &str, head: &str) -> Result<bool> {
    let tip = git::resolve(repo, branch)?;
    Ok(crate::squish::was_built(repo, &tip) && git::is_ancestor(repo, head, &tip)?)
}

/// Merge `branch` into the checked-out branch as a merge commit (`gate::merge_into_head`), then
/// retire what the checked-out branch now holds (`retire_merged`). A merge whose tree no build has
/// passed is refused unless `allow_untested` (docs/verbs.md M5).
pub fn merge(repo: &Path, branch: &str, allow_untested: bool) -> Result<Merged> {
    if let Some(why) = blocker(repo)? {
        bail!("not merging {branch}: {why}");
    }
    let into = current_branch(repo)?;
    let tip = git::resolve(repo, branch)?;
    let before = git::head(repo)?;
    if git::is_ancestor(repo, &tip, &before)? {
        bail!("{branch} is already merged into {into}");
    }
    let untested = !tested(repo, branch, &before)?;
    if untested && !allow_untested {
        bail!(
            "not merging {branch}: no build has passed the tree the merge would make ({into} is \
             not an ancestor of a built {branch}); integrate first, or merge with --untested to \
             take it as it is"
        );
    }
    let mut commits = git::log_range(repo, &format!("{before}..{tip}"))?;
    commits.reverse();
    let message = merge_message(branch, &into, &commits);
    let done = gate::merge_into_head(repo, branch, &message)?;
    let retired = retire_merged(repo)?;
    Ok(Merged {
        into,
        head: done.head,
        commits: commits.len(),
        untested,
        retired,
        edits: done.edits,
    })
}

/// The changes the newest integrate pass dropped (breaks and conflicts), by the commit each
/// carries and its direction (`pending::change_of`): approved state, so a branch whose only
/// commits missing from the checked-out branch are these counts as merged. A dropped revert of a
/// commit approves only the revert, never a pick of the same commit. A record from before the
/// direction was kept counts as a revert when its subject is one.
pub fn approved_drops(repo: &Path) -> HashSet<(String, git::Direction)> {
    use crate::integrate::Outcome as O;
    let Ok(dir) = crate::integrate::browser_dir(repo) else {
        return HashSet::new();
    };
    crate::integrate::load_records(&dir)
        .into_iter()
        .filter(|r| matches!(r.outcome, O::Breaks | O::Conflict))
        .map(|r| {
            let dir = r
                .direction
                .unwrap_or(if r.subject.starts_with("Revert \"") {
                    git::Direction::Revert
                } else {
                    git::Direction::Pick
                });
            (r.source.unwrap_or(r.commit), dir)
        })
        .collect()
}

/// Retire to the attic every batch and result the checked-out branch holds: each commit of it is
/// in HEAD (as itself or a patch-identical copy) or was dropped by the newest integrate. The chain,
/// the preview and checked-out branches are left alone. Returns the branches retired.
pub fn retire_merged(repo: &Path) -> Result<Vec<String>> {
    let head = git::head(repo)?;
    let approved = approved_drops(repo);
    let stamp = crate::export::stamped_dir(Path::new(""))
        .to_string_lossy()
        .into_owned();
    let mut retired = Vec::new();
    for b in git::branches_under(repo, ns::BRANCH_PREFIX)? {
        if !(ns::is_batch(&b) || ns::is_result(&b)) {
            continue;
        }
        let left = git::log_unmerged(repo, &head, &b)?;
        let held = left
            .iter()
            .all(|c| approved.contains(&crate::pending::change_of(&c.body, &c.commit.sha)));
        if !held {
            continue;
        }
        if let gate::Outcome::Applied { .. } = gate::retire_branch(repo, &b, &stamp)? {
            retired.push(b);
        }
    }
    Ok(retired)
}

/// The newest integrate result a build has passed: a live `toboggan/squish-<stamp>` branch
/// (not the preview) whose tip a squish run built, newest by commit date; as (branch, tip).
pub fn newest_result(repo: &Path) -> Result<Option<(String, String)>> {
    let mut best: Option<(i64, String, String)> = None;
    for b in git::branches_under(repo, ns::BRANCH_PREFIX)? {
        if !ns::is_result(&b) {
            continue;
        }
        let tip = git::resolve(repo, &b)?;
        if !crate::squish::was_built(repo, &tip) {
            continue;
        }
        let date = git::git_out(repo, &["log", "-n1", "--format=%ct", &tip])?
            .trim()
            .parse::<i64>()
            .unwrap_or(0);
        if best.as_ref().is_none_or(|(d, _, _)| date > *d) {
            best = Some((date, b, tip));
        }
    }
    Ok(best.map(|(_, b, t)| (b, t)))
}

/// Where the combine steps (squish, integrate, a merge's integrate) start: the newest built result
/// when the checked-out branch is an ancestor of it (integrate advanced the base there,
/// docs/verbs.md I3), else the checked-out branch, with that result as an extra first layer when
/// the checked-out branch does not hold it (the work branch moved since). As (base, extra layer).
pub fn combine_base(repo: &Path) -> Result<(String, Option<String>)> {
    let head = git::head(repo)?;
    let Some((branch, tip)) = newest_result(repo)? else {
        return Ok(("HEAD".into(), None));
    };
    if git::is_ancestor(repo, &head, &tip)? {
        Ok((branch, None))
    } else if git::is_ancestor(repo, &tip, &head)? {
        Ok(("HEAD".into(), None))
    } else {
        Ok(("HEAD".into(), Some(branch)))
    }
}

/// Batch commits the result at `tip` does not hold, leaving out the newest integrate's approved
/// drops: what a merge would have to integrate first (docs/verbs.md M1, M2).
pub fn unintegrated(repo: &Path, tip: &str) -> Result<usize> {
    let approved = approved_drops(repo);
    let mut n = 0;
    for b in git::branches_under(repo, ns::BRANCH_PREFIX)? {
        if !ns::is_batch(&b) {
            continue;
        }
        n += git::log_unmerged(repo, tip, &b)?
            .iter()
            .filter(|c| !approved.contains(&crate::pending::change_of(&c.body, &c.commit.sha)))
            .count();
    }
    Ok(n)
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
