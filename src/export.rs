// Patch export: carry a chosen set of commits onto a base, reverts and picks alike, and write the result
// as a `git format-patch` series that applies to that base.
//
// The commits are applied in a throwaway work tree, each as its own commit: reverts first, newest first
// (a later commit built on an earlier one is reverted before it), then picks in upstream order, oldest
// first. In the default stacked mode every commit lands on top of the ones before it, so the series is
// cumulative and applies with `git am` in order. In independent mode each commit is applied alone onto
// the base, so every patch applies to the base by itself (and two patches may conflict with each other).
// A commit that conflicts is backed out and recorded, and the export carries on with the rest; nothing
// is built (`integrate` is the build check for a stack).
//
// Conflict resolution is not attempted here. gitomic's patch module (merge-tree replay with recorded
// hunk decisions) is the planned route for that, with the browser's resolve screen on top.

use anyhow::{Context, Result};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::annotate::{self, CveIndex};
use crate::git::{self, Direction, StackStep};
use crate::worktree::Worktree;

/// One commit to carry, and which way.
#[derive(Debug, Clone)]
pub struct Item {
    pub sha: String,
    pub direction: Direction,
    /// Extra paragraph for the patch's commit message (for example the CVE a revert removes).
    pub note: Option<String>,
}

/// What happened to one item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Applied; the patch file holding it.
    Written(PathBuf),
    /// Applied with no change (a pick already present, a revert already undone).
    Empty,
    /// Did not apply; the conflicting paths.
    Conflict(Vec<String>),
    /// A pick of a commit the base already contains.
    InBase,
}

/// One item with its subject and outcome, in application order.
#[derive(Debug, Clone)]
pub struct Step {
    pub item: Item,
    pub short: String,
    pub subject: String,
    pub outcome: Outcome,
}

/// What an export asks for.
pub struct Config {
    pub repo: PathBuf,
    pub base: String,
    pub items: Vec<Item>,
    /// Directory the patches are written into (created; expected empty).
    pub out_dir: PathBuf,
    /// Apply each item alone onto the base instead of stacking.
    pub independent: bool,
    /// In stacked mode, leave the stack as this branch (created or moved) when anything was written,
    /// one commit per patch, ready for `integrate --stack` and for dropping commits.
    pub branch: Option<String>,
    /// CVE index; when given, a revert's message names the CVEs its target introduces and a pick's the
    /// CVEs it fixes, unless the item already carries a note.
    pub cves: Option<CveIndex>,
}

/// The result of an export.
pub struct Export {
    pub base: String,
    pub out_dir: PathBuf,
    pub steps: Vec<Step>,
    /// The whole stacked series as one mbox (`series.mbox`), when anything was written in stacked mode.
    pub series: Option<PathBuf>,
    /// The branch left holding the stack, when one was asked for and anything was written.
    pub branch: Option<String>,
}

impl Export {
    /// Number of patches written.
    pub fn written(&self) -> usize {
        self.steps
            .iter()
            .filter(|s| matches!(s.outcome, Outcome::Written(_)))
            .count()
    }

    /// Number of items that conflicted.
    pub fn conflicts(&self) -> usize {
        self.steps
            .iter()
            .filter(|s| matches!(s.outcome, Outcome::Conflict(_)))
            .count()
    }
}

/// A timestamped directory name under `parent` for one export (`YYYYMMDD-HHMMSS`, UTC).
pub fn stamped_dir(parent: &Path) -> PathBuf {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let day = crate::catalog::format_date(now).replace('-', "");
    let secs = now.rem_euclid(86_400);
    parent.join(format!(
        "{day}-{:02}{:02}{:02}",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    ))
}

/// Run the export described by `cfg`.
pub fn run(cfg: &Config) -> Result<Export> {
    let repo = &cfg.repo;
    let base = git::resolve(repo, &cfg.base)?;

    // Split, classify against the base, and order.
    let mut steps: Vec<Step> = Vec::new();
    let mut reverts: Vec<String> = Vec::new();
    let mut picks: Vec<String> = Vec::new();
    let mut by_sha: std::collections::HashMap<String, Item> = std::collections::HashMap::new();
    for it in &cfg.items {
        let sha = git::resolve(repo, &it.sha)?;
        // A commit given twice is carried once, the first way it was given.
        if by_sha.contains_key(&sha) || steps.iter().any(|s| s.item.sha == sha) {
            continue;
        }
        let in_base = git::is_ancestor(repo, &sha, &base)?;
        let item = Item {
            sha: sha.clone(),
            ..it.clone()
        };
        let skip = match (it.direction, in_base) {
            (Direction::Pick, true) => Some(Outcome::InBase),
            // A revert of a commit outside the base is still attempted: vendor trees often carry an
            // upstream change under another sha (the sweep's `already_applied`), and reversing the
            // upstream commit's patch removes that copy. When the change is absent the result is empty.
            _ => None,
        };
        match skip {
            Some(outcome) => steps.push(step(repo, item, outcome)?),
            None => {
                match it.direction {
                    Direction::Pick => picks.push(sha.clone()),
                    Direction::Revert => reverts.push(sha.clone()),
                }
                by_sha.insert(sha, item);
            }
        }
    }
    let mut order = order_reverts(repo, &base, &reverts)?;
    order.extend(git::order_oldest_first(repo, &base, &picks)?);

    std::fs::create_dir_all(&cfg.out_dir)
        .with_context(|| format!("creating {}", cfg.out_dir.display()))?;
    let wt_path = git::common_dir(repo)?
        .join("benos-kernel-tool")
        .join("export")
        .join("worktree");
    if let Some(parent) = wt_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let wt = Worktree::create(repo, &wt_path, &base)?;

    let mut applied: Vec<Step> = Vec::new();
    let mut number = 1usize;
    for sha in order {
        let item = by_sha
            .remove(&sha)
            .expect("ordered sha comes from the item set");
        if cfg.independent {
            git::reset_to(wt.path(), &base)?;
        }
        let mut item = item;
        if item.note.is_none() {
            if let Some(idx) = &cfg.cves {
                let ann = annotate::annotate_commit(repo, &item.sha, Some(idx))?;
                item.note = cve_note(item.direction, &ann.cve_fixes, &ann.cve_introduces);
            }
        }
        let msg = commit_message(repo, &item.sha, item.direction, item.note.as_deref())?;
        let outcome = match git::stack_commit(wt.path(), &item.sha, item.direction, &msg)? {
            StackStep::Committed if cfg.independent => {
                let files = git::format_patch(wt.path(), &base, &cfg.out_dir, number)?;
                number += 1;
                Outcome::Written(files.into_iter().next().unwrap_or_default())
            }
            // Stacked: the file name is filled in once the whole series is written.
            StackStep::Committed => Outcome::Written(PathBuf::new()),
            StackStep::Empty => Outcome::Empty,
            StackStep::Conflict { files } => Outcome::Conflict(files),
        };
        applied.push(step(repo, item, outcome)?);
    }

    let mut series = None;
    let mut branch = None;
    if !cfg.independent {
        let files = git::format_patch(wt.path(), &base, &cfg.out_dir, 1)?;
        let mut files = files.into_iter();
        for s in applied.iter_mut() {
            if let Outcome::Written(p) = &mut s.outcome {
                *p = files.next().unwrap_or_default();
            }
        }
        if applied
            .iter()
            .any(|s| matches!(s.outcome, Outcome::Written(_)))
        {
            let path = cfg.out_dir.join("series.mbox");
            std::fs::write(&path, git::format_patch_stdout(wt.path(), &base)?)
                .with_context(|| format!("writing {}", path.display()))?;
            series = Some(path);
            if let Some(name) = &cfg.branch {
                crate::gate::place_branch(repo, name, &git::worktree_head(wt.path())?, "export")?
                    .ok()?;
                branch = Some(name.clone());
            }
        }
    }
    drop(wt);

    // Skipped-before-apply items last, so the summary reads in application order first.
    applied.extend(steps);
    let export = Export {
        base,
        out_dir: cfg.out_dir.clone(),
        steps: applied,
        series,
        branch,
    };
    let summary = cfg.out_dir.join("SUMMARY.txt");
    std::fs::write(&summary, summary_text(&export, cfg.independent))
        .with_context(|| format!("writing {}", summary.display()))?;
    Ok(export)
}

fn step(repo: &Path, item: Item, outcome: Outcome) -> Result<Step> {
    let c = git::describe(repo, &item.sha)?;
    Ok(Step {
        item,
        short: c.short,
        subject: c.subject,
        outcome,
    })
}

/// What the export settled for the base itself: picks applied directly onto it (in a stacked
/// export, those before the first patch was written; in an independent one, all), as
/// `(sha, status, conflicting files)`. An empty pick is already present on the base; a conflicting
/// one does not apply to it. A pick met on top of other picks is left out: its outcome depends on
/// the stack, not on the base, and recording it would blame it for another commit's change.
pub fn base_verdicts(
    e: &Export,
    independent: bool,
) -> Vec<(String, crate::results::Status, Vec<String>)> {
    use crate::results::Status;
    let mut on_base = true;
    let mut out = Vec::new();
    for s in &e.steps {
        if s.item.direction == Direction::Pick && s.outcome == Outcome::InBase {
            // The commit itself is in the base's history: present whatever the stack holds.
            out.push((s.item.sha.clone(), Status::AlreadyApplied, Vec::new()));
        } else if on_base && s.item.direction == Direction::Pick {
            match &s.outcome {
                Outcome::Empty => {
                    out.push((s.item.sha.clone(), Status::AlreadyApplied, Vec::new()))
                }
                Outcome::Conflict(files) => {
                    out.push((s.item.sha.clone(), Status::Conflict, files.clone()))
                }
                Outcome::Written(_) | Outcome::InBase => {}
            }
        }
        if matches!(s.outcome, Outcome::Written(_)) && !independent {
            on_base = false;
        }
    }
    out
}

/// `reverts` in the order to revert them on `base`: newest first by ancestry, so a commit built
/// on another is reverted before it. An upstream commit the tree carries under another sha is
/// ordered in the place of that copy (`survey::tree_copy`), so the tree commits built on the copy
/// (a follow-up fix still using what it added) are reverted before it. A copy given itself is
/// ordered as itself. Used by every flow that stacks reverts (export, the secure worker).
pub fn order_reverts(repo: &Path, base: &str, reverts: &[String]) -> Result<Vec<String>> {
    let stand_in: std::collections::HashMap<String, String> = reverts
        .iter()
        .filter(|sha| !git::is_ancestor(repo, sha, base).unwrap_or(true))
        .filter_map(|sha| crate::survey::tree_copy(repo, base, sha).map(|copy| (copy, sha.clone())))
        .filter(|(copy, _)| !reverts.contains(copy))
        .collect();
    let proxies: Vec<String> = reverts
        .iter()
        .map(|sha| {
            stand_in
                .iter()
                .find(|(_, s)| *s == sha)
                .map(|(copy, _)| copy.clone())
                .unwrap_or_else(|| sha.clone())
        })
        .collect();
    Ok(git::order_newest_first(repo, &proxies)?
        .into_iter()
        .map(|p| stand_in.get(&p).cloned().unwrap_or(p))
        .collect())
}

/// The message of a commit toboggan carries onto a stack, used by every path that creates one
/// (export, integrate, squish, secure). A pick keeps the original message and appends
/// `(cherry picked from commit <sha>)`; a revert gets git's revert form. `note` (a CVE note, see
/// `cve_note`) is appended as its own paragraph. The original author and date are kept by
/// `git::stack_commit`, not here.
pub fn commit_message(
    repo: &Path,
    sha: &str,
    direction: Direction,
    note: Option<&str>,
) -> Result<String> {
    let mut msg = match direction {
        Direction::Pick => format!(
            "{}\n\n(cherry picked from commit {sha})",
            git::message(repo, sha)?.trim_end()
        ),
        Direction::Revert => format!(
            "Revert \"{}\"\n\nThis reverts commit {sha}.",
            git::describe(repo, sha)?.subject
        ),
    };
    if let Some(note) = note {
        let _ = write!(msg, "\n\n{}", note.trim());
    }
    msg.push('\n');
    Ok(msg)
}

/// The CVE note for a commit carried `direction`: for a pick, the CVEs it fixes (`fixes`); for a
/// revert, the CVEs its target introduced (`introduces`).
pub fn cve_note(direction: Direction, fixes: &[String], introduces: &[String]) -> Option<String> {
    match direction {
        Direction::Pick => pick_note(fixes),
        Direction::Revert => revert_note(introduces),
    }
}

/// The note a revert carries for the CVEs its target introduced.
fn revert_note(cves: &[String]) -> Option<String> {
    if cves.is_empty() {
        None
    } else {
        Some(format!(
            "The reverted commit introduces {}; it is reverted until the fix is backported.",
            cves.join(", ")
        ))
    }
}

/// The note a pick carries for the CVEs it fixes.
fn pick_note(cves: &[String]) -> Option<String> {
    if cves.is_empty() {
        None
    } else {
        Some(format!("Fixes {}.", cves.join(", ")))
    }
}

/// Plain-text summary written next to the patches and printed by the subcommand.
pub fn summary_text(e: &Export, independent: bool) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "base {}  mode {}  written {}  conflicts {}",
        crate::git::short(&e.base),
        if independent {
            "independent (each patch applies to the base alone)"
        } else {
            "stacked (apply in order with git am)"
        },
        e.written(),
        e.conflicts()
    );
    for st in &e.steps {
        let dir = match st.item.direction {
            Direction::Pick => "pick  ",
            Direction::Revert => "revert",
        };
        let what = match &st.outcome {
            Outcome::Written(p) => p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            Outcome::Empty => match st.item.direction {
                Direction::Pick => "empty (already present: nothing to pick)".into(),
                Direction::Revert => "empty (not present: nothing to revert)".into(),
            },
            Outcome::Conflict(files) => format!("CONFLICT: {}", files.join(", ")),
            Outcome::InBase => "skipped: already in the base".into(),
        };
        let _ = writeln!(s, "{dir} {}  {}  -> {what}", st.short, st.subject);
    }
    if let Some(p) = &e.series {
        let _ = writeln!(s, "series: {}", p.display());
    }
    if let Some(b) = &e.branch {
        let _ = writeln!(
            s,
            "branch: {b}  (build it: toboggan integrate --stack {b}; drop a commit: \
             git switch {b} && gitomic drop <sha>)"
        );
    }
    s
}

/// The default branch name for an export written to `out_dir`: `toboggan/<out_dir's name>`.
pub fn default_branch(out_dir: &Path) -> String {
    let leaf = out_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "export".into());
    crate::gate::ns::branch(&leaf)
}
