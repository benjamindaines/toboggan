// Squish: flatten a set of batches (the `toboggan/*` exports) into one new linear branch on a base,
// by replaying every distinct commit they carry, de-duplicated, as a discrete commit with its own
// author and message. Issue #2 holds the design; this is its `replay` mode, the kernel default.
// docs/verbs.md is the contract: squish is the one combine mechanism, and integrate and merge take
// their content from it (S1-S10, I1-I6, M1-M5 there).
//
// Plan. Each branch contributes `base..branch` less what the base already holds as a patch-identical
// copy (`git log --cherry-pick --right-only`), oldest first, in the branch's own order: every stack
// was built by `integrate` in that order, and the upstream commit dates of ACK are not a usable
// timeline (LTS merges carry years-old dates beside new ANDROID commits). Layers are taken in the
// given order (left to right) or reversed (right to left). A commit is the same change as an earlier
// one when it is the same commit, when both record the same source (the last `(cherry picked from
// commit X)` or `This reverts commit X.` line, see `pending::provenance`), or when their patch ids
// match. A duplicate keeps the position of its first appearance, so nothing that depends on it moves
// ahead of it; when the two copies differ (the same upstream commit resolved two ways), the copy from
// the layer applied later wins and the other is recorded as the loser. Sources are never moved, so a
// loser stays on its branch.
//
// Branches far from the base are refused by construction: a branch carrying more than `max_unique`
// commits the base lacks (the whole of android12-5.10, for instance) is excluded unless
// `include_divergent` is set, as is a branch with no history in common with the base.
//
// Run. The plan is replayed in a throwaway work tree on the base. The first conflict halts the run
// and the report names the conflicting files and the commits already replayed that touched them; a
// build command, when given, builds the result once and a failure halts likewise. Only a run that
// applies (and, with a build command, builds) writes the new branch, which must not exist yet (the
// preview, `gate::ns::PREVIEW`, is moved instead); no source branch is touched and nothing is
// pushed. Every run writes its report under
// `<git-common-dir>/benos-kernel-tool/squish/<into>/report.txt`.

use anyhow::{bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::build::{self, BuildOutcome};
use crate::git::{self, Direction};
use crate::stack::Step as ApplyStep;
use crate::worktree::Worktree;

/// Which layer wins a collision between two versions of the same change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// The first branch is the bottom layer; the last branch is applied last and wins.
    LeftToRight,
    /// The mirror: the last branch is the bottom layer; the first branch wins.
    RightToLeft,
}

/// What a squish asks for.
pub struct Config {
    pub repo: PathBuf,
    /// The base the new branch starts from.
    pub base: String,
    /// The branches to squish, left to right. Empty: every `toboggan/*` branch but `into`.
    pub branches: Vec<String>,
    /// The new branch.
    pub into: String,
    pub order: Order,
    /// A branch with more commits than this that the base lacks is excluded.
    pub max_unique: usize,
    pub include_divergent: bool,
    /// Build command, run once on the result (`sh -c`, BKT_* exported as for the sweep).
    pub build_cmd: Option<String>,
    pub build_dir: Option<PathBuf>,
    pub timeout: Duration,
    pub max_excerpt_lines: usize,
    /// Continue past problems instead of halting: a commit that conflicts is dropped and the
    /// replay carries on; a build that breaks is bisected for the breaker (`stack::find_breaker`),
    /// which is dropped, and the rest is rebuilt. Every drop is listed in the report.
    pub keep_going: bool,
    /// Write a per-commit outcome record for every replayed item here
    /// (`integrate::records_path`), the file the browser reads to mark builds, breakers and
    /// conflicts in its list.
    pub records_dir: Option<PathBuf>,
    /// Commits to leave out, by the change each carries (its provenance source and direction, or
    /// its own sha as a pick): the newest integrate's drops, which a merge takes as approved
    /// (`merge::approved_drops`).
    pub skip: HashSet<(String, Direction)>,
}

/// Why a commit was left out of a continued replay (the shared stack reason).
pub type DropReason = crate::stack::Reason;

/// One selected branch.
#[derive(Debug, Clone)]
pub struct Layer {
    pub branch: String,
    /// Commits the branch carries that the base does not hold, oldest first.
    pub commits: Vec<String>,
    /// Why the branch was left out, when it was.
    pub excluded: Option<String>,
}

/// Another copy of a planned change, on another layer.
#[derive(Debug, Clone)]
pub struct Copy {
    pub branch: String,
    pub sha: String,
    /// Whether it makes exactly the same change (same commit or patch id) as the replayed one.
    pub identical: bool,
}

/// One change to replay.
#[derive(Debug, Clone)]
pub struct Item {
    /// The commit replayed.
    pub sha: String,
    pub short: String,
    pub subject: String,
    /// The layer it is replayed from.
    pub branch: String,
    /// The other copies found; a non-identical one lost to `sha`.
    pub copies: Vec<Copy>,
}

/// The replay plan.
#[derive(Debug, Clone)]
pub struct Plan {
    pub base: String,
    pub order: Order,
    /// Layers in the given (left-to-right) order.
    pub layers: Vec<Layer>,
    /// Changes in replay order.
    pub items: Vec<Item>,
    /// Commits left out because `Config::skip` names them, as (short sha, subject, branch).
    pub skipped: Vec<(String, String, String)>,
    /// Paths touched by changes from more than one layer, with those layers: where a conflict can
    /// land.
    pub overlaps: Vec<(String, Vec<String>)>,
}

/// Why a run stopped short of writing the branch.
#[derive(Debug, Clone)]
pub enum Halt {
    /// Item `at` did not apply on the replay so far.
    Conflict {
        at: usize,
        files: Vec<String>,
        /// Earlier replayed items (indices) that touched any of `files`.
        partners: Vec<usize>,
        /// The hunk-by-hunk examination of the failed apply, when it could be made.
        exam: Option<crate::verdict::Examination>,
    },
    /// The replayed result does not build.
    Breaks {
        code: i32,
        excerpt: String,
        log: PathBuf,
    },
    TimedOut,
    Interrupted,
}

/// What happened to one planned item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Applied,
    /// The replay so far already held the change.
    Empty,
    /// Left out by a continued replay (see `Outcome::dropped`).
    Dropped,
    /// Not reached (after a halt).
    NotReached,
}

/// The result of a run.
pub struct Outcome {
    pub plan: Plan,
    pub steps: Vec<Step>,
    pub halt: Option<Halt>,
    /// Whether the result was built (and built clean, when `halt` is `None`).
    pub built: bool,
    /// The head of the replay, when anything was applied.
    pub head: Option<String>,
    /// The branch written, on success.
    pub branch: Option<String>,
    pub report: PathBuf,
    /// Items left out by a continued replay (index into `plan.items`), in the order dropped.
    pub dropped: Vec<(usize, DropReason)>,
    /// Items whose pick conflicted but which the replay was found to carry already
    /// (`verdict::examine`), with the examination; their step is `Empty`.
    pub included: Vec<(usize, crate::verdict::Examination)>,
    /// Items whose pick conflicted but which were applied anyway (`stack::Step::note`): a
    /// recorded resolution, a whitespace-tolerant pick, or a reference tree's version.
    pub resolved: Vec<(usize, String)>,
}

/// Branch prefix the export, integrate and keep-working flows write under.
const PREFIX: &str = crate::gate::ns::BRANCH_PREFIX;

/// Continue mode's build: `stack::build_dropping_breakers` over the replay, recording each
/// commit it drops (a breaker, or a commit that conflicts once a breaker is out) and each that
/// turns out empty. An interrupt or timeout halts as in the default mode.
fn build_dropping_breakers(
    cfg: &Config,
    wt: &Worktree,
    build_dir: &Path,
    logs: &Path,
    out: &mut Outcome,
    applied: &mut Vec<crate::stack::Applied>,
) -> Result<()> {
    let cmd = cfg.build_cmd.clone().unwrap_or_default();
    let cwd = cfg
        .build_dir
        .clone()
        .unwrap_or_else(|| wt.path().to_path_buf());
    let base = out.plan.base.clone();
    let index: HashMap<String, usize> = out
        .plan
        .items
        .iter()
        .enumerate()
        .map(|(i, it)| (it.sha.clone(), i))
        .collect();
    let mut attempt = 0usize;
    let build_at = |head: &str, probe: crate::stack::Probe| -> Result<(BuildOutcome, PathBuf)> {
        attempt += 1;
        let log = logs.join(format!("squish-{attempt}.log"));
        let env = build::env(wt.path(), &base, head, build_dir);
        match probe {
            crate::stack::Probe::Whole { n } => {
                println!(
                    "squish: build {attempt}: stack of {n} ({})",
                    git::short(head)
                )
            }
            crate::stack::Probe::Bisect { n } => {
                println!(
                    "squish: build {attempt}: bisecting, bottom {n} ({})",
                    git::short(head)
                )
            }
        }
        let window = crate::progress::Window::start(logs, format!("squish build {attempt}"), 12);
        let built = build::run(&cmd, &cwd, &env, &log, cfg.timeout)?;
        drop(window);
        Ok((built, log))
    };
    let (steps, dropped, included) = (&mut out.steps, &mut out.dropped, &mut out.included);
    let items = &out.plan.items;
    let end = crate::stack::build_dropping_breakers(
        wt.path(),
        &base,
        applied,
        cfg.max_excerpt_lines,
        build_at,
        |sha| git::message(&cfg.repo, sha),
        |sha, how| {
            let i = index[sha];
            match how {
                crate::stack::Left::Dropped(reason) => {
                    if matches!(reason, DropReason::Breaks { .. } | DropReason::Known(_)) {
                        println!(
                            "squish: {} {} breaks the build; dropped",
                            items[i].short, items[i].subject
                        );
                    }
                    steps[i] = Step::Dropped;
                    dropped.push((i, reason));
                }
                crate::stack::Left::Empty => steps[i] = Step::Empty,
                crate::stack::Left::Included(exam) => {
                    steps[i] = Step::Empty;
                    included.push((i, exam));
                }
            }
            Ok(())
        },
    )?;
    match end {
        crate::stack::End::Built => {
            out.head = applied.last().map(|a| a.head.clone());
            out.built = out.head.is_some();
        }
        crate::stack::End::Stopped(BuildOutcome::TimedOut) => out.halt = Some(Halt::TimedOut),
        crate::stack::End::Stopped(_) => out.halt = Some(Halt::Interrupted),
    }
    Ok(())
}

/// Build the replay plan; nothing is written.
pub fn plan(cfg: &Config) -> Result<Plan> {
    let base = git::resolve(&cfg.repo, &cfg.base)
        .with_context(|| format!("resolving base {}", cfg.base))?;
    let names: Vec<String> = if cfg.branches.is_empty() {
        // Squish combines batches (docs/verbs.md S1): results, the preview and the chain carry
        // copies of batch commits, not choices of their own.
        git::branches_under(&cfg.repo, PREFIX)?
            .into_iter()
            .filter(|b| *b != cfg.into && crate::gate::ns::is_batch(b))
            .collect()
    } else {
        cfg.branches.clone()
    };
    if names.is_empty() {
        bail!("no branches to squish: none given and no {PREFIX}* batch branches");
    }

    // Branches checked out in a work tree: the checked-out one is the base itself, and a
    // continued run must not retire any of them (their HEADs would name a deleted branch).
    let checked_out = git::checked_out_branches(&cfg.repo)?;
    // A base ahead of the checked-out branch (the newest integrate result) carries copies of
    // batch commits, possibly resolved another way than the batch's own copy: a commit whose
    // source the base already carries in the same direction is not replayed again (a revert of a
    // commit the base picked is a change of its own).
    let head = git::head(&cfg.repo)?;
    let carried: HashSet<(String, Direction)> = if head != base {
        git::log_range(&cfg.repo, &format!("{head}..{base}"))?
            .iter()
            .filter_map(|c| crate::pending::provenance(&c.body))
            .collect()
    } else {
        HashSet::new()
    };
    let mut layers = Vec::new();
    for name in names {
        let tip = git::resolve(&cfg.repo, &name).with_context(|| format!("resolving {name}"))?;
        let mut layer = Layer {
            branch: name.clone(),
            commits: Vec::new(),
            excluded: None,
        };
        if checked_out.contains(&crate::gate::ns::full(&name)) {
            layer.excluded = Some("checked out (squished onto, not replayed)".into());
            layers.push(layer);
            continue;
        }
        if git::merge_base(&cfg.repo, &base, &tip).is_err() {
            layer.excluded = Some("no history in common with the base".into());
            layers.push(layer);
            continue;
        }
        let unique = git::count(&cfg.repo, &format!("{base}..{tip}"))?;
        if unique > cfg.max_unique && !cfg.include_divergent {
            layer.excluded = Some(format!(
                "{unique} commits the base lacks (limit {}; --include-divergent overrides)",
                cfg.max_unique
            ));
            layers.push(layer);
            continue;
        }
        let mut commits = git::log_unmerged(&cfg.repo, &base, &tip)?;
        commits.reverse();
        layer.commits = commits
            .into_iter()
            .filter(|c| crate::pending::provenance(&c.body).is_none_or(|k| !carried.contains(&k)))
            .map(|c| c.commit.sha)
            .collect();
        layers.push(layer);
    }

    let mut applied: Vec<&Layer> = layers.iter().filter(|l| l.excluded.is_none()).collect();
    if cfg.order == Order::RightToLeft {
        applied.reverse();
    }

    let mut items: Vec<Item> = Vec::new();
    let mut skipped: Vec<(String, String, String)> = Vec::new();
    let mut by_sha: HashMap<String, usize> = HashMap::new();
    let mut by_source: HashMap<(String, bool), usize> = HashMap::new();
    let mut by_patch: HashMap<String, usize> = HashMap::new();
    let mut patch_of: HashMap<String, Option<String>> = HashMap::new();
    let mut patch = |sha: &str| -> Result<Option<String>> {
        if let Some(p) = patch_of.get(sha) {
            return Ok(p.clone());
        }
        let p = git::patch_id(&cfg.repo, sha)?;
        patch_of.insert(sha.to_string(), p.clone());
        Ok(p)
    };
    for layer in applied {
        for sha in &layer.commits {
            if let Some(&i) = by_sha.get(sha) {
                if items[i].branch != layer.branch {
                    items[i].copies.push(Copy {
                        branch: layer.branch.clone(),
                        sha: sha.clone(),
                        identical: true,
                    });
                }
                continue;
            }
            let msg = git::message(&cfg.repo, sha)?;
            let source = crate::pending::provenance(&msg).map(|(s, d)| (s, d == Direction::Pick));
            let key = crate::pending::change_of(&msg, sha);
            if cfg.skip.contains(&key) {
                let c = git::describe(&cfg.repo, sha)?;
                skipped.push((c.short, c.subject, layer.branch.clone()));
                continue;
            }
            let pid = patch(sha)?;
            let found = source
                .as_ref()
                .and_then(|k| by_source.get(k).copied())
                .or_else(|| pid.as_ref().and_then(|p| by_patch.get(p).copied()));
            match found {
                Some(i) => {
                    let identical = pid.is_some() && patch(&items[i].sha)? == pid;
                    by_sha.insert(sha.clone(), i);
                    if identical {
                        items[i].copies.push(Copy {
                            branch: layer.branch.clone(),
                            sha: sha.clone(),
                            identical: true,
                        });
                    } else {
                        // A later layer wins: its copy takes the slot, the earlier is the loser.
                        let c = git::describe(&cfg.repo, sha)?;
                        let item = &mut items[i];
                        item.copies.push(Copy {
                            branch: std::mem::replace(&mut item.branch, layer.branch.clone()),
                            sha: std::mem::replace(&mut item.sha, sha.clone()),
                            identical: false,
                        });
                        item.short = c.short;
                        item.subject = c.subject;
                    }
                    if let Some(p) = pid {
                        by_patch.entry(p).or_insert(i);
                    }
                }
                None => {
                    let c = git::describe(&cfg.repo, sha)?;
                    let i = items.len();
                    items.push(Item {
                        sha: sha.clone(),
                        short: c.short,
                        subject: c.subject,
                        branch: layer.branch.clone(),
                        copies: Vec::new(),
                    });
                    by_sha.insert(sha.clone(), i);
                    if let Some(k) = source {
                        by_source.insert(k, i);
                    }
                    if let Some(p) = pid {
                        by_patch.insert(p, i);
                    }
                }
            }
        }
    }

    let mut touched: HashMap<String, Vec<String>> = HashMap::new();
    for item in &items {
        for path in git::changed_paths(&cfg.repo, &item.sha)? {
            let v = touched.entry(path).or_default();
            if !v.contains(&item.branch) {
                v.push(item.branch.clone());
            }
        }
    }
    let mut overlaps: Vec<(String, Vec<String>)> =
        touched.into_iter().filter(|(_, v)| v.len() > 1).collect();
    overlaps.sort();

    Ok(Plan {
        base,
        order: cfg.order,
        layers,
        items,
        skipped,
        overlaps,
    })
}

/// The run directory for squishing into `into`.
pub fn run_dir(repo: &Path, into: &str) -> Result<PathBuf> {
    Ok(git::common_dir(repo)?
        .join("benos-kernel-tool")
        .join("squish")
        .join(into.replace('/', "_")))
}

/// The file in a squish run directory naming the commit its build compiled successfully.
const BUILT_FILE: &str = "built";

/// Whether any squish (or integrate) run recorded a green build of exactly `sha`.
pub fn was_built(repo: &Path, sha: &str) -> bool {
    let Ok(common) = git::common_dir(repo) else {
        return false;
    };
    let Ok(entries) = std::fs::read_dir(common.join("benos-kernel-tool").join("squish")) else {
        return false;
    };
    entries
        .flatten()
        .any(|e| std::fs::read_to_string(e.path().join(BUILT_FILE)).is_ok_and(|t| t.trim() == sha))
}

/// The file in a squish run directory listing the batches the result combines, as
/// `<branch> <tip>` lines.
const BATCHES_FILE: &str = "batches";

/// The batches `branch`'s squish combined, with the tips they had then; empty when not recorded.
pub fn combined_batches(repo: &Path, branch: &str) -> Vec<(String, String)> {
    let Ok(dir) = run_dir(repo, branch) else {
        return Vec::new();
    };
    std::fs::read_to_string(dir.join(BATCHES_FILE))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_once(' '))
        .map(|(b, t)| (b.to_string(), t.trim().to_string()))
        .collect()
}

/// Retire to the attic every live result other than `into` that `head` descends from.
fn retire_superseded(repo: &Path, into: &str, head: &str) -> Result<()> {
    let stamp = crate::export::stamped_dir(Path::new(""))
        .to_string_lossy()
        .into_owned();
    for b in git::branches_under(repo, PREFIX)? {
        if b == into || !crate::gate::ns::is_result(&b) {
            continue;
        }
        let tip = git::resolve(repo, &b)?;
        if !git::is_ancestor(repo, &tip, head)? {
            continue;
        }
        match crate::gate::retire_branch(repo, &b, &stamp)? {
            crate::gate::Outcome::Refused { reason, .. } => {
                println!("squish: {b} kept: {reason}")
            }
            _ => println!(
                "squish: {b} superseded, retired (kept as {})",
                crate::gate::ns::attic(&b, &stamp)
            ),
        }
    }
    Ok(())
}

/// The commit `branch`'s squish (or integrate) run built successfully, when it did: the shared
/// build output (`shared_build_dir`) was last left holding that tree.
pub fn built_head(repo: &Path, branch: &str) -> Option<String> {
    let text = std::fs::read_to_string(run_dir(repo, branch).ok()?.join(BUILT_FILE)).ok()?;
    let sha = text.trim();
    (!sha.is_empty()).then(|| sha.to_string())
}

/// Where every squish (and every integrate started from the browser, which is one) checks out and
/// builds: `squish/shared/worktree`, exported to the build as `$BKT_WORKTREE`, and
/// `squish/shared` as `$BKT_RUNDIR`, so the build output (`$BKT_RUNDIR/out` for a build command
/// that follows the documented contract) is one directory reused run after run. The paths never
/// change, which Kbuild needs for an incremental build (it records absolute paths), so each run
/// rebuilds only what its commits touch instead of the whole kernel, and the output exists once
/// instead of once per branch. Each run's report, base and logs stay in its own directory
/// (`run_dir`). The sweep does the same with `runs/shared` (`spine::shared_dir`).
pub fn shared_build_dir(repo: &Path) -> Result<PathBuf> {
    Ok(git::common_dir(repo)?
        .join("benos-kernel-tool")
        .join("squish")
        .join("shared"))
}

/// The shared work tree in `build_dir`, reset to `base` (kept, not removed, after the run). A
/// run of another live process holding it is refused rather than reset under it.
fn shared_worktree(repo: &Path, build_dir: &Path, base: &str) -> Result<Worktree> {
    let path = build_dir.join("worktree");
    let canon = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let me = std::process::id();
    if let Some(other) = crate::active::list(repo)?
        .into_iter()
        .find(|a| a.pid != me && canon(&a.worktree) == canon(&path))
    {
        bail!(
            "another squish or integrate (pid {}, {}) is building in {}; wait for it to end",
            other.pid,
            other.command,
            path.display()
        );
    }
    Worktree::keep(repo, &path, base)
}

/// Plan and replay; write the branch when the replay applies and (with a build command) builds.
pub fn run(cfg: &Config) -> Result<Outcome> {
    let preview = cfg.into == crate::gate::ns::PREVIEW;
    if preview {
        // The preview is moved on every squish (docs/verbs.md S8), but not from under a work
        // tree that has it checked out.
        let full = crate::gate::ns::full(&cfg.into);
        if git::checked_out_branches(&cfg.repo)?.contains(&full) {
            bail!(
                "{} is checked out; check out another branch before squishing again",
                cfg.into
            );
        }
    } else if git::resolve(&cfg.repo, &format!("refs/heads/{}", cfg.into)).is_ok() {
        bail!(
            "branch {} already exists; squish writes a new branch only (delete it or pick another \
             name)",
            cfg.into
        );
    }
    build::install_sigint_forwarder();
    let plan = plan(cfg)?;
    let dir = run_dir(&cfg.repo, &cfg.into)?;
    let logs = dir.join("logs");
    std::fs::create_dir_all(&logs).with_context(|| format!("creating {}", logs.display()))?;
    let report = dir.join("report.txt");
    // The base the result was replayed on, for a later merge to compare the checked-out branch with.
    std::fs::write(dir.join("base"), format!("{}\n", plan.base))
        .with_context(|| format!("writing {}", dir.join("base").display()))?;
    let mut out = Outcome {
        steps: vec![Step::NotReached; plan.items.len()],
        plan,
        halt: None,
        built: false,
        head: None,
        branch: None,
        report,
        dropped: Vec::new(),
        included: Vec::new(),
        resolved: Vec::new(),
    };
    if out.plan.items.is_empty() {
        write_report(&out)?;
        return Ok(out);
    }

    let build_dir = shared_build_dir(&cfg.repo)?;
    let wt = shared_worktree(&cfg.repo, &build_dir, &out.plan.base)?;
    let mut paths: Vec<Option<HashSet<String>>> = vec![None; out.plan.items.len()];
    // Items applied so far, with the head after each (continue mode rebuilds from these).
    let mut applied: Vec<crate::stack::Applied> = Vec::new();
    for i in 0..out.plan.items.len() {
        if build::interrupted() {
            out.halt = Some(Halt::Interrupted);
            break;
        }
        let item = &out.plan.items[i];
        println!(
            "[{}/{}] {} {}",
            i + 1,
            out.plan.items.len(),
            item.short,
            item.subject
        );
        crate::events::progress(
            i,
            out.plan.items.len(),
            Some(&item.sha),
            Some(&format!(
                "replaying {} of {}: {}",
                i + 1,
                out.plan.items.len(),
                item.short
            )),
        );
        let msg = git::message(&cfg.repo, &item.sha)?;
        match crate::stack::apply(wt.path(), &mut applied, &item.sha, &msg)? {
            ApplyStep::Committed => out.steps[i] = Step::Applied,
            step @ (ApplyStep::Recorded | ApplyStep::Fuzzy { .. } | ApplyStep::Resolved { .. }) => {
                let line = step.note().map(|(_, l)| l).unwrap_or_default();
                println!("  {line}");
                out.steps[i] = Step::Applied;
                out.resolved.push((i, line));
            }
            ApplyStep::Empty => out.steps[i] = Step::Empty,
            ApplyStep::Included(exam) => {
                println!("  the replay already carries it: {}", exam.summary());
                out.steps[i] = Step::Empty;
                out.included.push((i, exam));
            }
            // A remembered break is dropped in either mode: building it again only rediscovers
            // the same break.
            ApplyStep::Known(entry) => {
                println!(
                    "  broke the build before on the same files ({}); dropped without building",
                    entry.since()
                );
                out.steps[i] = Step::Dropped;
                out.dropped.push((i, DropReason::Known(entry)));
            }
            ApplyStep::Conflict { files, exam } if cfg.keep_going => {
                println!("  conflicts ({} file(s)); dropped, continuing", files.len());
                if let Some(e) = &exam {
                    println!("  {}", e.summary());
                }
                out.steps[i] = Step::Dropped;
                out.dropped.push((i, DropReason::Conflict { files, exam }));
            }
            ApplyStep::Conflict { files, exam } => {
                let wanted: HashSet<&str> = files.iter().map(String::as_str).collect();
                let mut partners = Vec::new();
                for j in 0..i {
                    if out.steps[j] != Step::Applied {
                        continue;
                    }
                    if paths[j].is_none() {
                        let set = git::changed_paths(&cfg.repo, &out.plan.items[j].sha)?;
                        paths[j] = Some(set.into_iter().collect());
                    }
                    if paths[j]
                        .as_ref()
                        .is_some_and(|s| s.iter().any(|p| wanted.contains(p.as_str())))
                    {
                        partners.push(j);
                    }
                }
                out.halt = Some(Halt::Conflict {
                    at: i,
                    files,
                    partners,
                    exam,
                });
                break;
            }
        }
    }
    let head = git::worktree_head(wt.path())?;
    if head != out.plan.base {
        out.head = Some(head.clone());
    }

    if cfg.keep_going && out.halt.is_none() && out.head.is_some() && cfg.build_cmd.is_some() {
        build_dropping_breakers(cfg, &wt, &build_dir, &logs, &mut out, &mut applied)?;
    } else if out.halt.is_none() && out.head.is_some() {
        if let Some(cmd) = &cfg.build_cmd {
            println!("squish: building the result once…");
            let log = logs.join("squish.log");
            let env = build::env(wt.path(), &out.plan.base, &head, &build_dir);
            let cwd = cfg.build_dir.as_deref().unwrap_or(wt.path());
            let window = crate::progress::Window::start(&logs, "building squish".into(), 12);
            let built = build::run(cmd, cwd, &env, &log, cfg.timeout)?;
            drop(window);
            match built {
                BuildOutcome::Ok => out.built = true,
                BuildOutcome::Failed { code } => {
                    out.halt = Some(Halt::Breaks {
                        code,
                        excerpt: build::error_excerpt(&log, cfg.max_excerpt_lines),
                        log,
                    })
                }
                BuildOutcome::TimedOut => out.halt = Some(Halt::TimedOut),
                BuildOutcome::Interrupted => out.halt = Some(Halt::Interrupted),
            }
        }
    }
    if out.halt.is_none() {
        if let Some(head) = &out.head {
            if preview {
                crate::gate::place_branch(&cfg.repo, &cfg.into, head, "squish preview")?.ok()?;
            } else {
                crate::gate::create_branch(&cfg.repo, &cfg.into, head, "squish")?.ok()?;
            }
            out.branch = Some(cfg.into.clone());
            // The batches the result combines, with their tips, so a merge can tell whether
            // anything was staged since (docs/verbs.md M1).
            let batches: String = out
                .plan
                .layers
                .iter()
                .filter(|l| l.excluded.is_none())
                .filter_map(|l| {
                    git::resolve(&cfg.repo, &l.branch)
                        .ok()
                        .map(|t| format!("{} {t}\n", l.branch))
                })
                .collect();
            std::fs::write(dir.join(BATCHES_FILE), batches)
                .with_context(|| format!("writing {}", dir.join(BATCHES_FILE).display()))?;
            // The commit the last build compiled, when it built: the shared build output then
            // holds that tree, and a later sweep against it needs no baseline of its own
            // (`built_head`).
            if out.built {
                std::fs::write(dir.join(BUILT_FILE), format!("{head}\n"))
                    .with_context(|| format!("writing {}", dir.join(BUILT_FILE).display()))?;
            }
        }
    }
    drop(wt);
    write_report(&out)?;
    if let Some(dir) = &cfg.records_dir {
        write_records(cfg, &out, dir)?;
    }
    // A continued run (integrate) leaves the batches alone (docs/verbs.md I6) and retires the
    // results it supersedes (I4): live results the new one descends from, so the attic keeps
    // them and only the newest result stays a branch.
    if cfg.keep_going && out.branch.is_some() {
        if let Some(head) = &out.head {
            retire_superseded(&cfg.repo, &cfg.into, head)?;
        }
    }
    let n = out.plan.items.len();
    crate::events::progress(n, n, None, Some("done"));
    Ok(out)
}

/// Write `integrate`-format outcome records for every item, so the browser marks the result in
/// its list as it does for an integrate: in the result (built), dropped as a breaker or a
/// conflict, or already present. Items not reached (a halt) are left out. Each record names the
/// upstream commit the item carries (its last `cherry picked from` line) as `source`.
fn write_records(cfg: &Config, out: &Outcome, dir: &Path) -> Result<()> {
    use crate::integrate::{Outcome as O, StackRecord};
    let reasons: HashMap<usize, &DropReason> = out.dropped.iter().map(|(i, r)| (*i, r)).collect();
    let base = &out.plan.base;
    let mut records = Vec::new();
    for (i, (item, step)) in out.plan.items.iter().zip(&out.steps).enumerate() {
        let (sha, short, subject) = (&item.sha, &item.short, &item.subject);
        let rec = match (step, reasons.get(&i)) {
            (Step::Applied, _) if out.built && out.halt.is_none() => {
                StackRecord::new(&cfg.repo, base, sha, short, subject, O::Built)
            }
            (Step::Empty, _) => {
                StackRecord::new(&cfg.repo, base, sha, short, subject, O::AlreadyPresent)
            }
            (Step::Dropped, Some(reason)) => {
                StackRecord::dropped(&cfg.repo, base, sha, short, subject, reason, Vec::new())
            }
            _ => continue,
        };
        records.push(rec);
    }
    crate::integrate::write_records(dir, &records)
}

/// The plan as text: layers, what each contributes, duplicates and losers, overlapping paths.
pub fn render_plan(p: &Plan) -> String {
    let mut s = String::new();
    let dir = match p.order {
        Order::LeftToRight => "left to right (the last branch wins a collision)",
        Order::RightToLeft => "right to left (the first branch wins a collision)",
    };
    let _ = writeln!(
        s,
        "squish onto {}, layers {dir}:",
        crate::git::short(&p.base)
    );
    for l in &p.layers {
        match &l.excluded {
            Some(why) => {
                let _ = writeln!(s, "  EXCLUDED {}: {why}", l.branch);
            }
            None => {
                let own = p.items.iter().filter(|i| i.branch == l.branch).count();
                let _ = writeln!(
                    s,
                    "  {}: {} commit(s) past the base, {own} replayed from it",
                    l.branch,
                    l.commits.len()
                );
            }
        }
    }
    if !p.skipped.is_empty() {
        let _ = writeln!(
            s,
            "\nleft out ({}): dropped by the newest integrate, approved:",
            p.skipped.len()
        );
        for (short, subject, branch) in &p.skipped {
            let _ = writeln!(s, "  {short} {subject}  ({branch})");
        }
    }
    let dupes: usize = p.items.iter().map(|i| i.copies.len()).sum();
    let _ = writeln!(
        s,
        "\n{} distinct change(s) to replay; {dupes} duplicate copy(ies) folded in",
        p.items.len()
    );
    let losers: Vec<(&Item, &Copy)> = p
        .items
        .iter()
        .flat_map(|i| {
            i.copies
                .iter()
                .filter(|c| !c.identical)
                .map(move |c| (i, c))
        })
        .collect();
    if !losers.is_empty() {
        let _ = writeln!(
            s,
            "\ndiffering versions of the same change (the loser stays on its branch):"
        );
        for (i, c) in losers {
            let _ = writeln!(
                s,
                "  {} {}\n    kept {} from {}; lost {} on {}",
                i.short,
                i.subject,
                crate::git::short(&i.sha),
                i.branch,
                crate::git::short(&c.sha),
                c.branch
            );
        }
    }
    if !p.overlaps.is_empty() {
        let _ = writeln!(
            s,
            "\npaths changed by more than one branch (where a conflict can land):"
        );
        for (path, branches) in &p.overlaps {
            let _ = writeln!(s, "  {path}  [{}]", branches.join(", "));
        }
    }
    s
}

/// The full report of a run: the plan, each item's step, and the halt or the result.
pub fn render(o: &Outcome) -> String {
    let mut s = render_plan(&o.plan);
    let _ = writeln!(s, "\nreplay:");
    for (i, (item, step)) in o.plan.items.iter().zip(&o.steps).enumerate() {
        let tag = match step {
            Step::Applied => "ok   ",
            Step::Empty => "empty",
            Step::NotReached => "-    ",
            Step::Dropped => "DROP ",
        };
        let at = matches!(&o.halt, Some(Halt::Conflict { at, .. }) if *at == i);
        let tag = if at { "CONFL" } else { tag };
        let _ = writeln!(
            s,
            "  {tag} {} {}  ({})",
            item.short, item.subject, item.branch
        );
    }
    let applied = o.steps.iter().filter(|s| **s == Step::Applied).count();
    if !o.dropped.is_empty() {
        let _ = writeln!(
            s,
            "\ndropped ({}), each recorded with its reason:",
            o.dropped.len()
        );
        for (i, why) in &o.dropped {
            let item = &o.plan.items[*i];
            match why {
                DropReason::Conflict { files, exam } => {
                    let _ = writeln!(
                        s,
                        "  {} {}  ({}): conflicts: {}",
                        item.short,
                        item.subject,
                        item.branch,
                        files.join(", ")
                    );
                    for l in exam.iter().flat_map(|e| e.detail()) {
                        let _ = writeln!(s, "      {l}");
                    }
                }
                DropReason::Known(e) => {
                    let _ = writeln!(
                        s,
                        "  {} {}  ({}): breaks the build (exit {}), not built: {}; log {}",
                        item.short,
                        item.subject,
                        item.branch,
                        e.code,
                        e.since(),
                        e.log
                    );
                    for l in e.excerpt.lines().chain(e.why.iter().map(String::as_str)) {
                        let _ = writeln!(s, "      {l}");
                    }
                    let _ = writeln!(s, "      (BKT_RETRY_KNOWN=true builds it again)");
                }
                DropReason::Breaks {
                    code,
                    excerpt,
                    log,
                    why,
                } => {
                    let _ = writeln!(
                        s,
                        "  {} {}  ({}): breaks the build (exit {code}); log {}",
                        item.short,
                        item.subject,
                        item.branch,
                        log.display()
                    );
                    for l in excerpt.lines().chain(why.iter().map(String::as_str)) {
                        let _ = writeln!(s, "      {l}");
                    }
                }
            }
        }
    }
    if !o.resolved.is_empty() {
        let _ = writeln!(
            s,
            "\napplied although the plain pick conflicts ({}):",
            o.resolved.len()
        );
        for (i, line) in &o.resolved {
            let item = &o.plan.items[*i];
            let _ = writeln!(s, "  {} {}  ({})", item.short, item.subject, item.branch);
            let _ = writeln!(s, "      {line}");
        }
    }
    if !o.included.is_empty() {
        let _ = writeln!(
            s,
            "\nalready carried ({}): the content is present, nothing replayed:",
            o.included.len()
        );
        for (i, exam) in &o.included {
            let item = &o.plan.items[*i];
            let _ = writeln!(s, "  {} {}  ({})", item.short, item.subject, item.branch);
            for l in exam.detail() {
                let _ = writeln!(s, "      {l}");
            }
        }
    }
    let dropped_note = if o.dropped.is_empty() {
        String::new()
    } else {
        format!("; {} dropped (listed above)", o.dropped.len())
    };
    let _ = writeln!(s);
    match &o.halt {
        Some(Halt::Conflict {
            at,
            files,
            partners,
            exam,
        }) => {
            let item = &o.plan.items[*at];
            let _ = writeln!(
                s,
                "HALTED: {} {} (from {}) conflicts after {applied} replayed commit(s).",
                item.short, item.subject, item.branch
            );
            let _ = writeln!(s, "  conflicting files:");
            for f in files {
                let _ = writeln!(s, "    {f}");
            }
            if partners.is_empty() {
                let _ = writeln!(
                    s,
                    "  no earlier replayed commit touched them; the base itself differs from what \
                     the commit expects"
                );
            } else {
                let _ = writeln!(s, "  replayed earlier and touching those files:");
                for &j in partners {
                    let p = &o.plan.items[j];
                    let _ = writeln!(s, "    {} {}  ({})", p.short, p.subject, p.branch);
                }
            }
            for l in exam.iter().flat_map(|e| e.detail()) {
                let _ = writeln!(s, "  {l}");
            }
            let _ = writeln!(
                s,
                "  nothing was written; the source branches are unchanged."
            );
        }
        Some(Halt::Breaks { code, excerpt, log }) => {
            let _ = writeln!(
                s,
                "HALTED: the {applied} replayed commit(s) apply but do not build (exit {code}).\n  \
                 log: {}",
                log.display()
            );
            for l in excerpt.lines() {
                let _ = writeln!(s, "    {l}");
            }
            if let Some(h) = &o.head {
                let _ = writeln!(
                    s,
                    "  nothing was written. To find the breaker: `git branch <name> {}` and \
                     `toboggan integrate --stack <name>`.",
                    crate::git::short(h)
                );
            }
        }
        Some(Halt::TimedOut) => {
            let _ = writeln!(s, "HALTED: the build timed out; nothing was written.");
        }
        Some(Halt::Interrupted) => {
            let _ = writeln!(s, "STOPPED: interrupted; nothing was written.");
        }
        None => match (&o.branch, &o.head) {
            (Some(b), Some(h)) => {
                let verified = if o.built {
                    "applies and builds"
                } else {
                    "applies (not built: no build command)"
                };
                let _ = writeln!(
                    s,
                    "OK: {applied} commit(s) on {} {verified}{dropped_note}; written as branch {b} \
                     ({}).\n  next: `toboggan merge {b}` into the checked-out branch, or delete it \
                     to undo.",
                    crate::git::short(&o.plan.base),
                    crate::git::short(h)
                );
            }
            // Worded so that it does not read as "the base already has them": none of the dropped
            // commits is in the result. When every drop is a remembered break, nothing was built,
            // and the line says how to build them anyway.
            _ if !o.dropped.is_empty() => {
                let known = o
                    .dropped
                    .iter()
                    .all(|(_, r)| matches!(r, DropReason::Known(_)));
                let _ = if known {
                    writeln!(
                        s,
                        "nothing left: {} commit(s) dropped without building, each a remembered \
                         break of the same code (listed above with why); change what the why \
                         names, or rebuild with BKT_RETRY_KNOWN=true (browser: S, build breaks \
                         again).",
                        o.dropped.len()
                    )
                } else {
                    writeln!(
                        s,
                        "nothing left: every commit was dropped (listed above); none is applied."
                    )
                };
            }
            _ => {
                let _ = writeln!(s, "nothing to replay: the base already holds every change.");
            }
        },
    }
    s
}

/// Report `o` as the command's `finished` event: the outcome and reason come from `o.halt`, the
/// summary is the report's verdict line.
pub fn finish_event(o: &Outcome) {
    use crate::events::Outcome as E;
    let (outcome, reason) = match &o.halt {
        Some(Halt::Conflict { .. }) => (E::Halted, Some("conflict")),
        Some(Halt::Breaks { .. }) => (E::Halted, Some("breaks")),
        Some(Halt::TimedOut) => (E::Halted, Some("timeout")),
        Some(Halt::Interrupted) => (E::Stopped, None),
        None if o.branch.is_some() => (E::Ok, None),
        None if !o.dropped.is_empty() => (E::Halted, Some("all_dropped")),
        None => (E::Nothing, None),
    };
    let text = render(o);
    let summary = verdict_line(&text).unwrap_or("squish finished").to_string();
    crate::events::finish(
        outcome,
        reason,
        summary,
        o.branch.as_deref(),
        o.head.as_deref(),
        Some(&o.report),
    );
}

/// The outcome line of a squish or integrate report (`OK: ...`, `HALTED ...`, `STOPPED ...`,
/// `nothing to replay`, `nothing left`), if it has one.
pub fn verdict_line(text: &str) -> Option<&str> {
    text.lines().find(|l| {
        [
            "OK:",
            "HALTED",
            "STOPPED",
            "nothing to replay",
            "nothing left",
        ]
        .iter()
        .any(|p| l.starts_with(p))
    })
}

fn write_report(o: &Outcome) -> Result<()> {
    std::fs::write(&o.report, render(o)).with_context(|| format!("writing {}", o.report.display()))
}
