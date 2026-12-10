// The secure worker: every open CVE in the build, fixed (or its introducer reverted) on one
// cumulative stack, built in the background a batch at a time.
//
// Selection, from a catalog with the CVE index, the compiled set and the survey applied:
//
//   * picks: upstream commits in state `CVE fix` (not in the tree, not moot, compiled, and their
//     CVE not already fixed in the tree);
//   * reverts: commits in the tree that introduce a CVE no commit in range fixes (`CVE to revert`).
//
// Picks are split at the high-water mark into the band below it (commits the tree passed over)
// and the band above it, each oldest first, and taken in batches alternating below, above, below,
// ... so that both bands make progress. Reverts come last, so a revert never meets a fix of the
// same code.
//
// Each batch is stacked on the stack built so far (branch `toboggan-secure`, outside the
// `toboggan/*` namespace that `pending` and `squish` read) and built once. A conflict drops that
// commit at once. A failed build is bisected over the batch (the stack below the batch is known to
// build): the first commit whose prefix breaks is dropped, the commits after it are stacked again,
// and the batch is built again, until it builds. Every outcome is kept in a state file per base,
// so a stopped worker resumes where it left off; a report per CVE is rewritten after each batch.
//
// With a ref to follow (`--follow`), the worker looks at it before each batch and, once it has
// moved, starts over on the new base; the finished batches stay recorded under the old base, and
// its stack stays reachable under `refs/toboggan/secure/<base12>`, so going back resumes it. The
// main work tree is never checked out or touched: the worker builds in its own work tree.
//
// The worker runs as a child of the browser or detached (`toboggan -d`). SIGUSR1 pauses it (the
// running build is stopped in place) and SIGUSR2 resumes it; paused time does not count against
// the build timeout. SIGINT stops it between steps, keeping what was finished.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::build::{self, BuildOutcome};
use crate::catalog::{Catalog, State};
use crate::config;
use crate::git::{self, Direction, StackStep};
use crate::worktree::Worktree;

/// Commits per batch.
pub const DEFAULT_CHUNK: usize = 25;

/// Branch the secured stack is left on.
pub const BRANCH: &str = crate::gate::ns::SECURE_BRANCH;

/// Which way a commit goes onto the stack (the shared `git::Direction`; saved progress stores it as
/// `pick` / `revert`).
pub type Way = Direction;

/// Which side of the high-water mark an upstream commit is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Band {
    /// Older than the mark: passed over by the tree.
    Below,
    /// Newer than the mark.
    Above,
    /// A revert of a commit in the tree.
    Tree,
}

/// One commit the worker takes on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub sha: String,
    pub subject: String,
    pub way: Way,
    pub band: Band,
    /// The CVEs it fixes (a pick) or whose introducer it removes (a revert).
    pub cves: Vec<String>,
}

/// What became of an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// On the stack, and the stack builds.
    Secured,
    /// The change was already there: nothing to stack.
    Present,
    /// Does not apply on the stack.
    Conflict,
    /// Applies, but the stack does not build with it.
    Breaks,
}

/// An item and what became of it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Outcome {
    pub item: Item,
    pub verdict: Verdict,
    /// Conflicted files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    /// The build error, for `Breaks`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub excerpt: String,
}

/// The worker's state for one base.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Progress {
    pub base: String,
    /// Tip of the secured stack (the base until something is secured).
    pub tip: String,
    pub outcomes: Vec<Outcome>,
    /// Builds stopped on this base after `config::fail_streak()` failures in a row (a break or a
    /// conflict); a new base starts with a fresh progress, so building resumes there.
    #[serde(default)]
    pub builds_stopped: bool,
}

impl Progress {
    /// Failures in a row at the end of the outcomes: a conflict or a break counts, a secured
    /// commit ends the run of failures, an already-present one is neither.
    pub fn fail_streak(&self) -> usize {
        let mut n = 0;
        for o in self.outcomes.iter().rev() {
            match o.verdict {
                Verdict::Conflict | Verdict::Breaks => n += 1,
                Verdict::Secured => break,
                Verdict::Present => {}
            }
        }
        n
    }
}

impl Progress {
    /// Items secured on the stack, in stack order.
    pub fn secured(&self) -> impl Iterator<Item = &Item> {
        self.outcomes
            .iter()
            .filter(|o| o.verdict == Verdict::Secured)
            .map(|o| &o.item)
    }
}

/// The worker's directory: `<git-common-dir>/benos-kernel-tool/secure`. Its work tree, build
/// output and logs are shared across bases, so a new base rebuilds incrementally.
pub fn dir(repo: &Path) -> Result<PathBuf> {
    Ok(git::common_dir(repo)?
        .join("benos-kernel-tool")
        .join("secure"))
}

/// The state file for `base`.
pub fn state_path(repo: &Path, base: &str) -> Result<PathBuf> {
    Ok(dir(repo)?.join(format!("state-{}.json", crate::git::short(base))))
}

/// The state for `base`, if one was written.
pub fn load(repo: &Path, base: &str) -> Option<Progress> {
    let text = std::fs::read_to_string(state_path(repo, base).ok()?).ok()?;
    serde_json::from_str::<Progress>(&text)
        .ok()
        .filter(|p| p.base == base)
}

fn save(repo: &Path, p: &Progress) -> Result<()> {
    let path = state_path(repo, &p.base)?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(p)?)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// The one-line status the browser shows: `<secured CVEs>/<CVEs> <phase>`.
pub fn status_path(repo: &Path) -> Result<PathBuf> {
    Ok(dir(repo)?.join("status"))
}

/// The pid file of a running worker: `<pid> <base>`.
pub fn pid_path(repo: &Path) -> Result<PathBuf> {
    Ok(dir(repo)?.join("worker.pid"))
}

/// The running worker's pid and base, when a worker answers on the control socket
/// (`control.rs`). The pid file is still written, for scripts, but is not trusted for liveness: a
/// dead worker's pid can belong to another process by now.
pub fn running(repo: &Path) -> Option<(i32, String)> {
    crate::control::status(repo).map(|s| (s.pid as i32, s.base))
}

/// The commits to secure, in no particular order (see `schedule`).
pub fn select(cat: &Catalog) -> Vec<Item> {
    let hw = cat.high_water();
    let mut items = Vec::new();
    for i in 0..cat.base_index {
        let r = &cat.rows[i];
        if cat.state(i) != State::CveFix {
            continue;
        }
        let band = match hw {
            Some(h) if i > h => Band::Below,
            _ => Band::Above,
        };
        items.push(Item {
            sha: r.sha.clone(),
            subject: r.subject.clone(),
            way: Way::Pick,
            band,
            cves: r.cve_fixes.clone(),
        });
    }
    // One revert per introducing commit, carrying every open CVE it introduces.
    let mut reverts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (cve, sha, st) in cat.tree_cves_open() {
        if st == State::CveToRevert {
            reverts.entry(sha).or_default().push(cve);
        }
    }
    for (sha, cves) in reverts {
        let subject = cat
            .rows
            .iter()
            .find(|r| r.sha == sha)
            .map(|r| r.subject.clone())
            .unwrap_or_default();
        items.push(Item {
            sha,
            subject,
            way: Way::Revert,
            band: Band::Tree,
            cves,
        });
    }
    items
}

/// Order `items` into batches of `chunk`: below and above the mark alternately, oldest first in
/// each band (by their position in `order`, newest first), then the reverts in the order `order`
/// gives them (the order to revert them in, see `export::order_reverts`).
pub fn schedule(items: &[Item], order: &[String], chunk: usize) -> Vec<Vec<Item>> {
    let chunk = chunk.max(1);
    let pos = |sha: &str| order.iter().position(|s| s == sha).unwrap_or(usize::MAX);
    let band = |b: Band| {
        let mut v: Vec<Item> = items.iter().filter(|i| i.band == b).cloned().collect();
        if b == Band::Tree {
            // Reverts newest first: a commit is reverted before the one it was built on.
            v.sort_by_key(|i| pos(&i.sha));
        } else {
            // Oldest first: the largest position in a newest-first list comes first.
            v.sort_by_key(|i| std::cmp::Reverse(pos(&i.sha)));
        }
        v.chunks(chunk).map(<[Item]>::to_vec).collect::<Vec<_>>()
    };
    let below = band(Band::Below);
    let above = band(Band::Above);
    let tree = band(Band::Tree);
    let mut out = Vec::new();
    let mut b = below.into_iter();
    let mut a = above.into_iter();
    loop {
        let (x, y) = (b.next(), a.next());
        if x.is_none() && y.is_none() {
            break;
        }
        out.extend(x);
        out.extend(y);
    }
    out.extend(tree);
    out
}

/// The worker's configuration.
pub struct Config {
    pub repo: PathBuf,
    pub base_rev: String,
    pub upstream: String,
    pub vulns_dir: PathBuf,
    pub compiled_set: Option<PathBuf>,
    pub build_cmd: String,
    pub build_dir: Option<PathBuf>,
    pub chunk: usize,
    /// Cores the build may use (`taskset`, and `BKT_JOBS` for the build command); all when `None`.
    pub cores: Option<usize>,
    pub timeout: Duration,
    /// A ref to follow (`HEAD`, a branch): when it moves off the base, the worker starts over on
    /// where it points. `None` keeps the base it started with.
    pub follow: Option<String>,
    /// Exit once every selected commit has an outcome, instead of idling for new CVE records.
    pub once: bool,
    /// Free space (bytes) on the disk holding the repository's `.git` below which the worker
    /// waits instead of checking out or building (`BKT_DISK_MIN`).
    pub disk_min: Option<u64>,
    /// Before the CVE batches, run the first scan for the base: the baseline build and compiled
    /// set of the base's run (`runs/base-<sha12>`) when missing, then a sweep of the backlog below
    /// the high-water mark into that run. The browser reads the verdicts as they land.
    pub first_scan: bool,
    /// How often an idle worker pulls the vulns repository (`git pull --ff-only`); zero never
    /// pulls, and new records are still noticed when something else updates the checkout.
    pub vulns_pull: Duration,
}

/// Default interval between pulls of the vulns repository by an idle worker.
pub const DEFAULT_VULNS_PULL: Duration = Duration::from_secs(6 * 3600);

/// Write the status line.
fn status(repo: &Path, line: &str) {
    status_as(repo, line, false);
}

/// `status`, also recording whether the worker is idle (the control socket's `idle`).
fn status_as(repo: &Path, line: &str, idle: bool) {
    crate::control::update(|s| {
        s.line = line.to_string();
        s.idle = idle;
    });
    if let Ok(p) = status_path(repo) {
        let _ = std::fs::write(p, format!("{line}\n"));
    }
    println!("[secure] {line}");
}

/// One log line on what the selection saw: upstream rows above the base, how many carry a CVE fix,
/// and the states those rows ended in, so an empty selection explains itself.
fn explain_selection(cat: &Catalog, items: &[Item]) {
    let mut states: BTreeMap<String, usize> = BTreeMap::new();
    let mut with_cve = 0usize;
    for i in 0..cat.base_index {
        if cat.rows[i].cve_fixes.is_empty() {
            continue;
        }
        with_cve += 1;
        *states.entry(format!("{:?}", cat.state(i))).or_default() += 1;
    }
    let breakdown: Vec<String> = states.iter().map(|(k, n)| format!("{k} {n}")).collect();
    println!(
        "[secure] {} upstream commits above the base, {with_cve} fix a CVE ({}); {} open in-tree \
         introducers; {} items selected",
        cat.base_index,
        if breakdown.is_empty() {
            "none".to_string()
        } else {
            breakdown.join(", ")
        },
        cat.tree_cves_open().len(),
        items.len()
    );
}

/// Name the other bases with saved progress, so a worker that finds nothing on this base points at
/// earlier work (resumed when the followed ref is back on that base).
fn other_bases(repo: &Path, base: &str) {
    let Ok(d) = dir(repo) else { return };
    let Ok(entries) = std::fs::read_dir(&d) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(b12) = name
            .strip_prefix("state-")
            .and_then(|n| n.strip_suffix(".json"))
        else {
            continue;
        };
        if base.starts_with(b12) {
            continue;
        }
        let Some(p) = std::fs::read_to_string(e.path())
            .ok()
            .and_then(|t| serde_json::from_str::<Progress>(&t).ok())
        else {
            continue;
        };
        println!(
            "[secure] earlier work kept for base {b12}: {} outcomes, stack {}",
            p.outcomes.len(),
            crate::git::short(&p.tip)
        );
    }
}

/// The run that holds the verdicts for `base`: `runs/base-<sha12>`, the run the browser joins.
pub fn base_run_dir(repo: &Path, base: &str) -> Result<PathBuf> {
    Ok(git::common_dir(repo)?
        .join("benos-kernel-tool")
        .join("runs")
        .join(crate::merge::run_name_for(base)))
}

/// The compiled set the worker uses: the configured file, else the run's own `compiled.txt`.
fn compiled_path(cfg: &Config, run_dir: &Path) -> PathBuf {
    cfg.compiled_set
        .clone()
        .unwrap_or_else(|| run_dir.join("compiled.txt"))
}

/// The first scan of a base: the baseline build and compiled set when missing, then a sweep of
/// `backlog` (oldest first) into the base's run, as a browser sweep would do. Skipped while
/// another process holds the run's work tree (a sweep started from the browser).
fn first_scan(
    cfg: &Config,
    base: &str,
    run_dir: &Path,
    compiled: &Path,
    backlog: &[String],
    index: Option<&crate::annotate::CveIndex>,
) -> Result<Scan> {
    let repo = cfg.repo.as_path();
    let wt = crate::spine::shared_dir(run_dir).join("worktree");
    let own = std::process::id();
    if let Some(other) = crate::active::list(repo)?
        .into_iter()
        .find(|a| a.worktree == wt && a.pid != own)
    {
        println!(
            "[secure] first scan skipped this pass: pid {} sweeps this run",
            other.pid
        );
        return Ok(Scan::Busy);
    }
    build::wait_while_paused();
    if !wait_for_disk(repo, cfg.disk_min) {
        return Ok(Scan::Stopped);
    }
    std::fs::create_dir_all(run_dir.join("logs"))?;
    let list = run_dir.join("worker-candidates.txt");
    std::fs::write(&list, backlog.join("\n") + "\n")?;
    let candidates = if backlog.is_empty() {
        Vec::new()
    } else {
        crate::candidates::from_revs(repo, crate::candidates::RevSource::File(list))?
    };
    let present = crate::candidates::compiled_set_present(compiled);
    let (compiled_set, generate) = if present {
        (Some(crate::candidates::load_compiled_set(compiled)?), None)
    } else {
        (None, Some(compiled.to_path_buf()))
    };
    let skip_baseline = present && crate::spine::baseline_ok(run_dir, base);
    status(
        repo,
        &if skip_baseline {
            format!("first scan: backlog 0/{}", backlog.len())
        } else {
            format!(
                "first scan: baseline build + compiled set, then backlog of {}",
                backlog.len()
            )
        },
    );
    let status_repo = repo.to_path_buf();
    let disk_min = cfg.disk_min;
    let mut rc = crate::spine::RunConfig {
        repo: repo.to_path_buf(),
        base_rev: base.to_string(),
        candidates,
        build_cmd: limited(&cfg.build_cmd, cfg.cores),
        build_dir: cfg.build_dir.clone(),
        run_dir: run_dir.to_path_buf(),
        timeout: cfg.timeout,
        redo: false,
        skip_baseline,
        // The first scan checks the backlog without building it: builds happen in batches.
        apply_only: true,
        stop_after_applies: Some(config::candidates()),
        compiled_set,
        compiled_set_generate: generate,
        compiled_set_optional: true,
        ignore_prefixes: Vec::new(),
        cve_index: index.cloned(),
        max_excerpt_lines: 40,
        progress: Some(Box::new(move |i, n| {
            // A full disk holds the sweep here, between candidates; an interrupt while waiting
            // is seen by the sweep's own check.
            wait_for_disk(&status_repo, disk_min);
            status(&status_repo, &format!("first scan: backlog {i}/{n}"));
        })),
    };
    crate::control::update(|s| s.in_shared_tree = true);
    let swept = crate::spine::run(&mut rc);
    crate::control::update(|s| s.in_shared_tree = false);
    swept?;
    Ok(if build::interrupted() {
        Scan::Stopped
    } else {
        Scan::Done
    })
}

/// How a first scan ended.
enum Scan {
    Done,
    Stopped,
    /// Another process holds the run's work tree.
    Busy,
}

/// Wait while the disk holding the repository's `.git` has no more than `cfg.disk_min` free,
/// saying so in the status. Returns false when interrupted while waiting.
pub fn wait_for_disk(repo: &Path, min: Option<u64>) -> bool {
    let Some(min) = min else { return true };
    let Ok(dir) = git::common_dir(repo) else {
        return true;
    };
    let mut said = false;
    loop {
        let free = crate::config::disk_free(&dir).unwrap_or(u64::MAX);
        if free > min {
            if said {
                println!("[secure] disk free again ({})", crate::text::bytes(free));
            }
            return true;
        }
        if !said {
            println!(
                "[secure] waiting: {} free, floor {} (BKT_DISK_MIN)",
                crate::text::bytes(free),
                crate::text::bytes(min)
            );
            said = true;
        }
        status_as(
            repo,
            &format!(
                "waiting for disk: {} free, floor {}",
                crate::text::bytes(free),
                crate::text::bytes(min)
            ),
            true,
        );
        for _ in 0..60 {
            if build::interrupted() {
                return false;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

/// The CVE counts behind the status line: (secured, all).
fn cve_counts(items: &[Item], p: &Progress) -> (usize, usize) {
    let all: HashSet<&str> = items
        .iter()
        .flat_map(|i| i.cves.iter().map(String::as_str))
        .collect();
    let secured: HashSet<&str> = p
        .outcomes
        .iter()
        .filter(|o| matches!(o.verdict, Verdict::Secured | Verdict::Present))
        .flat_map(|o| o.item.cves.iter().map(String::as_str))
        .filter(|c| all.contains(c))
        .collect();
    (secured.len(), all.len())
}

/// Removes the pid file when the worker ends, however it ends.
struct PidGuard(PathBuf);

impl Drop for PidGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// How one pass over a base ended.
enum End {
    /// Every selected commit has an outcome.
    Done,
    /// Interrupted, or a build timed out.
    Stopped,
    /// The followed ref moved to this commit.
    Moved(String),
    /// The first scan finished: the same base is surveyed again with its results.
    Rescan,
}

/// How often a finished worker that follows a ref looks at it again.
const WATCH: Duration = Duration::from_secs(30);

/// Where the followed ref points now, when it differs from `base`.
fn moved(cfg: &Config, base: &str) -> Option<String> {
    let f = cfg.follow.as_deref()?;
    let now = git::resolve(&cfg.repo, f).ok()?;
    (now != base).then_some(now)
}

/// Run the worker: one pass over the base until every selected commit has an outcome, or until
/// interrupted. With a ref to follow, the worker looks at it before each batch; when it has moved,
/// the pass stops there (the finished batches are kept under the old base's state) and a pass on
/// the new base begins. A finished worker that follows a ref waits for it to move.
pub fn run(cfg: &Config) -> Result<()> {
    build::install_sigint_forwarder();
    build::install_pause_handlers();
    let repo = cfg.repo.as_path();
    let mut base = git::resolve(repo, &cfg.base_rev)
        .with_context(|| format!("resolving base {}", cfg.base_rev))?;
    let dir = dir(repo)?;
    std::fs::create_dir_all(dir.join("logs"))?;
    if let Some((pid, b)) = running(repo) {
        if pid != std::process::id() as i32 {
            anyhow::bail!(
                "a secure worker is already running (pid {pid}, base {})",
                crate::git::short(&b)
            );
        }
    }
    let _serving = crate::control::serve(repo)?;
    let pid_file = pid_path(repo)?;
    let _guard = PidGuard(pid_file.clone());
    // The base whose first scan ran in this process: it runs once per base, so a build that
    // never yields a compiled set does not start the baseline over on every pass.
    let mut scanned: Option<String> = None;
    loop {
        std::fs::write(&pid_file, format!("{} {base}\n", std::process::id()))?;
        crate::control::update(|s| s.base = base.clone());
        let scan = cfg.first_scan && scanned.as_deref() != Some(base.as_str());
        match run_base(cfg, &base, scan)? {
            End::Moved(next) => {
                status(
                    repo,
                    &format!(
                        "base moved to {}; starting over there",
                        crate::git::short(&next)
                    ),
                );
                base = next;
            }
            End::Stopped => return Ok(()),
            End::Rescan => scanned = Some(base.clone()),
            End::Done if cfg.once => return Ok(()),
            End::Done => match idle(cfg, &base) {
                Wake::Stop => return Ok(()),
                Wake::Moved(next) => base = next,
                Wake::NewRecords => {}
            },
        }
    }
}

/// Why an idle worker goes back to work.
enum Wake {
    /// Interrupted.
    Stop,
    /// The followed ref moved to this commit.
    Moved(String),
    /// The CVE records (vulns checkout) or the compiled set changed: the same base is surveyed
    /// again and anything new is stacked.
    NewRecords,
}

/// What identifies the inputs a pass read: the vulns checkout's commit and the compiled set's
/// modification time.
fn inputs(cfg: &Config) -> (Option<String>, Option<std::time::SystemTime>) {
    let vulns = git::resolve(&cfg.vulns_dir, "HEAD").ok();
    let compiled = cfg
        .compiled_set
        .as_deref()
        .and_then(|p| std::fs::metadata(p).ok())
        .and_then(|m| m.modified().ok());
    (vulns, compiled)
}

/// Pull the vulns repository (fast-forward only). The kernel repository is never fetched or
/// pulled: its branches move only by the user's hand.
fn pull_vulns(cfg: &Config) -> std::result::Result<(), String> {
    crate::gate::pull_ff(&cfg.vulns_dir)
}

/// Local wall-clock time as `HH:MM`.
fn clock() -> String {
    let t = unsafe { libc::time(std::ptr::null_mut()) };
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&t, &mut tm) };
    format!("{:02}:{:02}", tm.tm_hour, tm.tm_min)
}

/// Idle after a finished pass: every `WATCH` look at the followed ref and at the inputs; every
/// `cfg.vulns_pull` pull the vulns repository. Returns when there is work again, or on a stop.
fn idle(cfg: &Config, base: &str) -> Wake {
    let repo = cfg.repo.as_path();
    let seen = inputs(cfg);
    let head = status_head(repo);
    let watch = cfg
        .follow
        .as_deref()
        .map_or(String::new(), |f| format!(", watching {f}"));
    let mut last_pull: Option<Instant> = None;
    let mut pulled = String::new();
    loop {
        let due =
            !cfg.vulns_pull.is_zero() && last_pull.is_none_or(|t| t.elapsed() >= cfg.vulns_pull);
        if due {
            last_pull = Some(Instant::now());
            pulled = match pull_vulns(cfg) {
                Ok(()) => format!(", vulns pulled {}", clock()),
                Err(e) => {
                    println!("[secure] vulns pull failed: {e}");
                    format!(", vulns pull failed {}", clock())
                }
            };
        }
        status_as(repo, &format!("{head}; idle{watch}{pulled}"), true);
        if inputs(cfg) != seen {
            println!("[secure] new CVE records or compiled set; surveying again");
            return Wake::NewRecords;
        }
        let tick = if cfg.vulns_pull.is_zero() {
            WATCH
        } else {
            WATCH.min(cfg.vulns_pull)
        };
        let mut waited = Duration::ZERO;
        while waited < tick && !build::interrupted() {
            std::thread::sleep(Duration::from_millis(500));
            waited += Duration::from_millis(500);
        }
        if build::interrupted() {
            return Wake::Stop;
        }
        if let Some(next) = moved(cfg, base) {
            return Wake::Moved(next);
        }
    }
}

/// Record the secured / selected CVE counts the control socket reports.
fn counts(secured: usize, total: usize) {
    crate::control::update(|s| {
        s.secured = Some(secured);
        s.total = Some(total);
    });
}

/// The secured count for the idle status line, as last recorded.
fn status_head(_repo: &Path) -> String {
    match crate::control::status_local() {
        (Some(s), Some(n)) => format!("{s}/{n} CVEs secured"),
        _ => String::new(),
    }
}

/// The ref that keeps a base's secured stack reachable after `BRANCH` moves to another base.
fn keep_ref(base: &str) -> String {
    crate::gate::ns::secure_keep(base)
}

/// One pass over `base`.
fn run_base(cfg: &Config, base: &str, scan: bool) -> Result<End> {
    let repo = cfg.repo.as_path();
    let base = base.to_string();
    let dir = dir(repo)?;
    status(repo, "surveying (no builds)");
    let run_dir = base_run_dir(repo, &base)?;
    let results = run_dir.join("results.jsonl");
    let mut cat = Catalog::open(
        repo,
        &base,
        &cfg.upstream,
        results.exists().then_some(results.as_path()),
    )?;
    let compiled = compiled_path(cfg, &run_dir);
    if crate::candidates::compiled_set_present(&compiled) {
        cat.set_compiled(crate::candidates::load_compiled_set(&compiled)?);
    }
    let index = crate::annotate::CveIndex::build(&cfg.vulns_dir)
        .with_context(|| format!("building CVE index from {}", cfg.vulns_dir.display()))?;
    let (fixes, introducers) = index.len();
    if fixes == 0 && introducers == 0 {
        bail!(
            "no CVE records under {} (expected the kernel.org vulns repository, or its cve/ folder)",
            cfg.vulns_dir.display()
        );
    }
    println!(
        "[secure] base {} (following {}), upstream {}, vulns {} ({fixes} fixing / {introducers} \
         introducing commits), compiled set {}",
        crate::git::short(&base),
        cfg.follow.as_deref().unwrap_or("nothing"),
        cfg.upstream,
        cfg.vulns_dir.display(),
        cfg.compiled_set
            .as_deref()
            .map_or("none".into(), |p| p.display().to_string()),
    );
    cat.set_cve_index(index)?;
    let survey = crate::survey::run(repo, &base, &cat.upstream, cat.cve_index());
    cat.apply_survey(survey);
    let all: Vec<usize> = (0..cat.base_index).collect();
    cat.resolve_relevance_many(&all);

    if scan {
        let backlog: Vec<String> = cat
            .backlog()
            .into_iter()
            .rev()
            .map(|i| cat.rows[i].sha.clone())
            .collect();
        let needs_baseline = !crate::candidates::compiled_set_present(&compiled);
        if needs_baseline || !backlog.is_empty() {
            match first_scan(cfg, &base, &run_dir, &compiled, &backlog, cat.cve_index()) {
                // The compiled set and verdicts changed what is selected: survey again.
                Ok(Scan::Done) => return Ok(End::Rescan),
                Ok(Scan::Stopped) => return Ok(End::Stopped),
                // A sweep of the browser holds the run: the CVE batches (own work tree) go on,
                // and the first scan is tried again on the next pass.
                Ok(Scan::Busy) => {}
                Err(e) => {
                    let msg = format!("{e:#}");
                    let first = msg.lines().next().unwrap_or("").to_string();
                    println!("[secure] first scan failed: {msg}");
                    status(repo, &format!("first scan failed: {first}"));
                }
            }
        }
    }
    let items = select(&cat);
    explain_selection(&cat, &items);
    // The reverts in the order to revert them (`export::order_reverts`: newest first, a commit
    // built on another before it), then the upstream rows newest first for the picks.
    let tree: Vec<String> = items
        .iter()
        .filter(|i| i.band == Band::Tree)
        .map(|i| i.sha.clone())
        .collect();
    let mut order = crate::export::order_reverts(repo, &base, &tree).unwrap_or(tree);
    order.extend(cat.rows[..cat.base_index].iter().map(|r| r.sha.clone()));
    let fresh = || Progress {
        base: base.clone(),
        tip: base.clone(),
        outcomes: Vec::new(),
        builds_stopped: false,
    };
    // A recorded stack whose tip no longer exists (pruned) is started again.
    let mut progress = load(repo, &base)
        .filter(|p| git::resolve(repo, &p.tip).is_ok())
        .unwrap_or_else(fresh);
    let done: HashSet<String> = progress
        .outcomes
        .iter()
        .map(|o| o.item.sha.clone())
        .collect();
    let left: Vec<Item> = items
        .iter()
        .filter(|i| !done.contains(&i.sha))
        .cloned()
        .collect();
    write_report(repo, &items, &progress)?;
    if progress.tip != base {
        crate::gate::place_branch(repo, BRANCH, &progress.tip, "secure")?.ok()?;
    }
    if progress.builds_stopped && !left.is_empty() {
        let (s, n) = cve_counts(&items, &progress);
        counts(s, n);
        status(
            repo,
            &format!(
                "{s}/{n} CVEs secured; builds stopped after {} failures in a row (a new base \
                 resumes them); {} left as candidates",
                config::fail_streak(),
                left.len()
            ),
        );
        return Ok(End::Done);
    }
    if left.is_empty() {
        other_bases(repo, &base);
        let (s, n) = cve_counts(&items, &progress);
        counts(s, n);
        let watch = cfg
            .follow
            .as_deref()
            .map_or(String::new(), |f| format!(", watching {f}"));
        status(repo, &format!("{s}/{n} CVEs secured; done{watch}"));
        return Ok(End::Done);
    }
    let batches = schedule(&left, &order, cfg.chunk);
    let wt = Worktree::keep(repo, &dir.join("worktree"), &progress.tip)?;
    let mut builds = 0usize;
    let mut end = End::Done;
    for (n, batch) in batches.iter().enumerate() {
        build::wait_while_paused();
        if !wait_for_disk(repo, cfg.disk_min) || build::interrupted() {
            end = End::Stopped;
            break;
        }
        if let Some(next) = moved(cfg, &base) {
            end = End::Moved(next);
            break;
        }
        let (s, all_cves) = cve_counts(&items, &progress);
        let band = match batch[0].band {
            Band::Below => "below the mark",
            Band::Above => "above the mark",
            Band::Tree => "reverts",
        };
        status(
            repo,
            &format!(
                "{s}/{all_cves} CVEs secured; batch {}/{} ({} commits, {band})",
                n + 1,
                batches.len(),
                batch.len()
            ),
        );
        if secure_batch(cfg, &wt, &base, &mut progress, batch, &mut builds)? {
            save(repo, &progress)?;
            if progress.tip != base {
                crate::gate::place_branch(repo, BRANCH, &progress.tip, "secure")?.ok()?;
                crate::gate::place_branch(repo, &keep_ref(&base), &progress.tip, "secure keep")?
                    .ok()?;
            }
            write_report(repo, &items, &progress)?;
            if progress.fail_streak() >= config::fail_streak() {
                progress.builds_stopped = true;
                save(repo, &progress)?;
                println!(
                    "[secure] {} failures in a row: builds stop on this base",
                    progress.fail_streak()
                );
                break;
            }
        } else {
            end = End::Stopped;
            break;
        }
    }
    let (s, n) = cve_counts(&items, &progress);
    let word = match &end {
        End::Done => match cfg.follow.as_deref() {
            Some(f) => format!("done, watching {f}"),
            None => "done".to_string(),
        },
        End::Stopped => "stopped".to_string(),
        End::Moved(_) => "base moved".to_string(),
        End::Rescan => "first scan done".to_string(),
    };
    counts(s, n);
    status(repo, &format!("{s}/{n} CVEs secured; {word}"));
    Ok(end)
}

/// Stack one batch on `progress.tip` and build it, bisecting out breakers. Records an outcome for
/// every item and moves the tip. Returns false when stopped (interrupt or timeout) before the
/// batch was settled; nothing of the batch is recorded then.
fn secure_batch(
    cfg: &Config,
    wt: &Worktree,
    base: &str,
    progress: &mut Progress,
    batch: &[Item],
    builds: &mut usize,
) -> Result<bool> {
    let mut outcomes: Vec<Outcome> = Vec::new();
    git::reset_to(wt.path(), &progress.tip)?;
    // The items on the stack above the tip, with the commit each made.
    let mut stacked: Vec<(Item, String)> = Vec::new();
    stack(cfg, wt, batch, &mut stacked, &mut outcomes)?;
    loop {
        if stacked.is_empty() {
            break;
        }
        build::wait_while_paused();
        *builds += 1;
        match build(cfg, wt, base, &format!("secure-{builds}"))? {
            (BuildOutcome::Ok, _) => {
                for (item, _) in stacked.drain(..) {
                    outcomes.push(Outcome {
                        item,
                        verdict: Verdict::Secured,
                        files: Vec::new(),
                        excerpt: String::new(),
                    });
                }
                break;
            }
            (BuildOutcome::Failed { .. }, log) => {
                // Bisect: prefix `lo` builds (the tip), prefix `hi` does not.
                let (mut lo, mut hi, mut bad_log) = (0usize, stacked.len(), log);
                while hi - lo > 1 {
                    let mid = (lo + hi) / 2;
                    git::reset_to(wt.path(), &stacked[mid - 1].1)?;
                    build::wait_while_paused();
                    *builds += 1;
                    match build(cfg, wt, base, &format!("secure-{builds}"))? {
                        (BuildOutcome::Ok, _) => lo = mid,
                        (BuildOutcome::Failed { .. }, l) => {
                            hi = mid;
                            bad_log = l;
                        }
                        _ => return Ok(false),
                    }
                }
                let breaker = stacked[hi - 1].0.clone();
                outcomes.push(Outcome {
                    item: breaker,
                    verdict: Verdict::Breaks,
                    files: Vec::new(),
                    excerpt: build::error_excerpt(&bad_log, 8),
                });
                let rest: Vec<Item> = stacked[hi..].iter().map(|(i, _)| i.clone()).collect();
                stacked.truncate(lo);
                let at = stacked
                    .last()
                    .map_or(progress.tip.clone(), |(_, c)| c.clone());
                git::reset_to(wt.path(), &at)?;
                stack(cfg, wt, &rest, &mut stacked, &mut outcomes)?;
            }
            _ => return Ok(false),
        }
    }
    progress.tip = git::worktree_head(wt.path())?;
    progress.outcomes.extend(outcomes);
    Ok(true)
}

/// Stack `items` onto the work tree in order, recording conflicts and already-present changes.
fn stack(
    cfg: &Config,
    wt: &Worktree,
    items: &[Item],
    stacked: &mut Vec<(Item, String)>,
    outcomes: &mut Vec<Outcome>,
) -> Result<()> {
    for item in items {
        let note = crate::export::cve_note(item.way, &item.cves, &item.cves);
        let msg = crate::export::commit_message(&cfg.repo, &item.sha, item.way, note.as_deref())?;
        match git::stack_commit(wt.path(), &item.sha, item.way, &msg)? {
            StackStep::Committed => {
                stacked.push((item.clone(), git::worktree_head(wt.path())?));
            }
            StackStep::Empty => outcomes.push(Outcome {
                item: item.clone(),
                verdict: Verdict::Present,
                files: Vec::new(),
                excerpt: String::new(),
            }),
            StackStep::Conflict { files } => outcomes.push(Outcome {
                item: item.clone(),
                verdict: Verdict::Conflict,
                files,
                excerpt: String::new(),
            }),
        }
    }
    Ok(())
}

/// Build the work tree as it stands; the outcome and its log.
fn build(cfg: &Config, wt: &Worktree, base: &str, label: &str) -> Result<(BuildOutcome, PathBuf)> {
    let dir = dir(&cfg.repo)?;
    let log = dir.join("logs").join(format!("{label}.log"));
    let head = git::worktree_head(wt.path())?;
    let env = build::env(wt.path(), base, &head, &dir);
    let cwd = cfg.build_dir.as_deref().unwrap_or(wt.path());
    let cmd = limited(&cfg.build_cmd, cfg.cores);
    let outcome = build::run(&cmd, cwd, &env, &log, cfg.timeout)?;
    Ok((outcome, log))
}

/// `cmd` at the worker's niceness (`config::bg_nice`), and on the first `cores` cores when given
/// and `taskset` exists; the build's own `make -j` then runs within them.
pub fn limited(cmd: &str, cores: Option<usize>) -> String {
    let nice = if have("nice") { config::bg_nice() } else { 0 };
    let pin = cores.filter(|_| have("taskset"));
    wrap(cmd, pin, nice)
}

/// The shell line that runs `cmd` at niceness `nice` (no `nice` prefix at 0, the inherited
/// class) and pinned to cores `0..n` for `Some(n)`, `n > 0`.
fn wrap(cmd: &str, cores: Option<usize>, nice: i32) -> String {
    let quoted = format!("'{}'", cmd.replace('\'', r"'\''"));
    let pin = match cores {
        Some(n) if n > 0 => format!("taskset -c 0-{} ", n - 1),
        _ => String::new(),
    };
    let nice = if nice != 0 {
        format!("nice -n {nice} ")
    } else {
        String::new()
    };
    format!("exec {nice}{pin}sh -c {quoted}")
}

fn have(tool: &str) -> bool {
    std::process::Command::new("sh")
        .args(["-c", &format!("command -v {tool} >/dev/null 2>&1")])
        .status()
        .is_ok_and(|s| s.success())
}

/// One commit line of the secure report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportEntry {
    pub cve: String,
    pub sha: String,
    pub way: Way,
    pub subject: String,
    /// Why it could not be secured (conflicted files, the build error), for `NOT SECURED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

/// The secure report: a header line and its sections, in order. Written as `report.txt` for
/// people and `report.json` for the browser, which lists the commits from it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub header: String,
    pub sections: Vec<(String, Vec<ReportEntry>)>,
}

impl Report {
    /// The report as text, each commit line prefixed by `prefix(entry)` (the browser passes its
    /// mark column; the file has none).
    pub fn text_with(&self, prefix: impl Fn(&ReportEntry) -> String) -> String {
        let mut text = String::new();
        let _ = writeln!(text, "{}", self.header);
        for (title, entries) in &self.sections {
            let _ = writeln!(text, "\n== {title} ({}) ==", entries.len());
            for e in entries {
                let way = match e.way {
                    Way::Pick => "pick",
                    Way::Revert => "revert",
                };
                let _ = write!(
                    text,
                    "{}  {:<16} {} {way} {}",
                    prefix(e),
                    e.cve,
                    crate::git::short(&e.sha),
                    e.subject
                );
                if let Some(why) = &e.why {
                    let _ = write!(text, "  [{why}]");
                }
                text.push('\n');
            }
        }
        text
    }

    /// Every commit the report names.
    pub fn shas(&self) -> std::collections::BTreeSet<String> {
        self.sections
            .iter()
            .flat_map(|(_, es)| es.iter().map(|e| e.sha.clone()))
            .collect()
    }
}

/// The report for `items` and progress `p`: the CVEs secured, those that could not be, and those
/// not tried yet.
pub fn report(items: &[Item], p: &Progress) -> Report {
    let mut by_cve: BTreeMap<&str, Vec<&Item>> = BTreeMap::new();
    for i in items {
        for c in &i.cves {
            by_cve.entry(c.as_str()).or_default().push(i);
        }
    }
    let verdict = |sha: &str| p.outcomes.iter().find(|o| o.item.sha == sha);
    let entry = |cve: &str, i: &Item, why: Option<String>| ReportEntry {
        cve: cve.to_string(),
        sha: i.sha.clone(),
        way: i.way,
        subject: i.subject.clone(),
        why,
    };
    let (mut ok, mut bad, mut todo) = (Vec::new(), Vec::new(), Vec::new());
    for (cve, its) in &by_cve {
        let outs: Vec<Option<&Outcome>> = its.iter().map(|i| verdict(&i.sha)).collect();
        if let Some(o) = outs
            .iter()
            .flatten()
            .find(|o| matches!(o.verdict, Verdict::Secured | Verdict::Present))
        {
            ok.push(entry(cve, &o.item, None));
        } else if outs.iter().all(Option::is_some) {
            for o in outs.iter().flatten() {
                let why = match o.verdict {
                    Verdict::Conflict => format!("conflict: {}", o.files.join(", ")),
                    _ => format!(
                        "breaks the build: {}",
                        o.excerpt.lines().next().unwrap_or("").trim()
                    ),
                };
                bad.push(entry(cve, &o.item, Some(why)));
            }
        } else {
            todo.push(entry(cve, its[0], None));
        }
    }
    let header = format!(
        "secure: base {}  {} of {} CVEs secured on {BRANCH} ({}); {} could not be; {} not tried yet",
        crate::git::short(&p.base),
        ok.len(),
        by_cve.len(),
        crate::git::short(&p.tip),
        bad.len(),
        todo.len()
    );
    let sections = [
        ("NOT SECURED (hand work)", bad),
        ("SECURED", ok),
        ("NOT TRIED YET", todo),
    ]
    .into_iter()
    .filter(|(_, es)| !es.is_empty())
    .map(|(t, es)| (t.to_string(), es))
    .collect();
    Report { header, sections }
}

/// The report the worker last wrote (`report.json`), if any.
pub fn load_report(repo: &Path) -> Option<Report> {
    let text = std::fs::read_to_string(dir(repo).ok()?.join("report.json")).ok()?;
    serde_json::from_str(&text).ok()
}

/// Rewrite `report.txt` and `report.json` (see `Report`).
fn write_report(repo: &Path, items: &[Item], p: &Progress) -> Result<()> {
    let r = report(items, p);
    let d = dir(repo)?;
    // The file keeps its two-space indent where the browser draws its mark column.
    std::fs::write(d.join("report.txt"), r.text_with(|_| String::new()))?;
    let tmp = d.join("report.json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(&r)?)?;
    std::fs::rename(&tmp, d.join("report.json"))?;
    Ok(())
}

/// How `spawn_detached` starts the worker, from `BKT_DETACH`: `systemd` (a transient unit of the
/// user's systemd manager), `plain` (a new session, no init system involved), or `auto` (the
/// default: systemd when its user manager answers, plain otherwise). systemd is never required.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Launcher {
    Systemd,
    Plain,
}

/// The launcher `BKT_DETACH` asks for, `auto` resolved.
pub fn launcher() -> Launcher {
    match crate::config::get(crate::config::key::DETACH).as_deref() {
        Some("plain") => Launcher::Plain,
        Some("systemd") => Launcher::Systemd,
        _ if systemd_user_available() => Launcher::Systemd,
        _ => Launcher::Plain,
    }
}

/// Whether `systemd-run --user` can be used: the tool exists and the user manager answers.
fn systemd_user_available() -> bool {
    have("systemd-run")
        && std::process::Command::new("systemctl")
            .args(["--user", "show-environment"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

/// The transient unit name for the worker of `repo`: `toboggan-secure-<hash of the path>`.
pub fn unit_name(repo: &Path) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    repo.hash(&mut h);
    format!(
        "{}-{:08x}",
        crate::gate::ns::SECURE_BRANCH,
        h.finish() as u32
    )
}

/// Start the worker detached from the terminal (`toboggan -d`, or the browser), output to
/// `worker.log` in the worker's directory.
///
/// Under systemd the worker is started as a transient unit of the user's manager
/// (`systemd-run --user`), outside the login session's cgroup, so logind does not kill it when the
/// session ends (`KillUserProcesses=yes`). The unit does not inherit the caller's environment, so
/// the environment is passed along (`-E`), and it starts in the caller's directory. Otherwise the
/// worker gets a new session (`setsid`), which no hangup reaches. The returned child is the
/// launcher (`systemd-run`, which exits once the unit is up) or the worker itself; the name is
/// the unit's when systemd started it.
pub fn spawn_detached(
    exe: &Path,
    repo: &Path,
    args: &[String],
) -> Result<(std::process::Child, Option<String>)> {
    let dir = dir(repo)?;
    std::fs::create_dir_all(&dir)?;
    let mut all = vec!["secure".to_string()];
    all.extend(args.iter().cloned());
    spawn_detached_as(exe, &all, &dir.join("worker.log"), &unit_name(repo), &[])
        .context("starting the secure worker")
}

/// Start `exe args` detached from the terminal as `spawn_detached` does, with its output appended
/// to `log_path`, `env` set on top of the caller's environment, and `unit` as the systemd unit name
/// when systemd starts it. Returns the launcher (`systemd-run`, which exits once the unit is up)
/// or the process itself, and the unit name when systemd started it.
pub fn spawn_detached_as(
    exe: &Path,
    args: &[String],
    log_path: &Path,
    unit: &str,
    env: &[(&str, String)],
) -> Result<(std::process::Child, Option<String>)> {
    use std::os::unix::process::CommandExt;
    if launcher() == Launcher::Systemd {
        let mut cmd = std::process::Command::new("systemd-run");
        cmd.args(["--user", "--collect", "--quiet", "--same-dir"])
            .arg(format!("--unit={unit}"));
        for (k, v) in std::env::vars() {
            if !v.contains('\n') && !env.iter().any(|(e, _)| *e == k) {
                cmd.arg("-E").arg(format!("{k}={v}"));
            }
        }
        for (k, v) in env {
            cmd.arg("-E").arg(format!("{k}={v}"));
        }
        cmd.args([
            "--",
            "sh",
            "-c",
            "log=$1; shift; exec \"$@\" >>\"$log\" 2>&1",
            "sh",
        ])
        .arg(log_path)
        .arg(exe)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
        let child = cmd.spawn().context("starting with systemd-run")?;
        return Ok((child, Some(unit.to_string())));
    }
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .with_context(|| format!("opening {}", log_path.display()))?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(args)
        .envs(env.iter().map(|(k, v)| (*k, v.as_str())))
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let child = cmd.spawn()?;
    Ok((child, None))
}

#[cfg(test)]
mod streak_tests {
    use super::*;

    fn o(v: Verdict) -> Outcome {
        Outcome {
            item: Item {
                sha: String::new(),
                subject: String::new(),
                way: Way::Pick,
                band: Band::Above,
                cves: Vec::new(),
            },
            verdict: v,
            files: Vec::new(),
            excerpt: String::new(),
        }
    }

    #[test]
    fn failures_in_a_row_ignore_present_and_end_at_secured() {
        let p = |vs: &[Verdict]| Progress {
            base: String::new(),
            tip: String::new(),
            outcomes: vs.iter().copied().map(o).collect(),
            builds_stopped: false,
        };
        use Verdict::*;
        assert_eq!(p(&[]).fail_streak(), 0);
        assert_eq!(p(&[Conflict, Breaks]).fail_streak(), 2);
        assert_eq!(p(&[Conflict, Present, Breaks]).fail_streak(), 2);
        assert_eq!(p(&[Breaks, Secured, Conflict]).fail_streak(), 1);
        assert_eq!(p(&[Breaks, Secured]).fail_streak(), 0);
    }
}

#[cfg(test)]
mod wrap_tests {
    use super::wrap;

    #[test]
    fn niceness_zero_adds_no_prefix() {
        assert_eq!(wrap("make", None, 0), "exec sh -c 'make'");
    }

    #[test]
    fn niceness_and_pinning_compose() {
        assert_eq!(
            wrap("./build.sh run-test", Some(4), 19),
            "exec nice -n 19 taskset -c 0-3 sh -c './build.sh run-test'"
        );
        assert_eq!(wrap("make", Some(0), 5), "exec nice -n 5 sh -c 'make'");
    }

    #[test]
    fn single_quotes_survive() {
        assert_eq!(wrap("echo 'a'", None, 0), r"exec sh -c 'echo '\''a'\'''");
    }
}
