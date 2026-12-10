// Cumulative integration pass: validate that a chosen set of candidates applies and builds together.
//
// Where the sweep classifies each candidate alone against the base, this stacks the user's selection in
// upstream order onto one base and asks whether the whole set integrates. It catches what isolation
// cannot: two picks that each apply against the base but conflict with each other, and a pick that builds
// alone but breaks once combined with another.
//
// The work tree is reset to the base once, then each chosen commit is cherry-picked and committed in
// order. A commit that conflicts with the stack so far is dropped (its changes are cleared) and
// the rest are applied. The stack is then built; on success the validated order is reported (and
// optionally left as a branch). On a build failure the stack is bisected for the breaker, the
// first commit whose prefix does not build (`stack::find_breaker`, about log2(n) builds). The
// breaker is set aside, the commits above it are stacked again, and the build repeats, so one
// breaking commit does not cost the rest of the selection. The apply step, the search and the
// rebuild loop are the shared ones in `stack.rs`, as squish's continue mode uses them. The common
// case (a clean selection) costs a single build; the search runs only on failure.
//
// Every chosen commit's outcome (built, breaks, conflict, already present) is written to
// `<run-dir>/integrate.jsonl`, with the log and error excerpt of a break, for the browser.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::build::{self, BuildOutcome};
use crate::git;
use crate::stack::{Applied, End, Left, Probe, Reason};
use crate::worktree::Worktree;

/// Cap on the number of gap-closer suggestions listed, to keep the report readable on a hot file.
const MAX_SUGGESTIONS: usize = 20;

/// What became of one chosen commit in an integration pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// In the stack that builds.
    Built,
    /// Dropped: the stack builds without it and breaks with it on top.
    Breaks,
    /// Dropped: it does not apply on top of the commits before it.
    Conflict,
    /// Already present on the base (an empty pick).
    AlreadyPresent,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Outcome::Built => "builds in the stack",
            Outcome::Breaks => "breaks the stack",
            Outcome::Conflict => "conflicts with the stack",
            Outcome::AlreadyPresent => "already on the base",
        }
    }
}

/// One line of `integrate.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackRecord {
    pub base: String,
    pub commit: String,
    /// The commit this one carries, from its `(cherry picked from commit X)` trailer or its
    /// `This reverts commit X.` body: an exported stack's commits are copies, and the browser shows
    /// the outcome on the original.
    #[serde(default)]
    pub source: Option<String>,
    /// Whether the commit carries `source` in (a pick) or takes it out (a revert), read from the
    /// same line as `source`. Absent in records written before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<git::Direction>,
    pub short: String,
    pub subject: String,
    pub outcome: Outcome,
    #[serde(default)]
    pub build_code: Option<i32>,
    #[serde(default)]
    pub error_excerpt: String,
    #[serde(default)]
    pub log_path: Option<String>,
    #[serde(default)]
    pub conflict_files: Vec<String>,
    /// Other upstream commits touching the affected files (with `--upstream`), as short sha and
    /// subject.
    #[serde(default)]
    pub suggestions: Vec<String>,
    /// The hunk-by-hunk examination of a pick that conflicted (`verdict::examine`): why it did not
    /// apply, or that the stack already carries it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<crate::verdict::Examination>,
    /// For a commit dropped on a remembered break, when it broke (`memo`); it was not built.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remembered: Option<String>,
    /// For a commit whose pick conflicted but which joined the stack anyway (`stack::Step::note`):
    /// the list tag (`rr`, `ws`, `ref`) and how it was applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<(String, String)>,
    /// For a breaker: the diagnosis in terms of commits (`diagnose`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnosis: Vec<String>,
}

impl StackRecord {
    /// The record of `sha` (`short`, `subject`) on `base` with `outcome`; `source` and
    /// `direction` are read from its message (`provenance_of`). The one constructor integrate and
    /// squish share.
    pub fn new(
        repo: &Path,
        base: &str,
        sha: &str,
        short: &str,
        subject: &str,
        outcome: Outcome,
    ) -> StackRecord {
        let prov = provenance_of(repo, sha);
        StackRecord {
            base: base.to_string(),
            commit: sha.to_string(),
            direction: prov.as_ref().map(|(_, d)| *d),
            source: prov.map(|(s, _)| s),
            short: short.to_string(),
            subject: subject.to_string(),
            outcome,
            build_code: None,
            error_excerpt: String::new(),
            log_path: None,
            conflict_files: Vec::new(),
            suggestions: Vec::new(),
            verdict: None,
            remembered: None,
            applied: None,
            diagnosis: Vec::new(),
        }
    }

    /// The record of a commit dropped for `reason`, with the gap-closer `suggestions` (short sha
    /// and subject each).
    pub fn dropped(
        repo: &Path,
        base: &str,
        sha: &str,
        short: &str,
        subject: &str,
        reason: &Reason,
        suggestions: Vec<String>,
    ) -> StackRecord {
        let outcome = match reason {
            Reason::Conflict { .. } => Outcome::Conflict,
            Reason::Breaks { .. } | Reason::Known(_) => Outcome::Breaks,
        };
        let mut r = StackRecord::new(repo, base, sha, short, subject, outcome);
        match reason {
            Reason::Conflict { files, exam } => {
                r.conflict_files = files.clone();
                r.verdict = exam.clone();
            }
            Reason::Breaks {
                code,
                excerpt,
                log,
                why,
            } => {
                r.build_code = Some(*code);
                r.error_excerpt = excerpt.clone();
                r.log_path = Some(log.to_string_lossy().into_owned());
                r.diagnosis = why.clone();
            }
            Reason::Known(e) => {
                r.build_code = Some(e.code);
                r.error_excerpt = e.excerpt.clone();
                r.log_path = Some(e.log.clone());
                r.remembered = Some(e.since());
                r.diagnosis = e.why.clone();
            }
        }
        r.suggestions = suggestions;
        r
    }
}

/// Write `records` as `integrate.jsonl` in `run_dir` (created when missing), replacing any
/// earlier pass's, and append them to `integrate-history.jsonl` there, which keeps every pass.
pub fn write_records(run_dir: &Path, records: &[StackRecord]) -> Result<()> {
    use std::io::Write as _;
    std::fs::create_dir_all(run_dir).with_context(|| format!("creating {}", run_dir.display()))?;
    let mut text = String::new();
    for r in records {
        text.push_str(&serde_json::to_string(r)?);
        text.push('\n');
    }
    let history = history_path(run_dir);
    // A history file that does not exist yet starts with the pass already on disk (written before
    // the history was kept), so that pass's outcomes are not lost.
    let earlier = if history.exists() {
        String::new()
    } else {
        std::fs::read_to_string(records_path(run_dir)).unwrap_or_default()
    };
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&history)
        .and_then(|mut f| f.write_all(format!("{earlier}{text}").as_bytes()))
        .with_context(|| format!("writing {}", history.display()))?;
    let path = records_path(run_dir);
    std::fs::write(&path, text).with_context(|| format!("writing {}", path.display()))
}

/// The run directory of integrate passes started from the browser: their records
/// (`integrate.jsonl`, `integrate-history.jsonl`) and report.
pub fn browser_dir(repo: &Path) -> Result<PathBuf> {
    Ok(git::common_dir(repo)?
        .join("benos-kernel-tool")
        .join("integrate")
        .join("browser"))
}

/// The file every integration pass in a run directory appends its outcomes to, oldest first.
pub fn history_path(run_dir: &Path) -> PathBuf {
    run_dir.join("integrate-history.jsonl")
}

/// Read the outcomes of every pass kept in `run_dir`, oldest first (the last pass alone when no
/// history is kept there yet); empty when there are none.
pub fn load_all_records(run_dir: &Path) -> Vec<StackRecord> {
    let history = history_path(run_dir);
    let path = if history.exists() {
        history
    } else {
        records_path(run_dir)
    };
    parse_records(&std::fs::read_to_string(path).unwrap_or_default())
}

/// The file an integration pass writes its per-commit outcomes to.
pub fn records_path(run_dir: &Path) -> PathBuf {
    run_dir.join("integrate.jsonl")
}

/// Read an integration pass's per-commit outcomes; empty when there are none.
pub fn load_records(run_dir: &Path) -> Vec<StackRecord> {
    parse_records(&std::fs::read_to_string(records_path(run_dir)).unwrap_or_default())
}

/// The records in `text`, one JSON object per line; unreadable lines are skipped.
fn parse_records(text: &str) -> Vec<StackRecord> {
    text.lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

/// A commit set aside during the pass, why, and the gap-closers suggested for it.
struct Dropped {
    commit: git::Commit,
    reason: Reason,
    suggestions: Vec<git::Commit>,
}

/// Inputs for an integration pass.
pub struct IntegrateConfig {
    pub repo: PathBuf,
    pub base_rev: String,
    pub candidates: Vec<String>,
    pub build_cmd: String,
    pub build_dir: Option<PathBuf>,
    pub run_dir: PathBuf,
    pub timeout: Duration,
    pub branch: Option<String>,
    /// Upstream tip defining the candidate universe. When given, a conflict or build break also lists the
    /// other commits in `base..upstream` that touch the affected files, as possible gap-closers.
    pub upstream: Option<String>,
    pub max_excerpt_lines: usize,
    /// The side branch the candidates came from (`--stack`), named in the next-step hint on success.
    pub stack: Option<String>,
}

/// Run the integration pass and print the outcome.
pub fn run(cfg: &IntegrateConfig) -> Result<()> {
    build::install_sigint_forwarder();

    let base = git::resolve(&cfg.repo, &cfg.base_rev)
        .with_context(|| format!("resolving base {}", cfg.base_rev))?;

    // Resolve the chosen revisions to full shas, then order them oldest-first, dropping any already in the
    // base.
    let mut full = Vec::new();
    for rev in &cfg.candidates {
        full.push(git::resolve(&cfg.repo, rev).with_context(|| format!("resolving {rev}"))?);
    }
    let ordered = git::order_oldest_first(&cfg.repo, &base, &full)?;
    let short_base: String = base.chars().take(12).collect();
    if ordered.is_empty() {
        let msg =
            format!("nothing to integrate: every chosen commit is already present on {short_base}");
        println!("{msg}");
        crate::events::finish(crate::events::Outcome::Nothing, None, msg, None, None, None);
        return Ok(());
    }
    // The whole selection is excluded from gap-closer suggestions (it is what is already being
    // applied), and so are the originals of exported copies.
    let mut selection: HashSet<String> = ordered.iter().cloned().collect();
    selection.extend(
        ordered
            .iter()
            .filter_map(|c| provenance_of(&cfg.repo, c).map(|(s, _)| s)),
    );

    std::fs::create_dir_all(&cfg.run_dir)
        .with_context(|| format!("creating run dir {}", cfg.run_dir.display()))?;
    let logs_dir = cfg.run_dir.join("logs");
    std::fs::create_dir_all(&logs_dir).context("creating logs dir")?;
    // Logs of an earlier pass in the same run directory would be mistaken for this one's by anything
    // following the newest log (the progress window, the browser).
    if let Ok(rd) = std::fs::read_dir(&logs_dir) {
        for e in rd.flatten() {
            if e.path().extension().is_some_and(|x| x == "log") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let wt_path = cfg.run_dir.join("worktree");
    let wt = Worktree::create(&cfg.repo, &wt_path, &base)?;

    // Apply phase: stack each commit; one that conflicts with the stack so far is dropped.
    let mut stack: Vec<Applied> = Vec::new();
    let skipped: RefCell<Vec<git::Commit>> = RefCell::new(Vec::new());
    let dropped: RefCell<Vec<Dropped>> = RefCell::new(Vec::new());
    // Commits found already carried by examining a conflicting pick, with the examination.
    let carried: RefCell<HashMap<String, crate::verdict::Examination>> =
        RefCell::new(HashMap::new());
    // Commits applied in a reference tree's version, with the line naming it.
    let mut resolved: HashMap<String, (String, String)> = HashMap::new();
    let mut commits = Vec::new();
    for sha in &ordered {
        commits.push(git::describe(&cfg.repo, sha)?);
    }
    let by_sha: HashMap<String, git::Commit> =
        commits.iter().map(|c| (c.sha.clone(), c.clone())).collect();
    let total = commits.len();
    let settled = || skipped.borrow().len() + dropped.borrow().len();
    // A commit leaves the stack (or never joins it): recorded with its gap-closer suggestions.
    let leave = |sha: &str, how: Left| -> Result<()> {
        let commit = by_sha[sha].clone();
        let reason = match how {
            Left::Empty => {
                skipped.borrow_mut().push(commit);
                return Ok(());
            }
            Left::Included(exam) => {
                println!(
                    "integrate: {} {}: the stack already carries it: {}",
                    commit.short,
                    commit.subject,
                    exam.summary()
                );
                carried.borrow_mut().insert(commit.sha.clone(), exam);
                skipped.borrow_mut().push(commit);
                return Ok(());
            }
            Left::Dropped(r) => r,
        };
        let paths = match &reason {
            Reason::Conflict { files, exam } => {
                println!(
                    "integrate: {} {} conflicts with the stack ({} file(s)); dropped",
                    commit.short,
                    commit.subject,
                    files.len()
                );
                if let Some(e) = exam {
                    println!("  {}", e.summary());
                }
                files.clone()
            }
            Reason::Known(e) => {
                println!(
                    "integrate: {} {} broke the build before on the same files ({}); dropped \
                     without building",
                    commit.short,
                    commit.subject,
                    e.since()
                );
                git::changed_paths(&cfg.repo, sha).unwrap_or_default()
            }
            Reason::Breaks { .. } => {
                println!(
                    "integrate: {} {} breaks the stack; dropped",
                    commit.short, commit.subject
                );
                git::changed_paths(&cfg.repo, sha).unwrap_or_default()
            }
        };
        let suggestions = gap_closers(cfg, &base, &paths, &selection)?;
        dropped.borrow_mut().push(Dropped {
            commit,
            reason,
            suggestions,
        });
        Ok(())
    };
    // The stack's commits keep the original author, date and message (plus the provenance
    // line), so the stack can be merged into the real tree as it stands.
    let message =
        |sha: &str| crate::export::commit_message(&cfg.repo, sha, git::Direction::Pick, None);
    for (i, commit) in commits.iter().enumerate() {
        if build::interrupted() {
            println!("[interrupted] stopped during apply");
            crate::events::finish(
                crate::events::Outcome::Stopped,
                None,
                "integrate stopped during apply",
                None,
                None,
                None,
            );
            return Ok(());
        }
        progress(
            settled(),
            total,
            &format!("applying {} of {total}: {}", i + 1, commit.short),
        );
        let step = crate::stack::apply(wt.path(), &mut stack, &commit.sha, &message(&commit.sha)?)?;
        if let Some((tag, line)) = step.note() {
            println!("integrate: {} {}: {line}", commit.short, commit.subject);
            resolved.insert(commit.sha.clone(), (tag.to_string(), line));
        }
        if let Some(how) = step.left() {
            leave(&commit.sha, how)?;
        }
    }
    if stack.is_empty() {
        let records = outcome_records(
            &cfg.repo,
            &base,
            &commits,
            &[],
            &skipped.borrow(),
            &dropped.borrow(),
            &carried.borrow(),
            &resolved,
        );
        write_records(&cfg.run_dir, &records)?;
        if dropped.borrow().is_empty() {
            let msg = format!(
                "every chosen commit was already present on {short_base}; nothing to build"
            );
            println!("{msg}");
            crate::events::finish(crate::events::Outcome::Nothing, None, msg, None, None, None);
        } else {
            report_none_build(&commits, &dropped.borrow(), &short_base);
        }
        return Ok(());
    }

    // Build phase: the shared stack build, which bisects a breaking stack for its breaker, drops
    // it and builds again (`stack::build_dropping_breakers`).
    let mut round = 0usize;
    let build_at = |_head: &str, probe: Probe| -> Result<(BuildOutcome, PathBuf)> {
        let label = match probe {
            Probe::Whole { n } => {
                round += 1;
                println!("integrate: {n} commit(s) stacked on {short_base}; building…");
                progress(settled(), total, &format!("build {round}: stack of {n}"));
                if round == 1 {
                    "stack".to_string()
                } else {
                    format!("stack-{round}")
                }
            }
            Probe::Bisect { n } => {
                progress(
                    settled(),
                    total,
                    &format!("build {round}: finding the breaker, bottom {n} of the stack"),
                );
                format!("scan-{round}-{n}")
            }
        };
        let outcome = run_build(cfg, wt.path(), &base, &logs_dir, &label)?;
        Ok((outcome, logs_dir.join(format!("{label}.log"))))
    };
    let end = crate::stack::build_dropping_breakers(
        wt.path(),
        &base,
        &mut stack,
        cfg.max_excerpt_lines,
        build_at,
        message,
        leave,
    )?;
    match end {
        End::Built => {}
        End::Stopped(BuildOutcome::TimedOut) => {
            println!(
                "integrate: a stack build timed out after {}s; raise --timeout.",
                cfg.timeout.as_secs()
            );
            crate::events::finish(
                crate::events::Outcome::Halted,
                Some("timeout"),
                "integrate: the stack build timed out",
                None,
                None,
                None,
            );
            return Ok(());
        }
        End::Stopped(_) => {
            println!("[interrupted] stopped during the stack build");
            crate::events::finish(
                crate::events::Outcome::Stopped,
                None,
                "integrate stopped during the stack build",
                None,
                None,
                None,
            );
            return Ok(());
        }
    }
    let kept: Vec<git::Commit> = stack.iter().map(|a| by_sha[&a.source].clone()).collect();
    let skipped = skipped.into_inner();
    let dropped = dropped.into_inner();

    progress(total, total, "done");
    let carried = carried.into_inner();
    let records = outcome_records(
        &cfg.repo, &base, &commits, &kept, &skipped, &dropped, &carried, &resolved,
    );
    write_records(&cfg.run_dir, &records)?;
    if kept.is_empty() {
        report_none_build(&commits, &dropped, &short_base);
        return Ok(());
    }
    report_success(&kept, &skipped, &dropped, commits.len(), &short_base);
    let head = git::worktree_head(wt.path())?;
    if let Some(name) = &cfg.branch {
        crate::gate::place_branch(&cfg.repo, name, &head, "integrate")?.ok()?;
        println!(
            "\nleft the validated stack as branch '{name}' ({})",
            crate::git::short(&head)
        );
    }
    if let Some(stack) = &cfg.stack {
        // The side branch is moved to the part that builds, so merging it takes only that; its old
        // tip is printed so the dropped commits stay reachable.
        if !dropped.is_empty() {
            let old = git::resolve(&cfg.repo, stack)?;
            crate::gate::move_tool_ref(
                &cfg.repo,
                &crate::gate::ns::full(stack),
                &head,
                Some(&old),
                "integrate: drop commits that break the build",
            )?
            .ok()?;
            println!(
                "\nmoved {stack} to the {} commit(s) that build ({}); it was {}",
                kept.len(),
                crate::git::short(&head),
                crate::git::short(&old)
            );
        }
        let tip = git::resolve(&cfg.repo, stack)?;
        println!(
            "\nnext: merge it into the checked-out branch with `toboggan merge {stack}`, or keep \
             working on top of it with `--base {stack} --name {}`",
            crate::merge::run_name_for(&tip)
        );
    }
    let branch = cfg.stack.as_deref().or(cfg.branch.as_deref());
    crate::events::finish(
        crate::events::Outcome::Ok,
        None,
        success_line(kept.len(), dropped.len(), commits.len(), &short_base),
        branch,
        Some(&head),
        None,
    );
    Ok(())
}

/// Print the pass's overall position, `[integrate k/n] <phase>`: `k` of the `n` chosen commits are
/// settled (built in a stack that builds, dropped, or already present). The browser draws it as the
/// integrate page's overall bar; the build log's own counter covers the build in progress.
fn progress(settled: usize, total: usize, phase: &str) {
    let settled = settled.min(total);
    if crate::events::enabled() {
        crate::events::progress(settled, total, None, Some(phase));
    } else {
        println!("[integrate {settled}/{total}] {phase}");
    }
}

/// Other upstream commits in `base..upstream` that touch any of `paths`, excluding the selection and
/// merges, newest-first and capped. Empty when no `--upstream` was given. These are candidate
/// gap-closers: the missing prerequisite or follow-up fix for a conflict or build break.
fn gap_closers(
    cfg: &IntegrateConfig,
    base: &str,
    paths: &[String],
    selection: &HashSet<String>,
) -> Result<Vec<git::Commit>> {
    let Some(upstream) = &cfg.upstream else {
        return Ok(Vec::new());
    };
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let up = git::resolve(&cfg.repo, upstream)
        .with_context(|| format!("resolving upstream {upstream}"))?;
    let spec = format!("{base}..{up}");
    let touching = git::commits_touching(&cfg.repo, &spec, paths)?;
    let mut out = Vec::new();
    for rc in git::log_range(&cfg.repo, &spec)? {
        if touching.contains(&rc.commit.sha) && !selection.contains(&rc.commit.sha) {
            out.push(rc.commit);
            if out.len() >= MAX_SUGGESTIONS {
                break;
            }
        }
    }
    Ok(out)
}

/// Run the build command against the current work-tree HEAD, writing to `<logs>/<label>.log`.
fn run_build(
    cfg: &IntegrateConfig,
    wt: &Path,
    base: &str,
    logs_dir: &Path,
    label: &str,
) -> Result<BuildOutcome> {
    let head = git::worktree_head(wt)?;
    let log = logs_dir.join(format!("{label}.log"));
    let env = build::env(wt, base, &head, &cfg.run_dir);
    let cwd = cfg.build_dir.as_deref().unwrap_or(wt);
    // Live progress on a terminal; nothing when standard error is redirected (the browser runs this
    // as a child and follows the same log itself).
    let window = crate::progress::Window::start(logs_dir, format!("building {label}"), 12);
    let outcome = build::run(&cfg.build_cmd, cwd, &env, &log, cfg.timeout);
    drop(window);
    outcome
}

/// The one-line verdict of a green integrate (printed, and the `finished` summary).
fn success_line(kept: usize, dropped: usize, chosen: usize, short_base: &str) -> String {
    if dropped == 0 {
        format!("integrate: OK — {kept} commit(s) apply and build cumulatively on {short_base}")
    } else {
        format!(
            "integrate: OK — {kept} of {chosen} commit(s) build together on {short_base}; \
             {dropped} dropped"
        )
    }
}

fn report_success(
    kept: &[git::Commit],
    skipped: &[git::Commit],
    dropped: &[Dropped],
    chosen: usize,
    short_base: &str,
) {
    println!(
        "\n{}",
        success_line(kept.len(), dropped.len(), chosen, short_base)
    );
    for c in kept {
        println!("  {}  {}", c.short, c.subject);
    }
    report_dropped(dropped);
    if !skipped.is_empty() {
        println!("\nskipped (already present on the base): {}", skipped.len());
        for c in skipped {
            println!("  {}  {}", c.short, c.subject);
        }
    }
    println!("\nvalidated order (oldest first) — apply with:");
    for c in kept {
        println!("  git cherry-pick {}", c.sha);
    }
}

fn report_none_build(chosen: &[git::Commit], dropped: &[Dropped], short_base: &str) {
    let msg = format!(
        "integrate: FAILED — none of the {} chosen commit(s) build on {short_base}",
        chosen.len()
    );
    println!("\n{msg}");
    crate::events::finish(
        crate::events::Outcome::Halted,
        Some("none_build"),
        msg,
        None,
        None,
        None,
    );
    report_dropped(dropped);
}

/// The dropped commits with the reason, excerpt and gap-closer suggestions of each.
fn report_dropped(dropped: &[Dropped]) {
    if dropped.is_empty() {
        return;
    }
    println!("\ndropped: {}", dropped.len());
    for d in dropped {
        match &d.reason {
            Reason::Conflict { files, exam } => {
                println!(
                    "  {}  {}  — conflicts with the stack in {} file(s):",
                    d.commit.short,
                    d.commit.subject,
                    files.len()
                );
                for f in files {
                    println!("    {f}");
                }
                for line in exam.iter().flat_map(|e| e.detail()) {
                    println!("    {line}");
                }
            }
            Reason::Known(e) => {
                println!(
                    "  {}  {}  — breaks the build (exit {}), not built: {}:",
                    d.commit.short,
                    d.commit.subject,
                    e.code,
                    e.since()
                );
                for line in e.excerpt.lines().chain(e.why.iter().map(String::as_str)) {
                    println!("    {line}");
                }
                println!("    log: {}  (BKT_RETRY_KNOWN=true builds it again)", e.log);
            }
            Reason::Breaks {
                code,
                excerpt,
                log,
                why,
            } => {
                println!(
                    "  {}  {}  — breaks the build (exit {code}):",
                    d.commit.short, d.commit.subject
                );
                for line in excerpt.lines() {
                    println!("    {line}");
                }
                for line in why {
                    println!("    {line}");
                }
                println!("    log: {}", log.display());
            }
        }
        print_suggestions(&d.suggestions);
    }
}

/// The per-commit outcomes of the pass, in the chosen order.
fn outcome_records(
    repo: &Path,
    base: &str,
    chosen: &[git::Commit],
    kept: &[git::Commit],
    skipped: &[git::Commit],
    dropped: &[Dropped],
    carried: &HashMap<String, crate::verdict::Examination>,
    resolved: &HashMap<String, (String, String)>,
) -> Vec<StackRecord> {
    chosen
        .iter()
        .filter_map(|c| {
            let rec = |o| StackRecord::new(repo, base, &c.sha, &c.short, &c.subject, o);
            if let Some(d) = dropped.iter().find(|d| d.commit.sha == c.sha) {
                let suggestions = d
                    .suggestions
                    .iter()
                    .map(|s| format!("{}  {}", s.short, s.subject))
                    .collect();
                Some(StackRecord::dropped(
                    repo,
                    base,
                    &c.sha,
                    &c.short,
                    &c.subject,
                    &d.reason,
                    suggestions,
                ))
            } else if kept.iter().any(|k| k.sha == c.sha) {
                let mut r = rec(Outcome::Built);
                r.applied = resolved.get(&c.sha).cloned();
                Some(r)
            } else if skipped.iter().any(|k| k.sha == c.sha) {
                let mut r = rec(Outcome::AlreadyPresent);
                r.verdict = carried.get(&c.sha).cloned();
                Some(r)
            } else {
                None
            }
        })
        .collect()
}

/// The commit `sha` carries in or takes out, and which, from its message: a cherry-pick trailer or a
/// revert body. The last such line decides: an ACK commit may carry a mainline cherry-pick trailer of
/// its own above the one an export appends.
fn provenance_of(repo: &Path, sha: &str) -> Option<(String, git::Direction)> {
    let msg = git::message(repo, sha).ok()?;
    crate::pending::provenance(&msg)
}

/// List the gap-closer suggestions, when any were found.
fn print_suggestions(suggestions: &[git::Commit]) {
    if suggestions.is_empty() {
        return;
    }
    println!(
        "\n  other upstream commits touching those files ({} — candidate prerequisites/fixes):",
        suggestions.len()
    );
    for c in suggestions {
        println!("    {}  {}", c.short, c.subject);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(commit: &str, outcome: Outcome) -> StackRecord {
        StackRecord {
            base: "b".into(),
            commit: commit.into(),
            source: None,
            direction: None,
            short: commit.into(),
            subject: commit.into(),
            outcome,
            build_code: None,
            error_excerpt: String::new(),
            log_path: None,
            conflict_files: Vec::new(),
            suggestions: Vec::new(),
            verdict: None,
            remembered: None,
            applied: None,
            diagnosis: Vec::new(),
        }
    }

    #[test]
    fn every_pass_is_kept_and_a_pass_from_before_the_history_is_taken_in() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        // A pass written before the history was kept: only `integrate.jsonl` exists.
        let old = serde_json::to_string(&record("a", Outcome::Breaks)).unwrap();
        std::fs::write(records_path(d), format!("{old}\n")).unwrap();
        assert_eq!(load_all_records(d).len(), 1);

        write_records(d, &[record("b", Outcome::Built)]).unwrap();
        write_records(d, &[record("a", Outcome::Built)]).unwrap();
        let last: Vec<_> = load_records(d).into_iter().map(|r| r.commit).collect();
        assert_eq!(last, ["a"]);
        let all: Vec<_> = load_all_records(d)
            .into_iter()
            .map(|r| (r.commit, r.outcome))
            .collect();
        assert_eq!(
            all,
            [
                ("a".to_string(), Outcome::Breaks),
                ("b".to_string(), Outcome::Built),
                ("a".to_string(), Outcome::Built),
            ]
        );
    }
}
