// The spine: for each candidate, reset a reused work tree to the base, cherry-pick the candidate, and —
// when it applies cleanly — run the build command, then classify the outcome and append a result.
//
// A single work tree is reused across candidates rather than one tree per candidate. The build output
// is written out-of-tree by the build command's own `O=` directory, so resetting the tree between
// candidates does not discard build state; an incremental rebuild therefore compiles only what the
// candidate changed. Each candidate is still applied onto an identical pristine checkout of the base,
// so classification is not contaminated by the previous candidate's source changes.
//
// A baseline build of the unmodified base runs first. A base that does not build is a configuration
// fault, not a property of any candidate, so the run aborts rather than mis-attributing the breakage.

use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::annotate::{self, Annotation, CveIndex};
use crate::build::{self, BuildOutcome};
use crate::compiled;
use crate::git::{self, ApplyOutcome};
use crate::results::{self, Record, Status};
use crate::worktree::Worktree;

/// Inputs for one spine run.
pub struct RunConfig {
    pub repo: PathBuf,
    pub base_rev: String,
    pub candidates: Vec<git::Commit>,
    pub build_cmd: String,
    /// Working directory for the build command. When unset, the command runs in the candidate's work
    /// tree. A build wrapper that locates its toolchain relative to its own directory (such as a
    /// build.sh invoked as `./build.sh run-test`) must run from that directory, not the work tree, so
    /// this points the command there while the work tree is still passed as BKT_WORKTREE.
    pub build_dir: Option<PathBuf>,
    pub run_dir: PathBuf,
    pub timeout: Duration,
    pub redo: bool,
    pub skip_baseline: bool,
    /// Check that each candidate applies, without building it: a clean apply is recorded as
    /// `applies` (a build candidate). The baseline build still runs unless skipped. A later run that
    /// builds re-evaluates `applies` records.
    pub apply_only: bool,
    /// Stop once this many `applies` records (build candidates) stand for the base, counting those
    /// already in the results: the worker keeps a small pool rather than checking a whole backlog
    /// it would throw away when the base moves.
    pub stop_after_applies: Option<usize>,
    pub compiled_set: Option<HashSet<String>>,
    /// Destination for a compiled set generated from this run's build output (`<run-dir>/out`). Set when
    /// `--compiled-set` names a missing or empty file; the set is derived after the baseline build has
    /// populated the output directory, written here, and then used as `compiled_set`.
    pub compiled_set_generate: Option<PathBuf>,
    /// A failed generation is a warning (the run goes on unfiltered) instead of an error.
    pub compiled_set_optional: bool,
    /// Path prefixes whose candidates are classified irrelevant without an apply or build. A candidate
    /// is dropped when every path it changed begins with one of these prefixes. Intended for tree
    /// regions the target build does not enforce (for example `android/abi_gki_`, the GKI symbol lists,
    /// which the build omits the check_gki gate for), so their churn never reaches the conflict list.
    pub ignore_prefixes: Vec<String>,
    /// CVE index built from a local vulns checkout; when present, every candidate is annotated with the
    /// CVE identifiers its upstream shas resolve to. Absent, only the message-derived annotation (shas,
    /// Fixes, Cc stable) is recorded.
    pub cve_index: Option<CveIndex>,
    pub max_excerpt_lines: usize,
    /// Called before each candidate with (candidates done, total); the secure worker reports its
    /// first-scan progress through it.
    pub progress: Option<Box<dyn Fn(usize, usize)>>,
}

/// The run's results were computed against another base; resuming would serve stale verdicts. A
/// typed error so a caller can report it as `refused` / `base_moved` without reading the text.
#[derive(Debug)]
pub struct BaseMoved(pub String);

impl std::fmt::Display for BaseMoved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BaseMoved {}

/// Execute the run. Returns the path to the results file.
pub fn run(cfg: &mut RunConfig) -> Result<PathBuf> {
    build::install_sigint_forwarder();

    let base = git::resolve(&cfg.repo, &cfg.base_rev)
        .with_context(|| format!("resolving base {}", cfg.base_rev))?;

    std::fs::create_dir_all(&cfg.run_dir)
        .with_context(|| format!("creating run dir {}", cfg.run_dir.display()))?;
    let results_path = cfg.run_dir.join("results.jsonl");
    let logs_dir = cfg.run_dir.join("logs");
    std::fs::create_dir_all(&logs_dir).context("creating logs dir")?;

    let existing = results::load(&results_path)?;

    // A results file is a snapshot against one base. Each candidate is classified alone onto the base, so
    // its verdict (builds / build-breaks / conflict / already-applied) holds only for that base. If the
    // file was built against a different base than the one now requested, moving the base can turn a
    // conflict clean (a prerequisite landed) or a clean build broken, so resuming would skip candidates on
    // their stale verdicts. Refuse rather than serve stale results: a new base wants a new run directory.
    if !cfg.redo {
        if let Some(prev) = existing.values().find(|r| r.base != base) {
            let prev_base: String = prev.base.chars().take(12).collect();
            let this_base: String = base.chars().take(12).collect();
            return Err(BaseMoved(format!(
                "results at {} were computed against base {prev_base}, but this run's base is \
                 {this_base}. A results file is tied to its base; moving the base can change build and \
                 conflict outcomes, so resuming would report stale verdicts. Use a fresh --name or \
                 --run-dir for the new base, or --redo to rebuild this one.",
                results_path.display(),
            ))
            .into());
        }
    }

    let shared = shared_dir(&cfg.run_dir);
    let wt_path = shared.join("worktree");
    // A full kernel checkout takes a while and prints nothing; say so, so a watcher can tell a slow
    // checkout from a hang.
    crate::events::phase("setup");
    eprintln!(
        "[setup] checking out base {} into {}",
        crate::git::short(&base),
        wt_path.display()
    );
    let wt = Worktree::keep(&cfg.repo, &wt_path, &base)?;
    eprintln!("[setup] work tree ready");

    // A stop that arrived during the checkout (which a SIGINT to this process does not cut short)
    // ends the run here rather than after a full baseline build.
    if build::interrupted() {
        eprintln!("[interrupted] stopped before the baseline build");
        return Ok(results_path);
    }
    if !cfg.skip_baseline {
        baseline_build(cfg, wt.path(), &base, &logs_dir)?;
    }
    if build::interrupted() {
        eprintln!("[interrupted] stopped before classifying candidates");
        return Ok(results_path);
    }
    if cfg.compiled_set.is_none() {
        if let Some(dest) = cfg.compiled_set_generate.clone() {
            match generate_compiled_set(cfg, &dest) {
                Ok(set) => cfg.compiled_set = Some(set),
                Err(e) if cfg.compiled_set_optional => {
                    eprintln!("[compiled-set] not generated, sweeping unfiltered: {e:#}")
                }
                Err(e) => return Err(e),
            }
        }
    }
    let cfg: &RunConfig = cfg;

    let total = cfg.candidates.len();
    let mut applies = existing
        .values()
        .filter(|r| r.base == base && r.status == Status::Applies)
        .count();
    for (i, cand) in cfg.candidates.iter().enumerate() {
        if cfg.stop_after_applies.is_some_and(|cap| applies >= cap) {
            eprintln!("[pool] {applies} build candidates stand for this base; checking stops here");
            break;
        }
        // A paused run (SIGUSR1, the secure worker's first scan) waits here between candidates,
        // as well as inside a build.
        build::wait_while_paused();
        if let Some(p) = &cfg.progress {
            p(i, total);
        }
        crate::events::progress(i, total, Some(&cand.sha), Some(&cand.subject));
        // One interrupt ends the run between candidates; the partial results file is complete and the
        // report prints as usual.
        if build::interrupted() {
            eprintln!("[interrupted] stopping after {} of {total} classified", i);
            break;
        }
        if !cfg.redo {
            if let Some(prev) = existing.get(&cand.sha) {
                match resume_action(cfg, prev) {
                    Resume::Skip => {
                        verdict(&cand.sha, prev.status.label());
                        eprintln!(
                            "[{}/{}] {} {} — skip (have {})",
                            i + 1,
                            total,
                            cand.short,
                            crate::text::fit(&cand.subject, 50),
                            prev.status.label()
                        );
                        continue;
                    }
                    Resume::Filter(reason) => {
                        eprintln!(
                            "[{}/{}] {} {} — irrelevant ({reason}; was {})",
                            i + 1,
                            total,
                            cand.short,
                            crate::text::fit(&cand.subject, 50),
                            prev.status.label()
                        );
                        let rec = as_irrelevant(prev);
                        verdict(&cand.sha, rec.status.label());
                        results::append(&results_path, &rec)?;
                        continue;
                    }
                    Resume::Reclassify => {
                        eprintln!(
                            "[{}/{}] {} {} — was irrelevant, now passes the filters; re-evaluating",
                            i + 1,
                            total,
                            cand.short,
                            crate::text::fit(&cand.subject, 50)
                        );
                    }
                }
            }
        }
        match classify_one(cfg, wt.path(), &base, cand, &logs_dir, i + 1, total)? {
            Some(rec) => {
                if rec.status == Status::Applies {
                    applies += 1;
                }
                verdict(&cand.sha, rec.status.label());
                results::append(&results_path, &rec)?
            }
            None => {
                eprintln!("[interrupted] current candidate left unclassified for resume");
                break;
            }
        }
    }

    Ok(results_path)
}

fn verdict(sha: &str, status: &str) {
    crate::events::emit(&crate::events::Event::Verdict {
        sha: sha.to_string(),
        status: status.to_string(),
    });
}

/// Derive the compiled set from this run's build output and write it to `dest`.
///
/// Called while the run's work tree exists. The output directory is taken to be `<run-dir>/out`, the
/// location build.sh `run-test` uses (`OUT_DIR=$BKT_RUNDIR/out`). A build command that writes elsewhere leaves no `.cmd` files there, and
/// generation fails with a pointer to the explicit `compiled-set` subcommand.
fn generate_compiled_set(cfg: &RunConfig, dest: &Path) -> Result<HashSet<String>> {
    let out = shared_dir(&cfg.run_dir).join("out");
    // The baseline compiled the run's own work tree, which still exists at this point, so it is the source
    // root the `.cmd` paths are made relative to. This holds wherever --run-dir places the run.
    let paths = compiled::generate(&shared_dir(&cfg.run_dir).join("worktree"), &out).with_context(
        || {
            format!(
            "generating compiled-set {} from {} (the baseline build output); if the build writes \
             elsewhere, run `toboggan compiled-set --out-dir <OUT_DIR> -o {}` first",
            dest.display(),
            out.display(),
            dest.display()
        )
        },
    )?;
    std::fs::write(dest, format!("{}\n", paths.join("\n")))
        .with_context(|| format!("writing {}", dest.display()))?;
    eprintln!(
        "[compiled-set] {} paths from {} -> {}",
        paths.len(),
        out.display(),
        dest.display()
    );
    Ok(paths.into_iter().collect())
}

/// What a resumed run does with a candidate that already has a record.
enum Resume {
    /// Keep the recorded verdict.
    Skip,
    /// The current filters drop it: record it irrelevant without an apply or build.
    Filter(&'static str),
    /// It was recorded irrelevant but passes the current compiled set: classify it again.
    Reclassify,
}

/// Re-apply the current filters to a recorded candidate, so that adding or correcting a filter takes
/// effect on resume without --redo.
///
/// Filtering is applied to the stored changed paths, so a newly filtered candidate costs no git work.
/// The reverse direction (an `irrelevant` record that the filters now pass) is re-evaluated only when a
/// compiled set is in force: that is the case of a set that was wrong when the record was written. A run
/// with no compiled set at all leaves earlier `irrelevant` records alone rather than re-building every
/// one of them.
fn resume_action(cfg: &RunConfig, prev: &Record) -> Resume {
    let reason = filter_reason(cfg, &prev.changed_paths);
    match (&prev.status, reason) {
        (Status::Irrelevant, None)
            if cfg.compiled_set.is_some() && !prev.changed_paths.is_empty() =>
        {
            Resume::Reclassify
        }
        (Status::Irrelevant, _) => Resume::Skip,
        // An apply-only verdict is a build candidate: a run that builds settles it.
        (Status::Applies, None) if !cfg.apply_only => Resume::Reclassify,
        (_, Some(r)) => Resume::Filter(r),
        (_, None) => Resume::Skip,
    }
}

/// A copy of a record reclassified irrelevant, with the apply/build details cleared.
fn as_irrelevant(prev: &Record) -> Record {
    Record {
        status: Status::Irrelevant,
        conflict_files: Vec::new(),
        build_code: None,
        duration_secs: 0,
        error_excerpt: String::new(),
        log_path: None,
        verdict: None,
        ..prev.clone()
    }
}

/// Build the base once before applying any candidate. A failing baseline aborts the run.
fn baseline_build(cfg: &RunConfig, wt: &Path, base: &str, logs_dir: &Path) -> Result<()> {
    git::reset_to(wt, base)?;
    let log = logs_dir.join("baseline.log");
    // Char-based truncation: a base given as a non-ASCII ref name would split a byte slice.
    let short_base: String = base.chars().take(12).collect();
    crate::events::phase("baseline");
    eprintln!("[baseline] building unmodified base {short_base}");
    let env = build::env(wt, base, base, &shared_dir(&cfg.run_dir));
    let build_cwd = cfg.build_dir.as_deref().unwrap_or(wt);
    match build::run(&cfg.build_cmd, build_cwd, &env, &log, cfg.timeout)? {
        BuildOutcome::Ok => {
            eprintln!("[baseline] ok");
            let _ = std::fs::write(baseline_marker(&cfg.run_dir), format!("{base}\n"));
            Ok(())
        }
        BuildOutcome::Failed { code } => {
            let excerpt = build::error_excerpt(&log, cfg.max_excerpt_lines);
            bail!(
                "baseline build failed (exit {code}); the base does not build, so candidate \
                 classification would be meaningless. Log: {}\n{excerpt}",
                log.display()
            );
        }
        BuildOutcome::TimedOut => {
            bail!(
                "baseline build timed out after {}s; raise --timeout or verify the build command. \
                 Log: {}",
                cfg.timeout.as_secs(),
                log.display()
            );
        }
        BuildOutcome::Interrupted => {
            // An interrupt during the baseline is not a base failure; the run stops and the caller
            // observes the interrupt flag.
            Ok(())
        }
    }
}

/// Why a candidate with these changed paths is irrelevant to this run's build, if it is.
///
/// Ignored prefixes apply when every changed path lies under one (an empty change set is never matched,
/// so a commit whose paths could not be read is not dropped). The compiled set applies when no changed
/// path was compiled. Both are pure path tests, so they cost no apply or build.
fn filter_reason(cfg: &RunConfig, changed: &[String]) -> Option<&'static str> {
    if !cfg.ignore_prefixes.is_empty()
        && !changed.is_empty()
        && changed.iter().all(|p| {
            cfg.ignore_prefixes
                .iter()
                .any(|pre| p.starts_with(pre.as_str()))
        })
    {
        return Some("ignored paths");
    }
    if let Some(set) = &cfg.compiled_set {
        if !changed.iter().any(|p| set.contains(p)) {
            return Some("not compiled");
        }
    }
    None
}

/// Apply and classify one candidate.
fn classify_one(
    cfg: &RunConfig,
    wt: &Path,
    base: &str,
    cand: &git::Commit,
    logs_dir: &Path,
    idx: usize,
    total: usize,
) -> Result<Option<Record>> {
    let changed = git::changed_paths(&cfg.repo, &cand.sha).unwrap_or_default();
    // Security annotation is status-independent, so it is computed once and attached to whatever record
    // this candidate produces, including a conflict or already-applied one.
    let ann =
        annotate::annotate_commit(&cfg.repo, &cand.sha, cfg.cve_index.as_ref()).unwrap_or_default();

    // Pre-filters: a candidate that cannot affect this build is recorded irrelevant without an apply or
    // build.
    if let Some(reason) = filter_reason(cfg, &changed) {
        eprintln!(
            "[{idx}/{total}] {} {} — irrelevant ({reason})",
            cand.short,
            crate::text::fit(&cand.subject, 50)
        );
        return Ok(Some(base_record(
            base,
            cand,
            Status::Irrelevant,
            changed,
            &ann,
        )));
    }

    // Another copy of the same mainline commit in the base: recorded as already applied without
    // a pick, which could apply cleanly and duplicate the change.
    if let Some((tree, origin)) = crate::survey::carried_in(&cfg.repo, base, &cand.sha) {
        let exam = crate::verdict::same_origin(&cfg.repo, &tree, &origin);
        eprintln!(
            "[{idx}/{total}] {} {} — {}",
            cand.short,
            crate::text::fit(&cand.subject, 50),
            exam.summary()
        );
        let mut rec = base_record(base, cand, Status::AlreadyApplied, changed, &ann);
        rec.verdict = Some(exam);
        return Ok(Some(rec));
    }
    git::reset_to(wt, base).context("resetting work tree before candidate")?;
    let apply = git::cherry_pick(wt, &cand.sha).context("cherry-picking candidate")?;

    match apply {
        ApplyOutcome::AlreadyApplied => {
            eprintln!(
                "[{idx}/{total}] {} {} — already-applied",
                cand.short,
                crate::text::fit(&cand.subject, 50)
            );
            Ok(Some(base_record(
                base,
                cand,
                Status::AlreadyApplied,
                changed,
                &ann,
            )))
        }
        ApplyOutcome::Conflict { files } => {
            // The examination runs on the clean base; a failure leaves a plain conflict.
            git::reset_to(wt, base).ok();
            let mut exam = crate::verdict::examine(wt, &cand.sha, cfg.cve_index.as_ref()).ok();
            let carried = exam.as_ref().is_some_and(|e| e.verdict.is_included());
            if let Some(e) = exam.as_mut().filter(|_| !carried) {
                e.references = crate::reference::lookup(wt, &cand.sha).unwrap_or_default();
            }
            let note = exam
                .as_ref()
                .map_or(String::new(), |e| format!(": {}", e.summary()));
            eprintln!(
                "[{idx}/{total}] {} {} — {} ({} files){note}",
                cand.short,
                crate::text::fit(&cand.subject, 50),
                if carried {
                    "already carried"
                } else {
                    "conflict"
                },
                files.len()
            );
            let status = if carried {
                Status::AlreadyApplied
            } else {
                Status::Conflict
            };
            let mut rec = base_record(base, cand, status, changed, &ann);
            rec.conflict_files = files;
            rec.verdict = exam;
            git::reset_to(wt, base).ok();
            Ok(Some(rec))
        }
        ApplyOutcome::Clean if cfg.apply_only => {
            eprintln!(
                "[{idx}/{total}] {} {} — applies",
                cand.short,
                crate::text::fit(&cand.subject, 50)
            );
            git::reset_to(wt, base).ok();
            Ok(Some(base_record(
                base,
                cand,
                Status::Applies,
                changed,
                &ann,
            )))
        }
        ApplyOutcome::Clean => {
            eprintln!(
                "[{idx}/{total}] {} {} — building",
                cand.short,
                crate::text::fit(&cand.subject, 50)
            );
            let log = logs_dir.join(format!("{}.log", cand.short));
            let env = build::env(wt, base, &cand.sha, &shared_dir(&cfg.run_dir));
            let build_cwd = cfg.build_dir.as_deref().unwrap_or(wt);
            let start = Instant::now();
            let outcome = build::run(&cfg.build_cmd, build_cwd, &env, &log, cfg.timeout)?;
            let dur = start.elapsed().as_secs();
            let mut rec = base_record(base, cand, Status::Builds, changed, &ann);
            rec.duration_secs = dur;
            rec.log_path = Some(log.to_string_lossy().into_owned());
            match outcome {
                BuildOutcome::Ok => {
                    rec.status = Status::Builds;
                    eprintln!("    -> builds ({dur}s)");
                }
                BuildOutcome::Failed { code } => {
                    rec.status = Status::BuildBreaks;
                    rec.build_code = Some(code);
                    rec.error_excerpt = build::error_excerpt(&log, cfg.max_excerpt_lines);
                    eprintln!("    -> build-breaks (exit {code}, {dur}s)");
                }
                BuildOutcome::TimedOut => {
                    rec.status = Status::BuildTimeout;
                    eprintln!("    -> build-timeout ({dur}s)");
                }
                BuildOutcome::Interrupted => {
                    // Interrupted mid-build: reset and leave the candidate unclassified so a resumed
                    // run re-evaluates it.
                    eprintln!("    -> interrupted");
                    git::reset_to(wt, base).ok();
                    return Ok(None);
                }
            }
            git::reset_to(wt, base).ok();
            Ok(Some(rec))
        }
    }
}

/// A result record with the fields common to every status populated, including the security annotation.
pub fn base_record(
    base: &str,
    cand: &git::Commit,
    status: Status,
    changed: Vec<String>,
    ann: &Annotation,
) -> Record {
    Record {
        base: base.to_string(),
        candidate: cand.sha.clone(),
        short: cand.short.clone(),
        subject: cand.subject.clone(),
        status,
        changed_paths: changed,
        conflict_files: Vec::new(),
        build_code: None,
        duration_secs: 0,
        error_excerpt: String::new(),
        log_path: None,
        upstream_shas: ann.upstream_shas.clone(),
        cve_fixes: ann.cve_fixes.clone(),
        cve_introduces: ann.cve_introduces.clone(),
        fixes: ann.fixes,
        cc_stable: ann.cc_stable,
        verdict: None,
    }
}

/// Environment exported to the build command. The build command maps these onto the build system's own
/// variables (for example `KERNEL_DIR=$BKT_WORKTREE`), so the spine holds no build-system specifics.
/// Where the sweeps of `run_dir` check out and build: for a run under `runs/`, the directory
/// `runs/shared` that every run of the repository uses, so a new base resets one work tree and
/// builds incrementally into one output directory (`$BKT_RUNDIR/out`, the same absolute path every
/// time, as Kbuild records absolute paths); for a run elsewhere (`--run-dir`), the run itself.
pub fn shared_dir(run_dir: &Path) -> PathBuf {
    match run_dir.parent() {
        Some(p) if p.file_name().is_some_and(|n| n == "runs") => p.join("shared"),
        _ => run_dir.to_path_buf(),
    }
}

/// The file recording that the baseline of `base` built in `run_dir`.
pub fn baseline_marker(run_dir: &Path) -> PathBuf {
    run_dir.join("baseline-ok")
}

/// Whether the baseline of `base` built in `run_dir` (and the shared build output still exists).
pub fn baseline_ok(run_dir: &Path, base: &str) -> bool {
    shared_dir(run_dir).join("out").is_dir()
        && std::fs::read_to_string(baseline_marker(run_dir)).is_ok_and(|t| t.trim() == base)
}
