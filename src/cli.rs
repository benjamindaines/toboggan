// Command-line interface: argument definitions and subcommand dispatch, shared by both binary names.

use crate::{
    annotate, browse, candidates, catalog, compiled, export, git, integrate, pending, report,
    revert, spine, squish,
};
use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "toboggan",
    version,
    about = "Apply, build, classify ACK 5.10 backport candidates.",
    long_about = "Apply, build, classify ACK 5.10 backport candidates.\n\nWith no subcommand the \
                  interactive browser opens (the browse options below apply); the subcommands run \
                  unattended.",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    #[command(flatten)]
    browse: BrowseArgs,
}

#[derive(Subcommand)]
enum Command {
    /// Open the interactive browser (the default when no subcommand is given).
    Browse(BrowseArgs),
    /// Apply, build, and classify candidates onto a base.
    Run(RunArgs),
    /// Print a summary table over a results file.
    Report(ReportArgs),
    /// List the commits around the base, upstream above and history below, joined with a sweep's
    /// results; the text form of the browser's list.
    List(ListArgs),
    /// Report what else a revert would implicate: reverse Fixes links, moot CVE fixes, path overlap, and
    /// whether the combined revert applies cleanly.
    RevertImpact(RevertImpactArgs),
    /// Emit the set of kernel-tree files that went into a build, from its Kbuild `.cmd` files, for use as
    /// the sweep's `--compiled-set` relevance filter.
    CompiledSet(CompiledSetArgs),
    /// Stack a chosen candidate set onto a base in upstream order and build it once, to check the whole
    /// selection applies and builds together; on a conflict or break, suggest commits that touch the
    /// affected files.
    Integrate(IntegrateArgs),
    /// Write a patch series that carries chosen commits onto the base: reverts of commits in the base
    /// and picks of upstream commits, each as its own patch. Nothing is built.
    Export(ExportArgs),
    /// CVE triage of the tree: every CVE an in-tree commit introduces, worst first (to revert, open with
    /// a fix upstream, patched), and the fixes on offer upstream.
    Cves(CvesArgs),
    /// List the upstream commits that the toboggan/* side branches carry and the checked-out branch
    /// does not hold yet, as a candidate list: `run --candidates <file> --redo` sweeps them again,
    /// `export --list <file>` rebuilds the stack (reverts included).
    Pending(PendingArgs),
    /// The state of the work: what the checked-out branch carries since --base, the toboggan/*
    /// branches waiting to be merged (unmerged commits, whether they were built on HEAD, their last
    /// outcome), the attic, the newest reports and free disk. The browser shows the same with V.
    Overview(OverviewArgs),
    /// Flatten several side branches (by default every toboggan/* branch) into one new branch on
    /// the base: every distinct commit replayed once, in each branch's own order, branch by branch.
    /// Halts with a report at the first conflict or build failure; writes only a new branch.
    Squish(SquishArgs),
    /// Merge a built result into the checked-out branch as a merge commit, keeping each commit's
    /// author and message (docs/verbs.md, Merge). Refuses a tree no build has passed unless
    /// --untested, a detached HEAD and an operation in progress; carries uncommitted edits over;
    /// retires what the checked-out branch then holds; never pushes.
    Merge(MergeArgs),
    /// Explain why a commit does not cherry-pick: each hunk checked on its own as present, moved,
    /// applying or conflicting, the tree commit that last changed each conflicting hunk's lines,
    /// and the verdict (included, partly carried, superseded, conflict). Read-only.
    Verdict(VerdictArgs),
    /// Reference trees (BKT_REFERENCE): list them with their tips, fetch the ones that name a URL
    /// (--fetch, into a cache that borrows the kernel's objects), and show what each tree did with
    /// the given commits: carried verbatim, carried changed, or reverted.
    Refs(RefsArgs),
    /// Resolve a conflicting commit once, by hand: apply it onto the base in a work tree of its own
    /// as a sweep would (recorded resolutions, reference trees); when that leaves a conflict, open
    /// the resolve screen on it (keep A, take B, graft, trim lines; E for $VISUAL/$EDITOR), and
    /// record the result with rerere. Every later sweep, integrate and squish then applies it
    /// wherever the same conflict appears. --forget drops the recorded resolution.
    Resolve(ResolveArgs),
    /// Exit 0 when nothing toboggan is running in the repository holds state that a reset, clean or
    /// checkout of it could destroy; otherwise list the running jobs and exit 1. For build scripts
    /// to call before they reset the tree. Called from a job's own build (BKT_WORKTREE set), that
    /// job is not counted.
    BuildSafe(BuildSafeArgs),
    /// Secure every open CVE in the build on one stack (branch toboggan-secure): upstream CVE
    /// fixes picked below and above the high-water mark in alternating batches, introducers with no
    /// fix reverted, each batch built once and bisected on a break. Resumes per base; SIGUSR1
    /// pauses, SIGUSR2 resumes. Report in <git-common-dir>/benos-kernel-tool/secure/report.txt.
    Secure(SecureArgs),
    /// Clear toboggan's state in the repository, asking before each step: stop the secure
    /// worker, move <git-common-dir>/benos-kernel-tool aside (benos-kernel-tool.old-<time>), prune
    /// git's work tree registry, delete each toboggan ref (shas listed in refs.txt).
    Reset(ResetArgs),
    /// Query or steer the running secure worker over its control socket: `status` (prints its
    /// status as JSON), `pause`, `resume`, `stop`. Exit 1 when no worker answers.
    Worker(WorkerArgs),
}

#[derive(Args)]
struct WorkerArgs {
    #[command(flatten)]
    repo: crate::config::RepoOpts,
    /// status, pause, resume or stop.
    #[arg(value_parser = ["status", "pause", "resume", "stop"])]
    command: String,
}

#[derive(Args)]
struct ResetArgs {
    #[command(flatten)]
    repo: crate::config::RepoOpts,
    /// Print what would be done.
    #[arg(short = 'n', long)]
    dry_run: bool,
    /// Answer yes to every question (for scripts).
    #[arg(short = 'y', long)]
    yes: bool,
}

#[derive(Args)]
struct VerdictArgs {
    #[command(flatten)]
    repo: crate::config::RepoOpts,

    #[command(flatten)]
    vulns: crate::config::VulnsOpts,

    /// The commit to examine (an upstream candidate, or a commit of a toboggan/* branch).
    commit: String,

    /// Examine against this revision in a temporary work tree instead of the files in the
    /// repository's checkout (a kernel checkout takes a while).
    #[arg(long)]
    at: Option<String>,

    /// Write the hunks that are missing and apply on their own, as a patch, to this file.
    #[arg(long, value_name = "FILE")]
    reduced: Option<PathBuf>,
}

#[derive(Args)]
struct ResolveArgs {
    #[command(flatten)]
    repo: crate::config::RepoOpts,

    #[command(flatten)]
    base: crate::config::BaseOpts,

    /// The commit whose conflict to resolve.
    commit: String,

    /// Forget the recorded resolution instead.
    #[arg(long)]
    forget: bool,
}

#[derive(Args)]
struct RefsArgs {
    #[command(flatten)]
    repo: crate::config::RepoOpts,

    /// Fetch every reference tree that names a URL before looking.
    #[arg(long)]
    fetch: bool,

    /// Commits to look up.
    commits: Vec<String>,
}

#[derive(Args)]
struct MergeArgs {
    #[command(flatten)]
    repo: crate::config::RepoOpts,

    /// The side branch to merge (for example toboggan/20261202-120000).
    branch: String,

    /// Merge even though no build has passed the tree the merge makes (docs/verbs.md M5): the
    /// result is then the user's to vouch for.
    #[arg(long)]
    untested: bool,
}

#[derive(Args)]
struct SquishArgs {
    /// Branches to squish, in layer order (left to right). Default: every toboggan/* branch.
    branches: Vec<String>,

    #[command(flatten)]
    repo: crate::config::RepoOpts,

    /// The new branch to write (must not exist).
    #[arg(long)]
    into: String,

    /// Base the new branch starts from. Default: the checked-out branch.
    #[arg(long, default_value = "HEAD")]
    base: String,

    /// Layer right to left: the first branch is applied last and wins a collision between two
    /// versions of the same change (default: left to right, the last branch wins).
    #[arg(long)]
    right_to_left: bool,

    /// A branch carrying more commits than this that the base lacks is excluded.
    #[arg(long, default_value_t = 1000)]
    max_unique: usize,

    /// Squish excluded (divergent) branches too.
    #[arg(long)]
    include_divergent: bool,

    /// Show the plan (layers, duplicates, paths changed by more than one branch); write nothing.
    #[arg(short = 'n', long)]
    dry_run: bool,

    /// Continue past problems instead of halting at the first: a commit that conflicts is dropped
    /// and the replay goes on; a build that breaks is bisected for the breaker, which is dropped,
    /// and the rest rebuilt. Every dropped commit is listed in the report.
    #[arg(long = "continue")]
    keep_going: bool,

    /// Write per-commit outcome records (the integrate record format) into this directory; the
    /// browser reads them to mark the result in its list.
    #[arg(long, hide = true)]
    records: Option<PathBuf>,

    /// Build command and directory; the command runs once on the result, and a failure halts.
    /// Without one the result is not built.
    #[command(flatten)]
    build: crate::config::BuildOpts,

    /// Skip the build even when a build command is configured.
    #[arg(long)]
    no_build: bool,

    /// Leave out the commits the newest integrate dropped (approved state, docs/verbs.md M2):
    /// a merge's strict integrate does not meet them again.
    #[arg(long)]
    skip_approved: bool,

    /// Build timeout in seconds.
    #[arg(long, default_value_t = 1800)]
    timeout: u64,

    /// Maximum lines kept from a failing build log in the report.
    #[arg(long, default_value_t = 20)]
    excerpt_lines: usize,
}

#[derive(Args)]
struct OverviewArgs {
    #[command(flatten)]
    repo: crate::config::RepoOpts,

    /// The starting point the carried commits are counted from (BKT_BASE).
    #[command(flatten)]
    base: crate::config::BaseOpts,
}

#[derive(Args)]
struct PendingArgs {
    #[command(flatten)]
    repo: crate::config::RepoOpts,

    /// What the side branches are compared against. Default: the checked-out branch (what `merge`
    /// and `M` merge into).
    #[arg(long, default_value = "HEAD")]
    into: String,

    /// Read only this branch instead of every toboggan/* branch. Repeatable.
    #[arg(long = "branch", value_name = "BRANCH")]
    branches: Vec<String>,

    /// Write the list to this file instead of standard output.
    #[arg(short, long)]
    out: Option<PathBuf>,
}

#[derive(Args)]
struct BuildSafeArgs {
    #[command(flatten)]
    repo: crate::config::RepoOpts,

    /// The work tree of the job the caller belongs to; set by toboggan for every build it runs.
    #[arg(long, env = crate::config::key::WORKTREE)]
    own_worktree: Option<PathBuf>,

    /// Print nothing; the exit status alone answers.
    #[arg(long, short)]
    quiet: bool,
}

#[derive(Args)]
struct ExportArgs {
    #[command(flatten)]
    repo: crate::config::RepoOpts,

    #[command(flatten)]
    base: crate::config::BaseOpts,

    /// Upstream commits to pick (sha or ref~N).
    picks: Vec<String>,

    /// Commit in the base to revert. Repeatable.
    #[arg(long = "revert", value_name = "REV")]
    reverts: Vec<String>,

    /// File of revisions, one per line: `pick <rev>` or `revert <rev>` (a bare revision is a pick;
    /// `#` comments and text after the revision are ignored).
    #[arg(long)]
    list: Option<PathBuf>,

    /// Output directory. Default: toboggan-patches/<YYYYMMDD-HHMMSS> under the current directory.
    #[arg(short, long)]
    out: Option<PathBuf>,

    #[command(flatten)]
    patches: crate::config::PatchDirOpts,

    /// Apply each commit alone onto the base (every patch applies to the base by itself) instead of
    /// stacking them into one cumulative series.
    #[arg(long)]
    independent: bool,

    /// Branch left holding the stacked commits (one per patch). Default: toboggan/<output dir name>.
    #[arg(long, conflicts_with = "no_branch")]
    branch: Option<String>,

    /// Do not leave a branch.
    #[arg(long)]
    no_branch: bool,

    #[command(flatten)]
    vulns: crate::config::VulnsOpts,
}

#[derive(Args)]
struct RunArgs {
    #[command(flatten)]
    repo: crate::config::RepoOpts,

    #[command(flatten)]
    base: crate::config::BaseOpts,

    /// Candidate worklist as a range, oldest first. A bare ref TIP means base..TIP (all upstream past
    /// the base); a range expression A..B (or A...B) is taken verbatim, selecting an arbitrary upstream
    /// slice independent of the base.
    #[arg(long, conflicts_with_all = ["candidates", "stdin"])]
    range: Option<String>,

    /// File of candidate revisions, one per line (first token per line).
    #[arg(long, conflicts_with_all = ["range", "stdin"])]
    candidates: Option<PathBuf>,

    /// Read the candidate revision list from standard input.
    #[arg(long, conflicts_with_all = ["range", "candidates"])]
    stdin: bool,

    #[command(flatten)]
    build: crate::config::BuildOpts,

    /// Run directory holding the work tree, logs, and results. Defaults beneath the git common dir.
    #[arg(long)]
    run_dir: Option<PathBuf>,

    /// Name for the default run directory under <git-common-dir>/benos-kernel-tool/runs/.
    #[arg(long, default_value = "default")]
    name: String,

    /// Per-build timeout in seconds.
    #[arg(long, default_value_t = 1800)]
    timeout: u64,

    /// Re-run candidates already present in the results file.
    #[arg(long)]
    redo: bool,

    /// Skip the baseline build of the unmodified base.
    #[arg(long)]
    skip_baseline: bool,

    /// Only check that each candidate applies; record a clean apply as `applies` (a build
    /// candidate) without building it. A later run without this flag builds those.
    #[arg(long)]
    apply_only: bool,

    #[command(flatten)]
    compiled: crate::config::CompiledOpts,

    /// A compiled set that cannot be generated (the build wrote no <run-dir>/out) is skipped with a
    /// warning instead of failing the run. Used by the browser for the run's own compiled.txt.
    #[arg(long, hide = true)]
    compiled_set_optional: bool,

    /// Path prefixes (comma-separated, repeatable) whose candidates are classified irrelevant when every
    /// changed path lies under one. For tree regions the build does not enforce, e.g. android/abi_gki_.
    #[arg(long, env = crate::config::key::PREFIX, value_delimiter = ',')]
    ignore_paths: Vec<String>,

    #[command(flatten)]
    vulns: crate::config::VulnsOpts,

    /// Maximum lines kept from a failing build log as the stored error excerpt.
    #[arg(long, default_value_t = 20)]
    excerpt_lines: usize,
}

#[derive(Args)]
struct ReportArgs {
    /// Results file to summarize. When omitted, the file is resolved from the run directory, the same
    /// way `run` locates it.
    results: Option<PathBuf>,

    #[command(flatten)]
    repo: crate::config::RepoOpts,

    /// Run directory to read results from. Overrides --repo/--name.
    #[arg(long)]
    run_dir: Option<PathBuf>,

    /// Run name under <git-common-dir>/benos-kernel-tool/runs/. Defaults to the most recent run, or
    /// `default` when one exists.
    #[arg(long)]
    name: Option<String>,
}

#[derive(Args)]
struct BrowseArgs {
    #[command(flatten)]
    repo: crate::config::RepoOpts,

    #[command(flatten)]
    base: crate::config::BaseOpts,

    #[command(flatten)]
    upstream: crate::config::UpstreamOpts,

    /// Results file to join. When omitted it is resolved as `report` resolves it; with no run at all,
    /// every upstream commit shows as not swept.
    #[arg(long)]
    results: Option<PathBuf>,

    /// Run directory whose results are joined. Overrides --name.
    #[arg(long)]
    run_dir: Option<PathBuf>,

    /// Run name under <git-common-dir>/benos-kernel-tool/runs/.
    #[arg(long)]
    name: Option<String>,

    #[command(flatten)]
    patches: crate::config::PatchDirOpts,

    #[command(flatten)]
    vulns: crate::config::VulnsOpts,

    #[command(flatten)]
    compiled: crate::config::CompiledOpts,

    #[command(flatten)]
    build: crate::config::BuildOpts,

    /// Start on the integrated chain's tip (`toboggan/integrated`, moved by `K`) when it is ahead
    /// of --base. Without this flag the browser starts on --base itself: integrate replays every
    /// pending side branch onto it, so the chain is no longer needed to build on earlier work.
    #[arg(long)]
    chain: bool,

    /// Accepted for compatibility: starting on --base is now the default.
    #[arg(long, hide = true)]
    hard_base: bool,

    /// Start only the background secure worker (see `secure`), detached, and exit. The browser
    /// attaches to a running worker when it opens.
    #[arg(short = 'd', long)]
    daemon: bool,

    /// Cores the background secure worker's builds may use (pinned with taskset, run at niceness
    /// BKT_BG_NICE, exported as BKT_JOBS). Unset or 0: the browser starts no worker of its own.
    #[arg(long, env = crate::config::key::BG_CORES)]
    bg_cores: Option<usize>,

    /// View the list opens with: `compiled` hides rows that touch no compiled file (as `R`) once a
    /// compiled set is loaded; `all` shows every row.
    #[arg(long, env = crate::config::key::START_FILTER, default_value = crate::config::default::START_FILTER,
          value_parser = ["compiled", "all"])]
    start_filter: String,
}

#[derive(Args)]
struct SecureArgs {
    #[command(flatten)]
    repo: crate::config::RepoOpts,

    #[command(flatten)]
    base: crate::config::BaseOpts,

    #[command(flatten)]
    upstream: crate::config::UpstreamOpts,

    #[command(flatten)]
    vulns: crate::config::VulnsOpts,

    #[command(flatten)]
    compiled: crate::config::CompiledOpts,

    #[command(flatten)]
    build: crate::config::BuildOpts,

    /// Commits per batch.
    #[arg(long, default_value_t = crate::secure::DEFAULT_CHUNK)]
    chunk: usize,

    /// Cores the worker's builds and git processes may use (overrides BKT_BG_CORES); all when unset.
    /// The worker always runs in the background role, so BKT_CORES does not apply to it.
    #[arg(long, env = crate::config::key::BG_CORES)]
    cores: Option<usize>,

    /// Per-build timeout in seconds (time paused does not count).
    #[arg(long, default_value_t = 7200)]
    timeout: u64,

    /// Ref to follow (HEAD, a branch): when it moves off the base, start over on where it points.
    #[arg(long)]
    follow: Option<String>,

    /// Exit once every CVE fix has an outcome, instead of idling for new CVE records.
    #[arg(long)]
    once: bool,

    /// Free space on the repository's disk (e.g. 20G) at or below which the worker waits instead
    /// of checking out or building.
    #[arg(long, env = crate::config::key::DISK_MIN, value_parser = parse_disk_min)]
    disk_min: Option<u64>,

    /// Skip the first scan (baseline build, compiled set and backlog sweep into the base's run)
    /// and stack CVE fixes only.
    #[arg(long, env = crate::config::key::NO_FIRST_SCAN)]
    no_first_scan: bool,

    /// Seconds between pulls of the vulns repository while idle (0: never pull). The kernel
    /// repository is never fetched.
    #[arg(long, env = crate::config::key::VULNS_PULL, default_value_t = crate::secure::DEFAULT_VULNS_PULL.as_secs())]
    vulns_pull: u64,
}

#[derive(Args)]
struct ListArgs {
    #[command(flatten)]
    repo: crate::config::RepoOpts,

    #[command(flatten)]
    base: crate::config::BaseOpts,

    #[command(flatten)]
    upstream: crate::config::UpstreamOpts,

    /// Results file to join. When omitted it is resolved as `report` resolves it; with no run at all,
    /// every upstream commit shows as not swept.
    results: Option<PathBuf>,

    /// Run directory whose results are joined. Overrides --name.
    #[arg(long)]
    run_dir: Option<PathBuf>,

    /// Run name under <git-common-dir>/benos-kernel-tool/runs/.
    #[arg(long)]
    name: Option<String>,

    /// Upstream rows shown above the base (nearest first). Ignored with --all.
    #[arg(long, default_value_t = 30)]
    above: usize,

    /// History rows shown below the base. Ignored with --all.
    #[arg(long, default_value_t = 5)]
    below: usize,

    /// Show every upstream row that passes the filters, not a window around the base.
    #[arg(long)]
    all: bool,

    /// Status filter: all, actionable (builds, conflict, build breaks), builds, conflict.
    #[arg(long, default_value = "all")]
    status: String,

    /// Only commits that fix or introduce a CVE.
    #[arg(long)]
    cve: bool,

    /// Hide commits the sweep settled (already applied, irrelevant).
    #[arg(long)]
    hide_settled: bool,

    /// Case-insensitive substring over sha and subject.
    #[arg(long)]
    grep: Option<String>,

    /// Only commits on or after this date (YYYY-MM-DD).
    #[arg(long)]
    since: Option<String>,

    /// Only commits before this date (YYYY-MM-DD).
    #[arg(long)]
    until: Option<String>,

    /// Only commits in these states, comma-separated labels as in the list (e.g. CVE-REV,CVE-OPEN).
    #[arg(long)]
    state: Option<String>,

    #[command(flatten)]
    compiled: crate::config::CompiledOpts,

    #[command(flatten)]
    vulns: crate::config::VulnsOpts,
}

#[derive(Args)]
struct CvesArgs {
    #[command(flatten)]
    repo: crate::config::RepoOpts,

    #[command(flatten)]
    base: crate::config::BaseOpts,

    #[command(flatten)]
    upstream: crate::config::UpstreamOpts,

    /// Results file to join (resolved as `report` resolves it when omitted).
    #[arg(long)]
    results: Option<PathBuf>,

    /// Run directory whose results are joined. Overrides --name.
    #[arg(long)]
    run_dir: Option<PathBuf>,

    /// Run name under <git-common-dir>/benos-kernel-tool/runs/.
    #[arg(long)]
    name: Option<String>,

    #[command(flatten)]
    vulns: crate::config::VulnsOpts,

    #[command(flatten)]
    compiled: crate::config::CompiledOpts,

    /// History commits below the base to examine for introducers (newest first).
    #[arg(long, default_value_t = 5000)]
    history: usize,
}

#[derive(Args)]
struct RevertImpactArgs {
    /// Commits to hypothetically revert (one or more revisions).
    #[arg(required = true)]
    commits: Vec<String>,

    #[command(flatten)]
    repo: crate::config::RepoOpts,

    #[command(flatten)]
    vulns: crate::config::VulnsOpts,

    /// Directory for the throwaway work tree used by the combined-revert conflict check. Defaults beneath
    /// the git common dir.
    #[arg(long)]
    run_dir: Option<PathBuf>,
}

#[derive(Args)]
struct CompiledSetArgs {
    #[command(flatten)]
    repo: crate::config::RepoOpts,

    /// The build's output directory (Kbuild `OUT_DIR` / `O=`), holding the `.cmd` files.
    #[arg(long)]
    out_dir: PathBuf,

    /// Write the path list here instead of standard output.
    #[arg(short, long)]
    output: Option<PathBuf>,
}

#[derive(Args)]
struct IntegrateArgs {
    /// Chosen commits to stack (revisions). May be combined with --candidates / --stdin.
    commits: Vec<String>,

    #[command(flatten)]
    repo: crate::config::RepoOpts,

    #[command(flatten)]
    base: crate::config::BaseOpts,

    /// File of chosen revisions, one per line (first token per line).
    #[arg(long)]
    candidates: Option<PathBuf>,

    /// Read the chosen revision list from standard input.
    #[arg(long)]
    stdin: bool,

    /// Take the selection from a branch: every non-merge commit in base..<branch>, in order (for
    /// example the branch an export leaves).
    #[arg(long, value_name = "BRANCH")]
    stack: Option<String>,

    #[command(flatten)]
    build: crate::config::BuildOpts,

    /// Run directory for the integration work tree and logs. Defaults beneath the git common dir.
    #[arg(long)]
    run_dir: Option<PathBuf>,

    /// Name for the default run directory under <git-common-dir>/benos-kernel-tool/integrate/.
    #[arg(long, default_value = "default")]
    name: String,

    /// Build timeout in seconds.
    #[arg(long, default_value_t = 1800)]
    timeout: u64,

    /// On success, leave the validated stack as this branch in the repository.
    #[arg(long)]
    branch: Option<String>,

    /// Upstream tip defining the candidate universe. When given, a conflict or build break also lists the
    /// other commits in base..upstream touching the affected files, as possible gap-closers.
    #[arg(long)]
    upstream: Option<String>,

    /// Maximum lines kept from a failing build log as the stored error excerpt.
    #[arg(long, default_value_t = 20)]
    excerpt_lines: usize,
}

/// Parse the command line and run the selected subcommand.
pub fn main() -> Result<()> {
    use crate::events::{self, Outcome};
    use clap::{CommandFactory, FromArgMatches};
    crate::config::load();
    let matches = Cli::command()
        .after_help(crate::config::env_help())
        .get_matches();
    let name = matches.subcommand_name().unwrap_or("browse").to_string();
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    events::init();
    events::emit(&events::Event::Started {
        version: events::VERSION,
        command: name.clone(),
    });
    let result = dispatch(cli);
    // A command that knows its outcome has reported it; otherwise the return value decides.
    match &result {
        Ok(()) => events::finish(Outcome::Ok, None, format!("{name}: done"), None, None, None),
        Err(e) => events::finish(Outcome::Failed, None, format!("{e:#}"), None, None, None),
    }
    result
}

fn dispatch(cli: Cli) -> Result<()> {
    match cli.command {
        None => browse_cmd(cli.browse),
        Some(Command::Browse(a)) => browse_cmd(a),
        Some(Command::Run(a)) => run(a),
        Some(Command::Report(a)) => report(a),
        Some(Command::List(a)) => list(a),
        Some(Command::RevertImpact(a)) => revert_impact(a),
        Some(Command::CompiledSet(a)) => compiled_set(a),
        Some(Command::Integrate(a)) => integrate_cmd(a),
        Some(Command::Export(a)) => export_cmd(a),
        Some(Command::Cves(a)) => cves_cmd(a),
        Some(Command::Pending(a)) => pending_cmd(a),
        Some(Command::Overview(a)) => overview_cmd(a),
        Some(Command::Squish(a)) => squish_cmd(a),
        Some(Command::Merge(a)) => merge_cmd(a),
        Some(Command::Verdict(a)) => verdict_cmd(a),
        Some(Command::Refs(a)) => refs_cmd(a),
        Some(Command::Resolve(a)) => resolve_cmd(a),
        Some(Command::BuildSafe(a)) => build_safe_cmd(a),
        Some(Command::Secure(a)) => secure_cmd(a),
        Some(Command::Worker(a)) => {
            let reply = crate::control::send(&a.repo.resolve()?, &a.command)?;
            println!("{}", serde_json::to_string(&reply.status)?);
            Ok(())
        }
        Some(Command::Reset(a)) => crate::reset::run(&crate::reset::Options {
            repo: a.repo.resolve()?,
            dry_run: a.dry_run,
            yes: a.yes,
        }),
    }
}

fn parse_disk_min(s: &str) -> std::result::Result<u64, String> {
    crate::config::parse_size(s).ok_or_else(|| format!("not a size (like 20G): {s}"))
}

fn secure_cmd(a: SecureArgs) -> Result<()> {
    use crate::config::{self, Role};
    config::set_role(Role::Background);
    if let Some(n) = a.cores.filter(|&n| n > 0) {
        config::set_cores(Role::Background, n);
    }
    let repo = a.repo.resolve()?;
    let cfg = crate::secure::Config {
        repo,
        base_rev: a.base.base,
        upstream: a.upstream.upstream,
        vulns_dir: absolute(&a.vulns.require()?)?,
        compiled_set: a
            .compiled
            .compiled_set
            .as_deref()
            .map(absolute)
            .transpose()?,
        build_cmd: a.build.require_cmd()?,
        build_dir: a.build.build_dir,
        chunk: a.chunk,
        cores: config::configured_cores(Role::Background),
        timeout: Duration::from_secs(a.timeout),
        follow: a.follow,
        once: a.once,
        first_scan: !a.no_first_scan,
        disk_min: a.disk_min.filter(|&b| b > 0),
        vulns_pull: Duration::from_secs(a.vulns_pull),
    };
    crate::secure::run(&cfg)
}

/// The `secure` arguments the browser and `-d` start the worker with.
pub fn secure_args(
    base: &str,
    upstream: &str,
    vulns: &Path,
    compiled: Option<&Path>,
    build_cmd: &str,
    build_dir: Option<&Path>,
    cores: Option<usize>,
    follow: Option<&str>,
) -> Vec<String> {
    let mut v = vec![
        "--base".to_string(),
        base.to_string(),
        "--upstream".to_string(),
        upstream.to_string(),
        "--vulns-dir".to_string(),
        vulns.to_string_lossy().into_owned(),
        "--build-cmd".to_string(),
        build_cmd.to_string(),
    ];
    if let Some(c) = compiled {
        v.extend([
            "--compiled-set".to_string(),
            c.to_string_lossy().into_owned(),
        ]);
    }
    if let Some(d) = build_dir {
        v.extend(["--build-dir".to_string(), d.to_string_lossy().into_owned()]);
    }
    if let Some(n) = cores {
        v.extend(["--cores".to_string(), n.to_string()]);
    }
    if let Some(f) = follow {
        v.extend(["--follow".to_string(), f.to_string()]);
    }
    v
}

/// The ref the worker follows for a browser opened on `base`: the integrated chain when the browser
/// started on it, else `base` as given when it is a ref (not a sha); none with --hard-base on a
/// sha.
fn follow_ref(base: &str, on_chain: bool) -> Option<String> {
    if on_chain {
        return Some(crate::gate::ns::full(crate::gate::ns::CHAIN));
    }
    let is_sha = base.len() >= 7 && base.chars().all(|c| c.is_ascii_hexdigit());
    (!is_sha).then(|| base.to_string())
}

fn squish_cmd(a: SquishArgs) -> Result<()> {
    let repo = a.repo.resolve()?;
    let repo_for_skip = repo.clone();
    let cfg = squish::Config {
        repo,
        base: a.base,
        branches: a.branches,
        into: a.into,
        order: if a.right_to_left {
            squish::Order::RightToLeft
        } else {
            squish::Order::LeftToRight
        },
        max_unique: a.max_unique,
        include_divergent: a.include_divergent,
        build_cmd: if a.no_build {
            None
        } else {
            a.build.build_cmd.filter(|c| !c.trim().is_empty())
        },
        build_dir: a.build.build_dir,
        timeout: Duration::from_secs(a.timeout),
        keep_going: a.keep_going,
        records_dir: a.records,
        max_excerpt_lines: a.excerpt_lines,
        skip: if a.skip_approved {
            crate::merge::approved_drops(&repo_for_skip)
        } else {
            Default::default()
        },
    };
    if a.dry_run {
        print!("{}", squish::render_plan(&squish::plan(&cfg)?));
        println!(
            "
(dry run: nothing written)"
        );
        return Ok(());
    }
    let out = squish::run(&cfg)?;
    print!(
        "
{}",
        squish::render(&out)
    );
    println!("report: {}", out.report.display());
    squish::finish_event(&out);
    if out.halt.is_some() {
        std::process::exit(1);
    }
    Ok(())
}

fn overview_cmd(a: OverviewArgs) -> Result<()> {
    let repo = a.repo.resolve()?;
    let origin = (a.base.base != "HEAD").then_some(a.base.base.as_str());
    print!("{}", crate::overview::gather(&repo, origin)?.render());
    Ok(())
}

fn pending_cmd(a: PendingArgs) -> Result<()> {
    let repo = a.repo.resolve()?;
    let into_sha = git::resolve(&repo, &a.into)?;
    let into = if a.into == "HEAD" {
        crate::merge::current_branch(&repo).unwrap_or_else(|_| "HEAD".into())
    } else {
        a.into.clone()
    };
    let p = pending::scan(&repo, &into_sha, &a.branches)?;
    let text = pending::render(&p, &into, &into_sha);
    let picks = p.picks().count();
    let reverts = p
        .entries
        .iter()
        .filter(|e| e.source.is_some() && e.direction == git::Direction::Revert)
        .count();
    let own = p.entries.iter().filter(|e| e.source.is_none()).count();
    match &a.out {
        Some(path) => {
            std::fs::write(path, &text).with_context(|| format!("writing {}", path.display()))?;
            eprintln!(
                "{picks} pick(s), {reverts} revert(s), {own} commit(s) without an upstream source, \
                 from {} branch(es), written to {}",
                p.branches.len(),
                path.display()
            );
        }
        None => print!("{text}"),
    }
    Ok(())
}

fn cves_cmd(a: CvesArgs) -> Result<()> {
    let repo = a.repo.resolve()?;
    let results_path = resolve_join(&repo, a.results, a.run_dir, a.name.as_deref())?;
    let mut cat = catalog::Catalog::open(
        &repo,
        &a.base.base,
        &a.upstream.upstream,
        results_path.as_deref(),
    )?;
    cat.load_history(a.history)?;
    let vulns = a.vulns.require()?;
    enrich(&mut cat, a.compiled.compiled_set.as_deref(), Some(&vulns))?;
    // Relevance of rows without a record is read from git, for the rows the census reports on.
    if cat.has_compiled() {
        let cve_rows: Vec<usize> = (0..cat.rows.len())
            .filter(|&i| cat.rows[i].introduces_cve() || cat.rows[i].fixes_cve())
            .collect();
        for i in cve_rows {
            cat.resolve_relevance(i);
        }
    }
    // The survey covers the whole history, beyond the rows read above.
    let survey = crate::survey::run(&repo, &cat.base, &cat.upstream, cat.cve_index());
    for n in &survey.notes {
        eprintln!("survey: {n}");
    }
    cat.apply_survey(survey);
    report::print_cves(&cat);
    Ok(())
}

fn export_cmd(a: ExportArgs) -> Result<()> {
    use crate::git::Direction;
    let repo = a.repo.resolve()?;
    let item = |sha: &str, direction| export::Item {
        sha: sha.to_string(),
        direction,
        note: None,
    };
    let mut items: Vec<export::Item> = a.picks.iter().map(|s| item(s, Direction::Pick)).collect();
    items.extend(a.reverts.iter().map(|s| item(s, Direction::Revert)));
    if let Some(file) = &a.list {
        let text =
            std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let mut words = line.split_whitespace();
            match (words.next(), words.next()) {
                (None, _) => {}
                (Some("pick"), Some(rev)) => items.push(item(rev, Direction::Pick)),
                (Some("revert"), Some(rev)) => items.push(item(rev, Direction::Revert)),
                (Some(rev), _) => items.push(item(rev, Direction::Pick)),
            }
        }
    }
    if items.is_empty() {
        bail!("nothing to export: give revisions to pick, --revert <rev>, or --list <file>");
    }
    let cves = match &a.vulns.vulns_dir {
        Some(dir) => Some(
            annotate::CveIndex::build(dir)
                .with_context(|| format!("building CVE index from {}", dir.display()))?,
        ),
        None => None,
    };
    let out_dir = a
        .out
        .unwrap_or_else(|| export::stamped_dir(&a.patches.patch_dir));
    let branch = if a.no_branch || a.independent {
        None
    } else {
        Some(a.branch.unwrap_or_else(|| export::default_branch(&out_dir)))
    };
    let cfg = export::Config {
        repo,
        base: a.base.base,
        items,
        out_dir,
        independent: a.independent,
        cves,
        branch,
    };
    let e = export::run(&cfg)?;
    print!("{}", export::summary_text(&e, cfg.independent));
    println!("patches: {}", e.out_dir.display());
    Ok(())
}

/// Resolve the results file a browser or list joins: an explicit file, then a run directory, then a
/// named run, otherwise the most recent run (none when the repository has no runs).
fn resolve_join(
    repo: &Path,
    results: Option<PathBuf>,
    run_dir: Option<PathBuf>,
    name: Option<&str>,
) -> Result<Option<PathBuf>> {
    Ok(if let Some(p) = results {
        Some(p)
    } else if let Some(dir) = run_dir {
        Some(dir.join("results.jsonl"))
    } else if let Some(name) = name {
        Some(default_run_dir(repo, name)?.join("results.jsonl"))
    } else {
        resolve_latest_results(repo).ok()
    })
}

/// Load the optional relevance and CVE layers onto a catalog: a compiled set (skipped with a note when
/// the file is missing or empty) and a CVE index (which adds to the CVE lists of every row, swept or
/// not). With both, the relevance of the upstream CVE fixes is settled, since an introduced CVE whose
/// every fix touches no compiled file is not in the build.
/// Load the compiled set and CVE index into `cat`. Returns whether a vulns path was given whose
/// index holds no records (a wrong path).
fn enrich(
    cat: &mut catalog::Catalog,
    compiled: Option<&Path>,
    vulns: Option<&Path>,
) -> Result<bool> {
    let mut empty = false;
    if let Some(path) = compiled {
        if candidates::compiled_set_present(path) {
            cat.set_compiled(candidates::load_compiled_set(path)?);
        } else {
            eprintln!(
                "compiled set {} missing or empty; relevance unknown",
                path.display()
            );
        }
    }
    if let Some(dir) = vulns {
        eprintln!("indexing CVEs from {} ...", dir.display());
        let idx = annotate::CveIndex::build(dir)
            .with_context(|| format!("building CVE index from {}", dir.display()))?;
        let (f, i) = idx.len();
        empty = f == 0 && i == 0;
        if empty {
            eprintln!(
                "warning: no CVE records under {} (expected the kernel.org vulns repository or \
                 its cve/ folder); no CVE states will show",
                dir.display()
            );
        }
        cat.set_cve_index(idx)?;
        let fixes: Vec<usize> = (0..cat.base_index)
            .filter(|&i| cat.rows[i].fixes_cve())
            .collect();
        cat.resolve_relevance_many(&fixes);
    }
    Ok(empty)
}

fn browse_cmd(a: BrowseArgs) -> Result<()> {
    let repo = a.repo.resolve()?;
    // A chain of integrated batches ahead of the base is where work continues: the base moves to
    // its tip, and with no run chosen the verdicts come from the run kept for that tip.
    let chain = if a.chain && !a.hard_base {
        crate::merge::chain_head(&repo, &a.base.base)?
    } else {
        None
    };
    let explicit = a.results.is_some() || a.run_dir.is_some() || a.name.is_some();
    let base = chain.clone().unwrap_or_else(|| a.base.base.clone());
    let note = chain.as_ref().map(|tip| {
        format!(
            "continuing on the integrated chain {} at {} (ahead of {}) as --chain asked; M merges \
             the chain",
            crate::merge::CHAIN,
            crate::git::short(tip),
            a.base.base
        )
    });
    let results_path = match &chain {
        Some(tip) if !explicit => Some(
            git::common_dir(&repo)?
                .join("benos-kernel-tool")
                .join("runs")
                .join(crate::merge::run_name_for(tip))
                .join("results.jsonl"),
        ),
        // With no run named, the run kept for this base (`base-<sha12>`, which a sweep from the
        // browser makes when the base has moved) comes before `default` and the newest run: their
        // verdicts may belong to another base.
        _ if !explicit && base_run(&repo, &base)?.as_deref().is_some_and(Path::exists) => {
            base_run(&repo, &base)?
        }
        _ => resolve_join(&repo, a.results, a.run_dir, a.name.as_deref())?,
    };
    let label = match &results_path {
        Some(p) => p
            .parent()
            .and_then(|d| d.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| p.display().to_string()),
        None => "no run".to_string(),
    };
    let mut cat =
        catalog::Catalog::open(&repo, &base, &a.upstream.upstream, results_path.as_deref())?;
    // The compiled-set path is made absolute against the launch directory, so the sweep child and
    // the notes shown in the browser name the same file. With none configured, the joined run's own
    // `compiled.txt` is used; a sweep from the browser generates it there.
    let compiled_path = match &a.compiled.compiled_set {
        Some(p) => Some(absolute(p)?),
        None => results_path
            .as_deref()
            .and_then(Path::parent)
            .map(|d| d.join("compiled.txt")),
    };
    if a.daemon {
        let (Some(vulns), Some(cmd)) = (&a.vulns.vulns_dir, &a.build.build_cmd) else {
            bail!(
                "the secure worker needs a vulns checkout and a build command (BKT_VULNS_DIR, \
                 BKT_BUILD_CMD)"
            );
        };
        if let Some((pid, b)) = crate::secure::running(&repo) {
            println!(
                "a secure worker is already running (pid {pid}, base {})",
                crate::git::short(&b)
            );
            return Ok(());
        }
        let args = secure_args(
            &cat.base,
            &a.upstream.upstream,
            &absolute(vulns)?,
            compiled_path.as_deref(),
            cmd,
            a.build.build_dir.as_deref(),
            a.bg_cores.filter(|&n| n > 0),
            follow_ref(&a.base.base, chain.is_some()).as_deref(),
        );
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("toboggan"));
        let mut full = vec!["--repo".to_string(), repo.to_string_lossy().into_owned()];
        full.extend(args);
        let (mut child, unit) = crate::secure::spawn_detached(&exe, &repo, &full)?;
        let how = match unit {
            Some(unit) => {
                let st = child.wait()?;
                if !st.success() {
                    bail!(
                        "systemd-run could not start unit {unit} ({st}); BKT_DETACH=plain starts \
                         the worker without systemd"
                    );
                }
                format!("user unit {unit}")
            }
            None => format!("pid {}", child.id()),
        };
        println!(
            "secure worker started ({how}); log {}, report {}",
            crate::secure::dir(&repo)?.join("worker.log").display(),
            crate::secure::dir(&repo)?.join("report.txt").display()
        );
        return Ok(());
    }
    // The browser takes the screen, so a vulns path without records is said in its status line.
    let empty_vulns = enrich(
        &mut cat,
        compiled_path.as_deref(),
        a.vulns.vulns_dir.as_deref(),
    )?;
    let note = if empty_vulns {
        Some(format!(
            "no CVE records under {} (BKT_VULNS_DIR): no CVE states, no yellow bar",
            a.vulns.vulns_dir.as_deref().unwrap().display()
        ))
    } else {
        note
    };
    let opts = browse::Options {
        patch_dir: a.patches.patch_dir,
        vulns_dir: a.vulns.vulns_dir,
        build_cmd: a.build.build_cmd,
        build_dir: a.build.build_dir,
        compiled_set: compiled_path,
        note,
        compiled_in_run: a.compiled.compiled_set.is_none(),
        bg_cores: a.bg_cores.filter(|&n| n > 0),
        follow: follow_ref(&a.base.base, chain.is_some()),
        start_compiled: a.start_filter == "compiled",
        origin: (a.base.base != "HEAD").then(|| a.base.base.clone()),
    };
    browse::run(cat, label, opts)
}

/// `<runs>/base-<sha12>/results.jsonl` for `base` resolved in `repo`.
fn base_run(repo: &Path, base: &str) -> Result<Option<PathBuf>> {
    let Ok(sha) = git::resolve(repo, base) else {
        return Ok(None);
    };
    Ok(Some(
        git::common_dir(repo)?
            .join("benos-kernel-tool")
            .join("runs")
            .join(crate::merge::run_name_for(&sha))
            .join("results.jsonl"),
    ))
}

/// `p` as an absolute path: unchanged when already absolute, else joined to the current directory.
/// The file need not exist.
fn absolute(p: &Path) -> Result<PathBuf> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .context("reading the current directory")?
            .join(p))
    }
}

fn integrate_cmd(a: IntegrateArgs) -> Result<()> {
    use std::io::Read;
    let repo = a.repo.resolve()?;

    let mut revs: Vec<String> = a.commits.clone();
    let push_lines = |text: &str, revs: &mut Vec<String>| {
        let mut reverts = 0;
        for line in text.lines() {
            if let Some(rev) = candidates::list_pick(line, &mut reverts) {
                revs.push(rev.to_string());
            }
        }
        if reverts > 0 {
            eprintln!(
                "[candidates] {reverts} `revert` line(s) skipped; integrate stacks picks only"
            );
        }
    };
    if let Some(file) = &a.candidates {
        let text = std::fs::read_to_string(file)
            .with_context(|| format!("reading candidate list {}", file.display()))?;
        push_lines(&text, &mut revs);
    }
    if a.stdin {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .context("reading candidate list from stdin")?;
        push_lines(&s, &mut revs);
    }
    if let Some(branch) = &a.stack {
        let mut stack = git::log_range(&repo, &format!("{}..{branch}", a.base.base))?;
        if stack.is_empty() {
            bail!("--stack {branch}: no commits in {}..{branch}", a.base.base);
        }
        stack.reverse();
        revs.extend(stack.into_iter().map(|c| c.commit.sha));
    }
    if revs.is_empty() {
        bail!(
            "no commits given; pass revisions, --candidates <file>, --stdin, or --stack <branch>"
        );
    }

    let run_dir = match a.run_dir {
        Some(d) => d,
        None => git::common_dir(&repo)?
            .join("benos-kernel-tool")
            .join("integrate")
            .join(&a.name),
    };

    let cfg = integrate::IntegrateConfig {
        repo,
        base_rev: a.base.base,
        candidates: revs,
        build_cmd: a.build.require_cmd()?,
        build_dir: a.build.build_dir,
        run_dir,
        timeout: Duration::from_secs(a.timeout),
        branch: a.branch,
        upstream: a.upstream,
        max_excerpt_lines: a.excerpt_lines,
        stack: a.stack,
    };
    integrate::run(&cfg)
}

fn compiled_set(a: CompiledSetArgs) -> Result<()> {
    let paths = compiled::generate(&a.repo.repo, &a.out_dir)?;
    match &a.output {
        Some(p) => {
            std::fs::write(p, format!("{}\n", paths.join("\n")))
                .with_context(|| format!("writing {}", p.display()))?;
            eprintln!("compiled-set: {} paths -> {}", paths.len(), p.display());
        }
        None => {
            for p in &paths {
                println!("{p}");
            }
            eprintln!("compiled-set: {} paths", paths.len());
        }
    }
    Ok(())
}

fn revert_impact(a: RevertImpactArgs) -> Result<()> {
    let repo = a.repo.resolve()?;
    let cve_index = match &a.vulns.vulns_dir {
        Some(dir) => {
            let idx = annotate::CveIndex::build(dir)
                .with_context(|| format!("building CVE index from {}", dir.display()))?;
            Some(idx)
        }
        None => None,
    };
    revert::run(&repo, &a.commits, cve_index.as_ref(), a.run_dir)
}

fn list(a: ListArgs) -> Result<()> {
    let repo = a.repo.resolve()?;
    let results_path = resolve_join(&repo, a.results, a.run_dir, a.name.as_deref())?;
    let date = |s: &Option<String>, flag: &str| -> Result<Option<i64>> {
        match s {
            Some(v) => catalog::parse_date(v)
                .map(Some)
                .ok_or_else(|| anyhow::anyhow!("{flag} takes a date as YYYY-MM-DD, not '{v}'")),
            None => Ok(None),
        }
    };
    let filter = catalog::Filter {
        status: match a.status.as_str() {
            "all" => catalog::StatusFilter::All,
            "actionable" => catalog::StatusFilter::Actionable,
            "builds" => catalog::StatusFilter::Builds,
            "conflict" => catalog::StatusFilter::Conflict,
            other => bail!("--status takes all, actionable, builds, or conflict, not '{other}'"),
        },
        cve_only: a.cve,
        hide_settled: a.hide_settled,
        relevant_only: false,
        only: None,
        states: match &a.state {
            None => None,
            Some(list) => {
                let mut set = std::collections::BTreeSet::new();
                for w in list.split(',') {
                    match catalog::State::parse(w) {
                        Some(st) => {
                            set.insert(st);
                        }
                        None => bail!(
                            "--state: unknown state '{w}'; use labels as in the list (CVE-REV, \
                             CVE-OPEN, CVE-FIX, CVE-OK, green, conflict, breaks, -, tree, irrel, error)"
                        ),
                    }
                }
                Some(set)
            }
        },
        text: a.grep,
        since: date(&a.since, "--since")?,
        until: date(&a.until, "--until")?,
    };

    let mut cat = catalog::Catalog::open(
        &repo,
        &a.base.base,
        &a.upstream.upstream,
        results_path.as_deref(),
    )?;
    enrich(
        &mut cat,
        a.compiled.compiled_set.as_deref(),
        a.vulns.vulns_dir.as_deref(),
    )?;
    if !a.all {
        cat.load_history(a.below.clamp(1, catalog::HISTORY_CHUNK))?;
    }
    report::print_catalog(
        &cat,
        &filter,
        results_path.as_deref(),
        a.all,
        a.above,
        a.below,
    );
    Ok(())
}

/// The default run directory for a repository and run name.
fn default_run_dir(repo: &Path, name: &str) -> Result<PathBuf> {
    Ok(git::common_dir(repo)?
        .join("benos-kernel-tool")
        .join("runs")
        .join(name))
}

fn report(a: ReportArgs) -> Result<()> {
    // Explicit file wins; then an explicit run directory; then a named run; otherwise the most recent
    // run under the repository's runs directory, falling back to `default`.
    let results_path = if let Some(p) = a.results {
        p
    } else if let Some(dir) = a.run_dir {
        dir.join("results.jsonl")
    } else {
        let repo = a.repo.resolve()?;
        if let Some(name) = &a.name {
            default_run_dir(&repo, name)?.join("results.jsonl")
        } else {
            resolve_latest_results(&repo)?
        }
    };
    if !results_path.exists() {
        bail!(
            "no results at {}; run a sweep first, or pass the results file or --run-dir",
            results_path.display()
        );
    }
    report::print(&results_path)
}

/// The results file of the most recently modified run, or the `default` run when present. Used when
/// `report` is given no file, run directory, or name.
fn resolve_latest_results(repo: &Path) -> Result<PathBuf> {
    let runs = git::common_dir(repo)?
        .join("benos-kernel-tool")
        .join("runs");
    let default = runs.join("default").join("results.jsonl");
    if default.exists() {
        return Ok(default);
    }
    let mut newest: Option<(std::time::SystemTime, PathBuf)> = None;
    if let Ok(entries) = std::fs::read_dir(&runs) {
        for entry in entries.flatten() {
            let candidate = entry.path().join("results.jsonl");
            if let Ok(meta) = std::fs::metadata(&candidate) {
                let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                if newest.as_ref().map(|(t, _)| mtime > *t).unwrap_or(true) {
                    newest = Some((mtime, candidate));
                }
            }
        }
    }
    newest.map(|(_, p)| p).ok_or_else(|| {
        anyhow::anyhow!(
            "no runs found under {}; run a sweep first, or pass the results file or --run-dir",
            runs.display()
        )
    })
}

fn run(a: RunArgs) -> Result<()> {
    let repo = a.repo.resolve()?;

    let candidates = if let Some(tip) = &a.range {
        candidates::from_range(&repo, &a.base.base, tip)?
    } else if let Some(file) = &a.candidates {
        candidates::from_revs(&repo, candidates::RevSource::File(file.clone()))?
    } else if a.stdin {
        candidates::from_revs(&repo, candidates::RevSource::Stdin)?
    } else {
        bail!("one of --range, --candidates, or --stdin is required");
    };

    if candidates.is_empty() {
        eprintln!("no candidates; nothing to do");
        return Ok(());
    }

    let run_dir = match a.run_dir {
        Some(d) => d,
        None => default_run_dir(&repo, &a.name)?,
    };

    // A missing or empty --compiled-set file is generated by the spine from the run's own build output
    // once the baseline has populated it; an existing file is loaded as given.
    let (compiled_set, compiled_set_generate) = match &a.compiled.compiled_set {
        Some(p) if candidates::compiled_set_present(p) => {
            (Some(candidates::load_compiled_set(p)?), None)
        }
        Some(p) => (None, Some(p.clone())),
        None => (None, None),
    };

    let cve_index = match &a.vulns.vulns_dir {
        Some(dir) => {
            let idx = annotate::CveIndex::build(dir)
                .with_context(|| format!("building CVE index from {}", dir.display()))?;
            let (fix_shas, intro_shas) = idx.len();
            eprintln!(
                "CVE index: {fix_shas} fixing, {intro_shas} introducing shas from {}",
                dir.display()
            );
            Some(idx)
        }
        None => None,
    };

    let mut cfg = spine::RunConfig {
        repo,
        base_rev: a.base.base,
        candidates,
        build_cmd: a.build.require_cmd()?,
        build_dir: a.build.build_dir,
        run_dir,
        timeout: Duration::from_secs(a.timeout),
        redo: a.redo,
        skip_baseline: a.skip_baseline,
        apply_only: a.apply_only,
        stop_after_applies: None,
        compiled_set,
        compiled_set_generate,
        compiled_set_optional: a.compiled_set_optional,
        ignore_prefixes: a.ignore_paths,
        cve_index,
        max_excerpt_lines: a.excerpt_lines,
        progress: None,
    };

    let results_path = match spine::run(&mut cfg) {
        Ok(p) => p,
        Err(e) => {
            if let Some(b) = e.downcast_ref::<spine::BaseMoved>() {
                crate::events::finish(
                    crate::events::Outcome::Refused,
                    Some("base_moved"),
                    b.to_string(),
                    None,
                    None,
                    None,
                );
            }
            return Err(e);
        }
    };
    eprintln!("results: {}", results_path.display());
    if crate::build::interrupted() {
        crate::events::finish(
            crate::events::Outcome::Stopped,
            None,
            "sweep stopped; verdicts so far are kept",
            None,
            None,
            Some(&results_path),
        );
    } else {
        crate::events::finish(
            crate::events::Outcome::Ok,
            None,
            "sweep finished",
            None,
            None,
            Some(&results_path),
        );
    }
    report::print(&results_path)
}

fn build_safe_cmd(a: BuildSafeArgs) -> Result<()> {
    let repo = a.repo.resolve()?;
    let jobs = crate::active::blocking(&repo, a.own_worktree.as_deref())?;
    let locks = crate::active::git_locks(&repo);
    if !a.quiet {
        for j in &jobs {
            let age = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
                .saturating_sub(j.started);
            println!(
                "running: pid {} for {}, work tree {}\n         {}",
                j.pid,
                crate::browse::short_duration(Duration::from_secs(age)),
                j.worktree.display(),
                j.command
            );
        }
        for l in &locks {
            println!(
                "git lock: {} (left by an interrupted git command, or one running now; remove it \
                 once no git process is running)",
                l.display()
            );
        }
        if jobs.is_empty() {
            println!(
                "build-safe: no toboggan job holds state in {}",
                repo.display()
            );
        } else {
            println!(
                "build-safe: NOT SAFE, {} toboggan job(s) running in {}; stop them (Esc in the \
                 browser) or wait",
                jobs.len(),
                repo.display()
            );
        }
    }
    if !jobs.is_empty() {
        std::process::exit(1);
    }
    Ok(())
}

fn verdict_cmd(a: VerdictArgs) -> Result<()> {
    let repo = a.repo.resolve()?;
    let sha = crate::git::resolve(&repo, &a.commit)?;
    let index = match &a.vulns.vulns_dir {
        Some(d) => Some(crate::annotate::CveIndex::build(d)?),
        None => None,
    };
    // The temporary work tree lives beside the other job trees and is removed on drop.
    let tree = match &a.at {
        Some(at) => {
            let at = crate::git::resolve(&repo, at)?;
            let path = crate::git::common_dir(&repo)?
                .join("benos-kernel-tool")
                .join("verdict")
                .join("worktree");
            Some(crate::worktree::Worktree::create(&repo, &path, &at)?)
        }
        None => None,
    };
    let wt = tree.as_ref().map_or(repo.as_path(), |t| t.path());
    let mut exam = crate::verdict::examine(wt, &sha, index.as_ref())?;
    if !exam.verdict.is_included() {
        exam.references = crate::reference::lookup(&repo, &sha).unwrap_or_default();
    }
    let subject = crate::git::git_out(&repo, &["log", "-n1", "--format=%s", &sha])?;
    println!("{} {}", crate::git::short(&sha), subject.trim());
    for l in exam.detail() {
        println!("  {l}");
    }
    if let Some(out) = &a.reduced {
        match crate::verdict::reduced_patch(wt, &sha)? {
            Some(p) => {
                std::fs::write(out, p).with_context(|| format!("writing {}", out.display()))?;
                println!(
                    "reduced patch (missing hunks that apply): {}",
                    out.display()
                );
            }
            None => println!("no missing hunk applies on its own; no reduced patch written"),
        }
    }
    Ok(())
}

fn resolve_cmd(a: ResolveArgs) -> Result<()> {
    let repo = a.repo.resolve()?;
    let sha = crate::git::resolve(&repo, &a.commit)?;
    let onto = crate::git::resolve(&repo, &a.base.base)?;
    let done = if a.forget {
        crate::resolve::forget(&repo, &sha, &onto)?
    } else {
        crate::resolve::interactive(&repo, &sha, &onto)?
    };
    println!("{}", done.message(crate::git::short(&sha)));
    Ok(())
}

fn refs_cmd(a: RefsArgs) -> Result<()> {
    let repo = a.repo.resolve()?;
    let refs = crate::config::references();
    if refs.is_empty() {
        println!(
            "no reference trees: set {} to name=<ref> or name=<url>#<branch> entries",
            crate::config::key::REFERENCE
        );
        return Ok(());
    }
    if a.fetch {
        for line in crate::reference::fetch_all(&repo) {
            println!("{line}");
        }
    }
    for (r, tip) in crate::reference::tips(&repo, &refs) {
        let source = r.url.as_deref().unwrap_or("(this repository)");
        match tip {
            Ok(t) => {
                println!(
                    "{}: {source} {} at {}",
                    r.name,
                    r.branch,
                    crate::git::short(&t)
                );
                if crate::reference::contained(&repo, &t) {
                    println!(
                        "  already contained in HEAD: it carries nothing this tree lacks and is \
                         skipped in lookups; name a tree that is not merged here"
                    );
                }
            }
            Err(e) => println!("{}: {source} {}: {e}", r.name, r.branch),
        }
    }
    for c in &a.commits {
        let sha = crate::git::resolve(&repo, c)?;
        let subject = crate::git::git_out(&repo, &["log", "-n1", "--format=%s", &sha])?;
        println!("\n{} {}", crate::git::short(&sha), subject.trim());
        let hits = crate::reference::lookup(&repo, &sha)?;
        if hits.is_empty() {
            println!("  no reference tree carries or reverts it");
        }
        for h in hits {
            println!("  {}", h.line());
        }
    }
    Ok(())
}

fn merge_cmd(a: MergeArgs) -> Result<()> {
    let m = crate::merge::merge(&a.repo.repo, &a.branch, a.untested)?;
    println!(
        "merged {} into {}: {} commit(s), merge commit {}",
        a.branch,
        m.into,
        m.commits,
        crate::git::short(&m.head)
    );
    if let Some(note) = m.edits_note() {
        println!("{note}");
    }
    if m.untested {
        println!("note: merged with --untested; no build has passed the merged tree");
    }
    for b in &m.retired {
        println!("retired {b} to the attic: {} holds it", m.into);
    }
    println!(
        "nothing was pushed. Undo with: git reset --hard ORIG_HEAD. Keep working on it with: \
         --base {} --name {}",
        m.into,
        crate::merge::run_name_for(&m.head)
    );
    crate::events::finish(
        crate::events::Outcome::Ok,
        m.untested.then_some("untested"),
        format!(
            "merged {} into {}: {} commit(s)",
            a.branch, m.into, m.commits
        ),
        Some(&m.into),
        Some(&m.head),
        None,
    );
    Ok(())
}
