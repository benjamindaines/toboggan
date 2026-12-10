// The browser: a full-screen reader over the commit catalog, opened by running `toboggan` with no
// subcommand (or `toboggan browse`). It never applies or builds anything.
//
// Layout and keys follow gitomic's commit browsers (the `log` browser in history.rs and the cherry-pick
// screen in cherry_ui.rs), from which the diff styling, the terminal set-up and the off-loop diff worker
// are adapted. The list holds the upstream range above the base and the base's history below, newest
// first, and opens with the base selected. The history below is read from the catalog's pipe as the
// cursor approaches the end of what is loaded. The right pane shows the sweep record of the selected
// commit (status, conflict files, build error, CVEs) above its `git show`. A bar under the list counts
// the CVE fixes and reverts the sweep could not take, and `n`/`N` step through them.
//
// Keys, list pane:
//   j/k, arrows   move              g/G, Home/End   first/last        PgUp/PgDn, Ctrl-u/d  page
//   l, Enter, Tab open the diff     b  back to the base               f  the frontier
//   n/N           next/previous skipped CVE fix or revert
//   s             cycle the status filter (all, actionable, builds, conflict)
//   c             only CVE-tagged commits          i  hide already-applied and irrelevant commits
//   /             filter by text (sha or subject); an empty filter clears it
//   @             jump to a date (YYYY-MM-DD)      x  clear every filter
//   q, Esc        quit
// Keys, diff pane:
//   j/k, J/K      scroll            Ctrl-u/d  half page     g/G  top/bottom    H/L  sideways
//   h, Esc, Tab   back to the list  q  quit
//
// Everything except the terminal is testable: `App` consumes key events and reports whether to quit,
// and the diff text is read on the spot when no worker is attached (the tests).

use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, List, ListItem, ListState, Paragraph};
use ratatui::Frame;

use crate::catalog::{format_date, parse_date, Catalog, Filter, Row, Side, State, StatusFilter};
use crate::export;
use crate::git::Direction;

mod footer;
mod integrate;
mod job;
mod list;
mod marks;
mod overview;
mod related;
mod reports;
mod sweep;

pub use list::tree_glyph;

/// History rows are read when the cursor comes this close to the end of the loaded list.
const LOAD_MARGIN: usize = 50;
/// History chunks read per cursor move at most. A filter that hides history rows (the on-tree
/// state) would otherwise read the base's whole history, hundreds of thousands of commits on a
/// kernel, in one blocking loop while it looks for a visible row.
const LOAD_CHUNKS_PER_STEP: usize = 4;
/// Columns moved by one sideways scroll key press.
const H_STEP: usize = 8;
/// Diffs longer than this are cut, so a commit touching a generated file cannot stall the screen.
const MAX_DIFF_LINES: usize = 20_000;
/// How often the event loop wakes to collect a diff while one is being produced.
const POLL: Duration = Duration::from_millis(50);

/// A commit's text, styled once, with the width of its widest line for sideways scrolling.
pub struct DiffView {
    pub lines: Vec<Line<'static>>,
    pub max_width: usize,
}

/// Turn a build log into styled lines: compiler errors red, warnings yellow, Kbuild step lines
/// dim. ANSI colour sequences are dropped and other control characters replaced, as in
/// `style_diff`. Returns the view and the index of the first error line, if any.
pub fn style_log(text: &str) -> (DiffView, Option<usize>) {
    let mut lines = Vec::new();
    let mut max_width = 0;
    let mut first_error = None;
    for raw in text.lines() {
        let mut clean = String::new();
        let mut chars = raw.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                // CSI sequence: ESC [ parameters final-byte.
                '\u{1b}' if chars.peek() == Some(&'[') => {
                    chars.next();
                    for d in chars.by_ref() {
                        if ('@'..='~').contains(&d) {
                            break;
                        }
                    }
                }
                '\t' => clean.push_str("    "),
                c if c.is_control() => clean.push('\u{b7}'),
                c => clean.push(c),
            }
        }
        let lower = clean.to_lowercase();
        let style = if lower.contains("error") || lower.contains("undefined reference") {
            if first_error.is_none() {
                first_error = Some(lines.len());
            }
            Style::new().fg(Color::Red)
        } else if lower.contains("warning") {
            Style::new().fg(Color::Yellow)
        } else if crate::progress::kbuild_stage(&clean).is_some() {
            Style::new().fg(Color::DarkGray)
        } else {
            Style::new()
        };
        max_width = max_width.max(clean.chars().count());
        lines.push(Line::from(Span::styled(clean, style)));
    }
    if lines.is_empty() {
        lines.push(Line::from("(empty log)"));
    }
    (DiffView { lines, max_width }, first_error)
}

/// Turn `git show` text into styled lines (adapted from gitomic's `pick::style_diff`). Tabs are
/// expanded and control characters replaced, since a raw escape sequence in a diffed file would
/// otherwise reach the terminal. Patch lines are coloured only after the first `diff --git` line.
pub fn style_diff(text: &str) -> DiffView {
    let mut lines = Vec::new();
    let mut max_width = 0;
    let mut in_patch = false;
    for (n, raw) in text.lines().enumerate() {
        if n >= MAX_DIFF_LINES {
            let more = text.lines().count() - MAX_DIFF_LINES;
            lines.push(Line::from(Span::styled(
                format!("... {more} more line(s) not shown"),
                Style::new().fg(Color::Yellow),
            )));
            break;
        }
        let clean: String = raw
            .chars()
            .flat_map(|c| match c {
                '\t' => vec![' '; 4],
                c if c.is_control() => vec!['\u{b7}'],
                c => vec![c],
            })
            .collect();
        if clean.starts_with("diff --git") {
            in_patch = true;
        }
        let style = if in_patch {
            if clean.starts_with("+++") || clean.starts_with("---") {
                Style::new().add_modifier(Modifier::BOLD)
            } else if clean.starts_with('+') {
                Style::new().fg(Color::Green)
            } else if clean.starts_with('-') {
                Style::new().fg(Color::Red)
            } else if clean.starts_with("@@") {
                Style::new().fg(Color::Cyan)
            } else if !clean.starts_with(' ') && !clean.is_empty() {
                Style::new().add_modifier(Modifier::BOLD)
            } else {
                Style::new()
            }
        } else if n == 0 {
            Style::new().fg(Color::Yellow)
        } else {
            Style::new()
        };
        let line = Line::from(Span::styled(clean, style));
        max_width = max_width.max(line.width());
        lines.push(line);
    }
    DiffView { lines, max_width }
}

/// The text the diff pane shows for a commit: its header, message, stat, and patch.
fn show_text(
    repo: &Path,
    sha: &str,
    cancel: Option<&Cancel>,
) -> std::result::Result<String, String> {
    let mut child = crate::git::cmd(repo)
        .args(["show", "--stat", "--patch", "--format=fuller", sha])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawning git show: {e}"))?;
    if let Some(c) = cancel {
        c.pid.store(child.id(), Ordering::SeqCst);
        if c.is_cancelled() {
            let _ = child.kill();
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("git show: {e}"));
    if let Some(c) = cancel {
        c.pid.store(0, Ordering::SeqCst);
    }
    let out = out?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Cancellation handle for one diff fetch: firing it kills the running `git show` (after gitomic's
/// `git::Cancel`).
#[derive(Default)]
struct Cancel {
    fired: AtomicBool,
    pid: AtomicU32,
}

impl Cancel {
    fn cancel(&self) {
        self.fired.store(true, Ordering::SeqCst);
        let pid = self.pid.load(Ordering::SeqCst);
        if pid != 0 {
            // SAFETY: `kill` only sends a signal. The id is cleared before the child is reaped, so a
            // stale id can name only a process that exited within the same instant.
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }
    }

    fn is_cancelled(&self) -> bool {
        self.fired.load(Ordering::SeqCst)
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A finished fetch: the commit it was for and the text, or `None` when it was dropped.
type Answer = (String, Option<std::result::Result<String, String>>);

/// The fetch in flight, if any: its commit and the handle that kills it.
type Running = Arc<Mutex<Option<(String, Arc<Cancel>)>>>;

/// One thread that produces diffs off the event loop (adapted from gitomic's `DiffWorker`). Requests
/// are answered latest first: queued older requests are dropped, and a request for another commit kills
/// the fetch running now, so a diff scrolled past stops costing CPU at once.
struct DiffWorker {
    requests: Sender<String>,
    running: Running,
    done: Receiver<Answer>,
}

impl DiffWorker {
    fn start(repo: PathBuf) -> DiffWorker {
        let (requests, queue) = mpsc::channel::<String>();
        let (answers, done) = mpsc::channel::<Answer>();
        let running: Running = Arc::new(Mutex::new(None));
        let shared = Arc::clone(&running);
        thread::spawn(move || {
            while let Ok(mut sha) = queue.recv() {
                while let Ok(newer) = queue.try_recv() {
                    let _ = answers.send((sha, None));
                    sha = newer;
                }
                let cancel = Arc::new(Cancel::default());
                *lock(&shared) = Some((sha.clone(), Arc::clone(&cancel)));
                let text = show_text(&repo, &sha, Some(&cancel));
                *lock(&shared) = None;
                let answer = if cancel.is_cancelled() {
                    (sha, None)
                } else {
                    (sha, Some(text))
                };
                if answers.send(answer).is_err() {
                    break;
                }
            }
        });
        DiffWorker {
            requests,
            running,
            done,
        }
    }

    fn request(&self, sha: &str) {
        if let Some((running, cancel)) = lock(&self.running).as_ref() {
            if running != sha {
                cancel.cancel();
            }
        }
        let _ = self.requests.send(sha.to_string());
    }
}

impl Drop for DiffWorker {
    fn drop(&mut self) {
        if let Some((_, cancel)) = lock(&self.running).as_ref() {
            cancel.cancel();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Focus {
    List,
    Diff,
}

/// A line being typed at the bottom of the screen.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Input {
    Filter(String),
    Date(String),
    /// How many of the oldest unprocessed commits to sweep, and whether the sweep is a redo
    /// (then the oldest commits whatever their verdicts).
    SweepCount(String, bool),
}

/// What a key press asks of the event loop.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Continue,
    Quit,
}

/// The browser's state.
pub struct App {
    cat: Catalog,
    filter: Filter,
    /// Catalog indices of the rows the filter admits, in catalog order.
    visible: Vec<usize>,
    /// Position in `visible`.
    cursor: usize,
    /// First position in `visible` drawn at the top of the list pane.
    offset: usize,
    list_h: usize,
    focus: Focus,
    views: HashMap<String, DiffView>,
    /// The right pane shows the selected commit's build log instead of its patch (`v`), for rows
    /// whose record has one.
    show_log: bool,
    /// Outcomes of the integrate runs from the browser against the current base or a base below it,
    /// the newest per commit, by the catalog sha they concern (the original of an exported copy).
    stack: HashMap<String, crate::integrate::StackRecord>,
    /// For each catalog sha, the shas of the copies integrates stacked for it (from every pass), so
    /// a report that names a copy is found from the original (`o`).
    stack_copies: HashMap<String, Vec<String>>,
    /// The reports the `O` picker lists, in its order.
    reports: Vec<crate::archive::Entry>,
    /// A report opened from the `O` picker: its search and cursor, to return to on leaving it.
    back_to_reports: Option<(String, usize)>,
    /// The related popup's lines and what they point at (`h`), while it is open.
    rel: Option<related::RelState>,
    /// A report opened from the related popup: the popup line to return to on leaving it.
    back_to_related: Option<usize>,
    /// The overview popup (`V`), when open.
    overview: Option<overview::OverviewView>,
    /// The starting point the overview counts carried commits from (`--base` / BKT_BASE when it
    /// names something other than HEAD).
    pub origin: Option<String>,
    /// The checked-out HEAD as last seen (`follow_head`): a list whose base is this commit follows
    /// the checked-out branch when it moves.
    seen_head: Option<String>,
    /// A commit to resolve by hand (`X`): the run loop suspends the screen for the editor.
    resolve_request: Option<String>,
    /// A report shown in the right pane in place of the patch (`o`), with its title.
    doc: Option<(String, DiffView)>,
    /// Build logs read so far, by commit sha, with the first error line.
    logs: HashMap<String, (DiffView, Option<usize>)>,
    vscroll: usize,
    hscroll: usize,
    view_h: usize,
    input: Option<Input>,
    status: String,
    status_is_error: bool,
    /// Catalog indices of the skipped CVE fixes and reverts.
    skipped: Vec<usize>,
    run_label: String,
    worker: Option<DiffWorker>,
    inflight: HashSet<String>,
    /// Commits marked for patch export: upstream rows as picks, history rows as reverts.
    marks: HashMap<String, Direction>,
    /// Parent directory for exported patch series.
    pub patch_dir: PathBuf,
    /// Local vulns checkout; when set, exported messages name the CVEs involved.
    pub vulns_dir: Option<PathBuf>,
    /// Work asked for by a key, run by the event loop after the next draw so its notice shows while it
    /// works.
    pending: Option<Pending>,
    /// Compiled-set file the sweep filters against and generates when missing (absolute). Loaded
    /// into the catalog once it exists.
    pub compiled_set: Option<PathBuf>,
    /// The compiled set is the joined run's own `compiled.txt` (none was configured), so it
    /// follows the run when the browser joins another one.
    pub compiled_in_run: bool,
    /// Build command and directory for `I` (the integrate child reads nothing else from the browser).
    pub build_cmd: Option<String>,
    pub build_dir: Option<PathBuf>,
    /// The program run as the integrate child; the running executable by default.
    pub exe: PathBuf,
    /// The integrate run started by `I`, shown in place of the record and patch panes.
    job: Option<Job>,
    /// The state legend (`?`) is shown over the screen.
    legend: bool,
    /// An open picker overlay (state filter, upstream branch).
    picker: Option<Picker>,
    /// The integrated chain (`toboggan/integrated`): its tip and the commits it holds that the
    /// checked-out branch does not. Read at start, after `K`, and after a merge.
    chain: Option<(String, usize)>,
    /// The merge (`M`, docs/verbs.md) awaiting `y`.
    confirm_merge: Option<overview::MergeAction>,
    /// A sweep over every upstream commit waits for `y` after its warning.
    confirm_sweep: Option<(SweepScope, bool)>,
    /// The squish picker's branch names, parallel to its items (`B`).
    squish_names: Vec<String>,
    /// The squish picker's layer direction: right to left (the first branch wins a collision).
    squish_rtl: bool,
    /// The background read of upstream rows' changed paths; none when no read is running.
    relevance_scan: Option<Receiver<HashMap<String, Vec<String>>>>,
    /// The catalog state (see `Catalog::relevance_key`) the last read was started for.
    relevance_for: Option<(String, String, u64, bool)>,
    /// Text filters submitted before, oldest first, kept across sessions (see `history_path`).
    search_history: Vec<String>,
    /// While typing a filter: the history entry shown (an index into `search_history`) and the
    /// line as typed before Up was first pressed.
    search_recall: Option<(usize, String)>,
    /// The background survey (see `crate::survey`); none when none is running.
    survey_scan: Option<Receiver<crate::survey::Survey>>,
    /// The catalog state (see `Catalog::survey_key`) the last survey was started for.
    survey_for: Option<(String, String, bool)>,
    /// Position in the list of open tree CVEs that `t`/`T` last went to.
    tree_jump: usize,
    /// A `t`/`T` jump to a commit below the history read so far: (sha, message on arrival,
    /// rows read when it began). History is read a few chunks per tick until the row appears.
    tree_seek: Option<(String, String, usize)>,
    /// Upstream shas picked on toboggan/* branches but not merged, for the sweep picker's
    /// "unmerged branch picks" entry: the result with the refs state it was read for, and the
    /// background read when one runs (`git log --cherry-pick` per branch can take minutes).
    pending_picks: Option<(String, HashSet<String>)>,
    pending_scan: Option<(String, Receiver<HashSet<String>>)>,
    /// When the base's run results were last looked at, and their (size, mtime) then: the secure
    /// worker's first scan writes verdicts there while the browser is open.
    worker_results: (Option<Instant>, Option<(u64, std::time::SystemTime)>),
    /// The first-run screen, while shown: (selected option, cores for background work).
    welcome: Option<(usize, usize)>,
    /// The sha of the last row the cursor was on, for when a filter leaves nothing selected.
    last_selected: Option<String>,
    /// Reclaimable bytes (see `reset::reclaimable`) and when they were measured; the running
    /// measurement.
    reclaim: Option<(Instant, u64)>,
    reclaim_scan: Option<Receiver<u64>>,
    /// Cores for the background secure worker; `None` leaves it off (BKT_BG_CORES).
    pub bg_cores: Option<usize>,
    /// Whether the browser starts the secure worker when idle (`W` toggles).
    bg_enabled: bool,
    /// The list opens with the `R` (compiled) filter on once a compiled set is loaded
    /// (BKT_START_FILTER=compiled, the default). Cleared once applied or when `R`/`x` is pressed,
    /// so a set loaded later does not override the operator's choice.
    auto_compiled: bool,
    /// The ref a worker the browser starts follows.
    pub bg_follow: Option<String>,
    /// The worker this browser started, reaped when it ends.
    bg_child: Option<std::process::Child>,
    /// The base a worker was started for (or found running for), so it is started once per base.
    bg_for: Option<String>,
    /// The worker was paused (SIGUSR1) for a job of the browser's own.
    bg_paused: bool,
    /// Quitting waits for `y` (keep the worker running) or `n` (stop it).
    confirm_quit_bg: bool,
    /// `I` waits for `y` / `n`: add the CVE fixes the worker secured to the marks first.
    confirm_secure_offer: bool,
    /// Mark changes `U` can undo, oldest first: each the commits it touched and their marks
    /// before it. Emptied when the base or the upstream branch changes.
    mark_undo: Vec<Vec<(String, Option<Direction>)>>,
    /// The last Space press and the undo depth after it: a press within `SPACE_RUN` of it, with
    /// no other mark change between, joins its undo step (`mark_current`).
    space_run: Option<(Instant, usize)>,
    /// The direction of the last cursor move by j/k, the arrows, the page keys or Ctrl-d/u (1 down,
    /// -1 up): Space, `r` and `u` step the same way after they act.
    mark_step: isize,
    /// A sweep chosen from the `S` picker while another sweep ran: the running one was told to
    /// stop, and this one starts when it ends.
    next_sweep: Option<(SweepScope, bool)>,
    /// The sweep running (or last run) in the background: the list stays live while it works.
    sweep: Option<Job>,
    /// The sweep's view is shown in the right pane (`J`); keys still go to the list.
    sweep_view: bool,
    /// The sweep that last ended has not been looked at yet: closing the job view shows it.
    sweep_unseen: bool,
    /// Whether a sweep left running by an earlier browser was looked for (`adopt_sweep`).
    adopt_checked: bool,
    /// The next integrate rebuilds remembered breaks instead of dropping them unbuilt
    /// (`BKT_RETRY_KNOWN` for that one child). Set by the sweep picker's "build breaks again"
    /// entry when it marks integrate breaks for a retest; cleared when an integrate starts.
    retry_known: bool,
    /// Free space on the disk holding the run directories, and when it was read.
    disk: Option<(Instant, String)>,
    /// The secure report shown by `w`: while set, the list shows only its commits
    /// (`Filter::only`) and the right pane shows the report with each commit's mark.
    secure_view: Option<crate::secure::Report>,
    /// The related popup's commits (`h` at the list's left edge), in picker order.
    related: Vec<crate::catalog::Related>,
    /// Whether any `toboggan/*` branch exists, and when that was read (`has_side_branches`).
    side_branches: std::cell::Cell<(Option<Instant>, Option<bool>)>,
    /// Whether the base holds integrated work the checked-out branch does not, for the base it
    /// was read for and when (`finalize_due`).
    finalize: std::cell::RefCell<(Option<Instant>, String, bool)>,
}

/// Most text filters kept in the search history.
const SEARCH_HISTORY_MAX: usize = 100;

/// What a picker overlay chooses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PickerKind {
    /// Several states to show (multi-select).
    States,
    /// The upstream branch (single choice, type to filter).
    Branch,
    /// What to sweep.
    Sweep,
    /// Which side branches to squish, in layer order (multi-select, reorderable).
    Squish,
    /// Commits related to the selected one through its CVEs (`App::related`).
    Related,
    /// Saved reports (`O`, `App::reports`; type to search their text).
    Reports,
}

/// Longest gap between two Space presses that still counts as one held key (key repeat), so the
/// run is one `U` step. Terminal key repeat starts after about 250-600 ms and then fires every
/// 30-50 ms.
const SPACE_RUN: Duration = Duration::from_millis(700);

/// The file in the sweeps' shared directory naming the run a background sweep works on and its
/// label, so a browser started while it runs follows it (`adopt_sweep`).
const SWEEP_RECORD: &str = "browser-sweep";

/// How long a detached child's files stay quiet, with no process of it left, before it counts as
/// ended without reporting.
const DETACHED_QUIET: Duration = Duration::from_secs(30);

/// Unprocessed commits swept against a new base as soon as work moves onto it (`keep_working`).
const AUTO_SWEEP: usize = 100;

/// A centred list overlay, after gitomic's cherry-pick branch overlay.
struct Picker {
    kind: PickerKind,
    items: Vec<String>,
    /// Per item, for multi-select pickers.
    checked: Vec<bool>,
    /// Indices of `items` matching `query`, in order.
    filtered: Vec<usize>,
    cursor: usize,
    query: String,
    /// A title in place of the kind's own.
    title: Option<String>,
    /// Per item, lowercase text the query is also matched against (a report's body); empty when
    /// only the item lines are searched.
    haystack: Vec<String>,
}

impl Picker {
    fn refilter(&mut self) {
        let q = self.query.to_lowercase();
        self.filtered = (0..self.items.len())
            .filter(|&i| {
                q.is_empty()
                    || self.items[i].to_lowercase().contains(&q)
                    || self.haystack.get(i).is_some_and(|h| h.contains(&q))
            })
            .collect();
        self.cursor = self.cursor.min(self.filtered.len().saturating_sub(1));
    }
}

/// File in a run directory that marks a config-change sweep as started and not yet finished.
const RECONFIG_MARKER: &str = "reconfig-pending";

/// How long a running job may print nothing before its view says so.
const QUIET_AFTER: Duration = Duration::from_secs(45);

/// `d` as `1h02m`, `3m05s` or `42s`.
pub fn short_duration(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m{:02}s", s / 60, s % 60),
        _ => format!("{}h{:02}m", s / 3600, s / 60 % 60),
    }
}

/// The cursor row of the list drawn as a progress bar: `text` padded to `width` columns, the first
/// `done / total` of it in `style` reversed and the rest in `style` on a dark background.
pub fn bar_line(
    text: &str,
    width: usize,
    done: usize,
    total: usize,
    style: Style,
) -> Line<'static> {
    let chars: Vec<char> = text.chars().take(width).collect();
    let padded: String = chars
        .iter()
        .copied()
        .chain(std::iter::repeat(' '))
        .take(width)
        .collect();
    let fill = if total == 0 {
        0
    } else {
        (width * done.min(total) + total / 2) / total
    };
    let head: String = padded.chars().take(fill).collect();
    let tail: String = padded.chars().skip(fill).collect();
    Line::from(vec![
        Span::styled(head, style.add_modifier(Modifier::REVERSED)),
        Span::styled(tail, style.bg(Color::DarkGray)),
    ])
}

/// Work a key asked for, run after the next draw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pending {
    Export { independent: bool },
    Integrate,
}

/// An integrate child process and what it has shown so far.
struct Job {
    kind: JobKind,
    /// The child process; for a detached child the launcher, or none once adopted again after a
    /// restart (`detached` then says where it is).
    child: Option<std::process::Child>,
    /// Set for a child started detached from the browser (a background sweep).
    detached: Option<Detached>,
    /// What the job works on (the branch for integrate, the commit count for a sweep).
    label: String,
    tail: crate::progress::LogTail,
    /// Lines the child printed, shared with the reader threads. Shown to the user; never parsed.
    output: Arc<Mutex<Vec<String>>>,
    /// The child's event stream (`events.rs`), read from the pipe passed as its fd 3. Progress and
    /// the outcome come from here.
    events: Arc<Mutex<Vec<crate::events::Event>>>,
    /// Exit status once finished.
    status: Option<std::process::ExitStatus>,
    stopping: bool,
    /// The results file a sweep appends to, re-read into the list as it grows.
    results: Option<PathBuf>,
    /// When the results were last re-read, and the output length then.
    reloaded: (Instant, usize),
    /// Short sha of the commit a sweep is on.
    current: Option<String>,
    /// A sweep's position: the `[i/n]` of the commit in progress.
    progress: Option<(usize, usize)>,
    /// A config-change marker removed when the sweep finishes successfully.
    marker: Option<PathBuf>,
    /// When the last stop was sent.
    stop_sent: Option<Instant>,
    /// What a sweep covers and whether it was a redo, for `r` (run it again) once it has ended.
    scope: Option<(SweepScope, bool)>,
    /// When the job started.
    started: Instant,
    /// When the child or its build last printed anything, with what was seen then (output length
    /// and the newest build-log line), so a silent job shows as such.
    heard: (Instant, usize, Option<String>),
    /// Whether the job finished with success (integrate: the stack builds).
    ok: bool,
    /// A merge's strict integrate (`M`, docs/verbs.md M2): merge the result once it builds.
    merge_after: bool,
    /// The green integrate was kept working on (automatic): its view shows the report only.
    kept: bool,
    /// First line of the job's text output shown (j/k scroll it); `None` follows the end.
    scroll: Option<usize>,
    /// Rows the text output's box had at the last draw, for scrolling by pages and to its end.
    text_rows: std::cell::Cell<usize>,
}

/// A child started detached from the browser (a background sweep, `start_sweep_with`): it
/// survives the browser closing, writes its output and events to files that the browser follows
/// (`drain`), and is signalled through the pid the active registry names for its work tree.
struct Detached {
    repo: PathBuf,
    /// The work tree the child registers (`active.rs`), which names its pid.
    worktree: PathBuf,
    /// Its event file (`BKT_EVENTS=<path>`) and output file, with the offsets read so far.
    events_path: PathBuf,
    log_path: PathBuf,
    offsets: (u64, u64),
    /// Partial last lines not yet ended by a newline.
    partial: (String, String),
    /// Whether `child` is only a launcher (`systemd-run`), whose exit says nothing of the job.
    launcher_only: bool,
    /// When either file last grew.
    grew: Instant,
}

impl Detached {
    /// The pid of the detached child, from the active registry (none before it has set up its
    /// work tree, or after it ended).
    fn pid(&self) -> Option<u32> {
        let canon = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
        let me = std::process::id();
        let wt = canon(&self.worktree);
        crate::active::list(&self.repo)
            .ok()?
            .into_iter()
            .find(|a| a.pid != me && canon(&a.worktree) == wt)
            .map(|a| a.pid)
    }

    /// Read what the child wrote since the last call into `output` and `events`.
    fn drain(
        &mut self,
        output: &Arc<Mutex<Vec<String>>>,
        events: &Arc<Mutex<Vec<crate::events::Event>>>,
    ) {
        use std::io::{Read, Seek, SeekFrom};
        let read_new = |path: &Path, off: &mut u64, partial: &mut String| -> Vec<String> {
            let Ok(mut f) = std::fs::File::open(path) else {
                return Vec::new();
            };
            if f.seek(SeekFrom::Start(*off)).is_err() {
                return Vec::new();
            }
            let mut buf = Vec::new();
            if f.read_to_end(&mut buf).is_err() || buf.is_empty() {
                return Vec::new();
            }
            *off += buf.len() as u64;
            partial.push_str(&String::from_utf8_lossy(&buf));
            let mut lines: Vec<String> = partial.split('\n').map(String::from).collect();
            *partial = lines.pop().unwrap_or_default();
            lines
        };
        let (mut eo, mut lo) = self.offsets;
        let (mut ep, mut lp) = std::mem::take(&mut self.partial);
        let ev = read_new(&self.events_path, &mut eo, &mut ep);
        let out = read_new(&self.log_path, &mut lo, &mut lp);
        if (eo, lo) != self.offsets {
            self.grew = Instant::now();
        }
        self.offsets = (eo, lo);
        self.partial = (ep, lp);
        if !ev.is_empty() {
            let mut sink = lock(events);
            sink.extend(ev.iter().filter_map(|l| crate::events::parse(l)));
        }
        if !out.is_empty() {
            lock(output).extend(out);
        }
    }
}

impl Job {
    /// A background sweep's job for the run in `run_dir`, started detached (`child` is its
    /// launcher, or none when one started earlier is followed again).
    fn sweep(
        child: Option<std::process::Child>,
        detached: Detached,
        label: String,
        run_dir: &Path,
    ) -> Job {
        Job {
            kind: JobKind::Sweep,
            child,
            detached: Some(detached),
            label,
            tail: crate::progress::LogTail::new(&run_dir.join("logs"), 200).fresh_only(),
            output: Arc::new(Mutex::new(Vec::new())),
            events: Arc::new(Mutex::new(Vec::new())),
            status: None,
            stopping: false,
            results: Some(run_dir.join("results.jsonl")),
            reloaded: (Instant::now(), 0),
            current: None,
            progress: None,
            marker: None,
            stop_sent: None,
            scope: None,
            started: Instant::now(),
            heard: (Instant::now(), 0, None),
            ok: false,
            merge_after: false,
            kept: false,
            scroll: None,
            text_rows: std::cell::Cell::new(1),
        }
    }

    /// Send `sig` to the job's process; whether it was delivered. A detached child is found
    /// through the active registry, so a stop sent before it set up its work tree is not
    /// delivered yet (the caller sends it again).
    fn signal(&self, sig: i32) -> bool {
        let pid = match (&self.detached, &self.child) {
            (Some(d), _) => d.pid(),
            (None, Some(c)) => Some(c.id()),
            (None, None) => None,
        };
        pid.is_some_and(|p| unsafe { libc::kill(p as i32, sig) } == 0)
    }

    /// Scroll the text output for `key`; whether the key was a scroll key. Reaching the end
    /// follows new output again.
    fn scroll_key(&mut self, key: &KeyEvent) -> bool {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let rows = self.text_rows.get().max(1);
        let max = lock(&self.output).len().saturating_sub(rows);
        let cur = self.scroll.unwrap_or(max).min(max);
        let to = match key.code {
            KeyCode::Char('j') | KeyCode::Down => cur + 1,
            KeyCode::Char('k') | KeyCode::Up => cur.saturating_sub(1),
            KeyCode::Char('d') if ctrl => cur + rows / 2,
            KeyCode::Char('u') if ctrl => cur.saturating_sub(rows / 2),
            KeyCode::PageDown => cur + rows,
            KeyCode::PageUp => cur.saturating_sub(rows),
            KeyCode::Char('g') | KeyCode::Home => 0,
            KeyCode::Char('G') | KeyCode::End => max,
            _ => return false,
        };
        self.scroll = if to >= max { None } else { Some(to) };
        true
    }

    /// The latest `progress` event: (settled, total, commit, step label).
    fn progress_event(&self) -> Option<(usize, usize, Option<String>, Option<String>)> {
        lock(&self.events).iter().rev().find_map(|e| match e {
            crate::events::Event::Progress {
                done,
                total,
                sha,
                label,
            } => Some((*done, *total, sha.clone(), label.clone())),
            _ => None,
        })
    }

    /// The `finished` event: (outcome, reason, summary), once the child sent it.
    fn finished_event(&self) -> Option<(crate::events::Outcome, Option<String>, String)> {
        lock(&self.events).iter().rev().find_map(|e| match e {
            crate::events::Event::Finished {
                outcome,
                reason,
                summary,
                ..
            } => Some((*outcome, reason.clone(), summary.clone())),
            _ => None,
        })
    }
}

/// Which child a job runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobKind {
    Sweep,
    /// A `squish` child. `integrate` is the `I` flow: `squish --continue` over the marks and
    /// every pending branch, leaving per-commit records (`integrate.jsonl`) the list marks rows
    /// from and its report in the integrate directory; otherwise the `B` picker's squish.
    Squish {
        integrate: bool,
    },
}

/// What `S` sweeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SweepScope {
    /// Unprocessed upstream commits below the tree's high-water mark: the ones the tree passed
    /// over (see `Catalog::high_water`).
    Backlog,
    /// Upstream CVE fixes not swept yet (state `CVE fix`: not in the tree, not moot, not outside
    /// the compiled set), the fixes for CVEs open on the tree among them.
    Cves,
    /// The upstream commits marked as picks.
    Marked,
    /// Unprocessed upstream commits from the cursor down to the base.
    ToCursor,
    /// Every unprocessed upstream commit.
    Unprocessed,
    /// Every upstream commit, recorded or not, classified again (`run --redo`).
    Redo,
    /// The given number of unprocessed upstream commits nearest the base (the oldest), the order
    /// the sweep works in.
    Next(usize),
    /// Ask for the count, then as `Next`.
    NextAsk,
    /// The build configuration changed: the run's build output and the compiled set are removed,
    /// the baseline rebuilt with the new configuration, the compiled set generated from it, and
    /// every recorded upstream commit passed through the resume filters again: a verdict for a
    /// commit that no longer touches a compiled file becomes `irrelevant`, and an `irrelevant`
    /// one that now does is classified again. Other verdicts stand; `Redo` rebuilds everything.
    Reconfig,
    /// The upstream commits that the `toboggan/*` side branches carry and the checked-out branch
    /// does not hold (`toboggan pending`), classified again whatever their recorded verdicts.
    Pending,
    /// The upstream commits recorded as build breaks (or timeouts), built again with the current
    /// build command and configuration. For breaks recorded by an earlier, wrong or changed build
    /// command, which a resume keeps as they are. Commits whose break was found by an integrate
    /// (reverts among them, which a sweep never builds) are marked in their recorded direction
    /// for the next integrate, which rebuilds them instead of recalling the remembered break.
    Breaks,
}

impl SweepScope {
    const ALL: [SweepScope; 12] = [
        SweepScope::Backlog,
        SweepScope::Cves,
        SweepScope::ToCursor,
        SweepScope::Unprocessed,
        SweepScope::Marked,
        SweepScope::Redo,
        SweepScope::Next(10),
        SweepScope::Next(100),
        SweepScope::NextAsk,
        SweepScope::Reconfig,
        SweepScope::Breaks,
        SweepScope::Pending,
    ];

    /// The redo setting an entry carries whatever the picker's checkbox says: `Some(true)` for
    /// the entries that only make sense as a redo, `Some(false)` for the config change (which
    /// re-filters recorded verdicts and rebuilds none of them); `None` where the checkbox decides.
    pub fn fixed_redo(self) -> Option<bool> {
        match self {
            SweepScope::Redo | SweepScope::Breaks | SweepScope::Pending => Some(true),
            SweepScope::Reconfig => Some(false),
            _ => None,
        }
    }

    fn describe(self) -> String {
        match self {
            SweepScope::Next(n) => format!("next {n} unprocessed (oldest first)"),
            s => s.fixed_label().to_string(),
        }
    }

    fn fixed_label(self) -> &'static str {
        match self {
            SweepScope::Next(_) => "",
            SweepScope::NextAsk => "next N unprocessed (type the count)",
            SweepScope::Reconfig => "config changed: new compiled set, re-filter verdicts",
            SweepScope::Breaks => "build breaks again (sweep and integrate breaks)",
            SweepScope::Backlog => "backlog: passed over below the high-water mark",
            SweepScope::Cves => "CVE fixes not swept yet",
            SweepScope::Marked => "marked picks",
            SweepScope::ToCursor => "unprocessed, from the cursor down to the base",
            SweepScope::Unprocessed => "every unprocessed upstream commit",
            SweepScope::Redo => "redo all upstream, ignoring past verdicts",
            SweepScope::Pending => "unmerged toboggan/* branch picks, redo",
        }
    }
}

/// The child's event stream, and its human output, as shared buffers filled by reader threads.
type Streams = (
    std::process::Child,
    Arc<Mutex<Vec<String>>>,
    Arc<Mutex<Vec<crate::events::Event>>>,
);

/// Start `cmd` in its own process group with stdout and stderr collected line by line, and a pipe
/// passed as its fd 3 with `BKT_EVENTS=fd:3`, so the child reports progress and its outcome as
/// events (`events.rs`) instead of the browser reading them out of its text. A stop is sent to the
/// child alone, which forwards it to its build.
fn spawn_child(mut cmd: Command) -> Result<Streams> {
    use std::os::fd::FromRawFd;
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let (read_fd, write_fd) = (fds[0], fds[1]);
    cmd.env(crate::config::key::EVENTS, "fd:3");
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(move || {
            libc::setpgid(0, 0);
            // dup2 clears close-on-exec on the new descriptor, so fd 3 survives the exec.
            if libc::dup2(write_fd, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let spawned = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    // The parent keeps only the read end; the child's copy is the writer.
    unsafe { libc::close(write_fd) };
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            unsafe { libc::close(read_fd) };
            return Err(e.into());
        }
    };
    let output = Arc::new(Mutex::new(Vec::new()));
    let pipes: Vec<Box<dyn std::io::Read + Send>> = [
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
    ]
    .into_iter()
    .flatten()
    .collect();
    for pipe in pipes {
        let out = Arc::clone(&output);
        thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(pipe).lines().map_while(|l| l.ok()) {
                lock(&out).push(line);
            }
        });
    }
    let events = Arc::new(Mutex::new(Vec::new()));
    {
        let ev = Arc::clone(&events);
        let pipe = unsafe { std::fs::File::from_raw_fd(read_fd) };
        thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(pipe).lines().map_while(|l| l.ok()) {
                if let Some(e) = crate::events::parse(&line) {
                    lock(&ev).push(e);
                }
            }
        });
    }
    Ok((child, output, events))
}

/// Start `cmd_args` (a `toboggan` command line) detached from the browser for the run in
/// `run_dir`: events to `<run_dir>/sweep.events`, output to `<run_dir>/sweep.log`, both started
/// afresh. `worktree` is the work tree the child will register, through which its pid is found.
fn spawn_detached_child(
    repo: &Path,
    exe: &Path,
    cmd_args: &[String],
    run_dir: &Path,
    worktree: &Path,
) -> Result<(Option<std::process::Child>, Detached)> {
    let events_path = run_dir.join("sweep.events");
    let log_path = run_dir.join("sweep.log");
    std::fs::write(&events_path, "")?;
    std::fs::write(&log_path, "")?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or_default();
    let unit = format!("toboggan-sweep-{stamp}");
    let env = [(
        crate::config::key::EVENTS,
        events_path.to_string_lossy().into_owned(),
    )];
    let (child, unit) = crate::secure::spawn_detached_as(exe, cmd_args, &log_path, &unit, &env)?;
    Ok((
        Some(child),
        Detached {
            repo: repo.to_path_buf(),
            worktree: worktree.to_path_buf(),
            events_path,
            log_path,
            offsets: (0, 0),
            partial: (String::new(), String::new()),
            launcher_only: unit.is_some(),
            grew: Instant::now(),
        },
    ))
}

impl App {
    /// Open the browser on `cat`, with the first history chunk loaded and the base selected.
    pub fn new(mut cat: Catalog, run_label: String) -> Result<App> {
        cat.load_history(crate::catalog::HISTORY_CHUNK)?;
        let skipped = cat.skipped_notable();
        let mut app = App {
            cat,
            filter: Filter::default(),
            visible: Vec::new(),
            cursor: 0,
            offset: 0,
            list_h: 20,
            focus: Focus::List,
            views: HashMap::new(),
            show_log: false,
            doc: None,
            stack: HashMap::new(),
            seen_head: None,
            overview: None,
            origin: None,
            rel: None,
            back_to_related: None,
            stack_copies: HashMap::new(),
            reports: Vec::new(),
            back_to_reports: None,
            resolve_request: None,
            logs: HashMap::new(),
            vscroll: 0,
            hscroll: 0,
            view_h: 20,
            input: None,
            status: String::new(),
            status_is_error: false,
            skipped,
            run_label,
            worker: None,
            inflight: HashSet::new(),
            marks: HashMap::new(),
            patch_dir: PathBuf::from(crate::config::default::PATCH_DIR),
            vulns_dir: None,
            pending: None,
            compiled_set: None,
            compiled_in_run: false,
            build_cmd: None,
            build_dir: None,
            exe: std::env::current_exe().unwrap_or_else(|_| PathBuf::from("toboggan")),
            job: None,
            legend: false,
            picker: None,
            chain: None,
            confirm_merge: None,
            confirm_sweep: None,
            squish_names: Vec::new(),
            squish_rtl: false,
            relevance_scan: None,
            relevance_for: None,
            search_history: Vec::new(),
            search_recall: None,
            survey_scan: None,
            survey_for: None,
            tree_jump: 0,
            tree_seek: None,
            pending_picks: None,
            pending_scan: None,
            worker_results: (None, None),
            welcome: None,
            last_selected: None,
            reclaim: None,
            reclaim_scan: None,
            bg_cores: None,
            bg_enabled: false,
            auto_compiled: false,
            bg_follow: None,
            bg_child: None,
            bg_for: None,
            bg_paused: false,
            confirm_quit_bg: false,
            confirm_secure_offer: false,
            mark_undo: Vec::new(),
            space_run: None,
            mark_step: 1,
            next_sweep: None,
            sweep: None,
            sweep_view: false,
            sweep_unseen: false,
            adopt_checked: false,
            retry_known: false,
            disk: None,
            secure_view: None,
            related: Vec::new(),
            side_branches: std::cell::Cell::new((None, None)),
            finalize: std::cell::RefCell::new((None, String::new(), false)),
        };
        app.search_history = app
            .history_path()
            // Lossy decode: a history file with non-UTF-8 bytes (a filter pasted from a Latin-1
            // subject, a truncated write) keeps its other entries instead of loading as empty.
            .and_then(|p| std::fs::read(p).ok())
            .map(|b| {
                String::from_utf8_lossy(&b)
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        app.seen_head = crate::git::head(&app.cat.repo).ok();
        app.load_stack();
        app.load_marker();
        app.refilter(None);
        let base = app.cat.base_index;
        app.select_catalog_index(base);
        Ok(app)
    }

    /// The active filters in short form (empty when every row is admitted), shown in the list title
    /// beside the run name and in the footer.
    fn filter_label(&self) -> String {
        let mut filters = Vec::new();
        match self.filter.status {
            StatusFilter::All => {}
            StatusFilter::Actionable => filters.push("actionable".to_string()),
            StatusFilter::Builds => filters.push("builds".to_string()),
            StatusFilter::Conflict => filters.push("conflict".to_string()),
        }
        if self.filter.cve_only {
            filters.push("CVE".into());
        }
        if self.filter.hide_settled {
            filters.push("unsettled".into());
        }
        if self.filter.relevant_only {
            filters.push("compiled".into());
        }
        if let Some(set) = &self.filter.states {
            // The list column marks an unprocessed row with `-`; the label spells it out.
            let name = |st: &State| match st {
                State::Unprocessed => "unprocessed",
                _ => st.label(),
            };
            // The shorter of the two forms: the states shown, or the states hidden.
            let hidden: Vec<&str> = State::ALL
                .iter()
                .filter(|st| !set.contains(st))
                .map(name)
                .collect();
            if set.len() <= hidden.len() {
                let shown: Vec<&str> = set.iter().map(name).collect();
                filters.push(format!("only {}", shown.join(",")));
            } else {
                filters.push(format!("hide {}", hidden.join(",")));
            }
        }
        if let Some(t) = &self.filter.text {
            filters.push(format!("/{t}"));
        }
        // The secure report names its own set in its pane; any other set is the related popup's.
        if let (Some(set), None) = (&self.filter.only, &self.secure_view) {
            filters.push(format!("related {}", set.len()));
        }
        if self.filter.since.is_some() || self.filter.until.is_some() {
            filters.push("@date".into());
        }
        filters.join(" ")
    }

    fn say(&mut self, text: impl Into<String>, is_error: bool) {
        self.status = text.into();
        self.status_is_error = is_error;
    }

    /// The catalog the browser shows.
    pub fn catalog(&self) -> &Catalog {
        &self.cat
    }

    /// The selected row, if any.
    pub fn current(&self) -> Option<&Row> {
        self.visible.get(self.cursor).map(|&i| &self.cat.rows[i])
    }

    /// Whether the selected row is a commit whose pick conflicts, in the sweep or in the last
    /// stack, so that `X` can resolve it.
    fn current_conflicts(&self) -> bool {
        use crate::integrate::Outcome;
        self.current().is_some_and(|r| {
            r.record
                .as_ref()
                .is_some_and(|rec| rec.status == crate::results::Status::Conflict)
                || self
                    .stack
                    .get(&r.sha)
                    .is_some_and(|s| s.outcome == Outcome::Conflict)
        })
    }

    /// The commit `X` asked to resolve, taken once.
    pub fn take_resolve_request(&mut self) -> Option<String> {
        self.resolve_request.take()
    }

    /// The catalog index of the selected row, if any.
    fn current_index(&self) -> Option<usize> {
        self.visible.get(self.cursor).copied()
    }

    /// Recompute the visible rows, keeping `keep` (a catalog index) selected when it is still visible,
    /// else the row `landing` picks.
    fn refilter(&mut self, keep: Option<usize>) {
        // No row selected (a filter that showed nothing): the row selected before it.
        let keep = keep.or_else(|| {
            let sha = self.last_selected.as_deref()?;
            self.cat.rows.iter().position(|r| r.sha == sha)
        });
        self.visible = self.cat.visible(&self.filter);
        match keep {
            Some(k) => {
                let to = self.landing(k);
                self.select_catalog_index(to);
            }
            None => self.cursor = self.cursor.min(self.visible.len().saturating_sub(1)),
        }
    }

    /// Select the visible row at catalog index `idx`, else the nearer of the visible rows on either
    /// side of it (the one after it on a tie), so hiding rows leaves the cursor where it was.
    pub fn select_catalog_index(&mut self, idx: usize) {
        let pos = self.visible.partition_point(|&i| i < idx);
        let after = self.visible.get(pos).map(|&i| i - idx);
        let before = pos.checked_sub(1).map(|p| idx - self.visible[p]);
        self.cursor = match (before, after) {
            (Some(b), Some(a)) if b < a => pos - 1,
            (Some(_), None) => pos - 1,
            _ => pos,
        }
        .min(self.visible.len().saturating_sub(1));
        if self.doc.is_none() {
            self.vscroll = 0;
            self.hscroll = 0;
        }
        self.center();
    }

    /// Where the cursor goes after a refilter that may have hidden catalog row `k`: `k` itself
    /// while it is visible, else the nearest visible actionable row (`State::is_actionable`; the
    /// newer one on a tie, since unswept work lies upward), else `k`, which
    /// `select_catalog_index` resolves to the nearest visible row.
    fn landing(&self, k: usize) -> usize {
        if self.visible.binary_search(&k).is_ok() || k >= self.cat.rows.len() {
            return k;
        }
        let pos = self.visible.partition_point(|&i| i < k);
        let actionable = |i: &&usize| self.cat.state(**i).is_actionable();
        let above = self.visible[..pos].iter().rev().find(actionable);
        let below = self.visible[pos..].iter().find(actionable);
        match (above, below) {
            (Some(&a), Some(&b)) => {
                if k - a <= b - k {
                    a
                } else {
                    b
                }
            }
            (Some(&a), None) => a,
            (None, Some(&b)) => b,
            (None, None) => k,
        }
    }

    /// Scroll the list so the cursor sits mid-pane, without scrolling past the end of the list (a
    /// cursor near the end sits lower in a full pane instead).
    fn center(&mut self) {
        let last_page = self.visible.len().saturating_sub(self.list_h.max(1));
        self.offset = self.cursor.saturating_sub(self.list_h / 2).min(last_page);
    }

    /// Keep the cursor inside the drawn window of the list pane.
    fn clamp_offset(&mut self) {
        if self.cursor < self.offset {
            self.offset = self.cursor;
        } else if self.cursor >= self.offset + self.list_h.max(1) {
            self.offset = self.cursor + 1 - self.list_h.max(1);
        }
    }

    /// Read more history when the cursor nears the end of the loaded rows.
    fn ensure_loaded(&mut self) {
        let mut chunks = 0;
        // A filter no unread history row can pass needs no more history: reading it would only
        // add rows the filter hides.
        while self.cat.history_can_match(&self.filter)
            && self.cursor + LOAD_MARGIN >= self.visible.len()
            && chunks < LOAD_CHUNKS_PER_STEP
        {
            chunks += 1;
            let keep = self.current_index();
            match self.cat.load_history(crate::catalog::HISTORY_CHUNK) {
                Ok(0) => break,
                Ok(_) => self.refilter(keep),
                Err(e) => {
                    self.say(format!("reading history: {e}"), true);
                    break;
                }
            }
        }
    }

    fn step(&mut self, delta: isize) {
        if self.visible.is_empty() {
            return;
        }
        let last = self.visible.len() as isize - 1;
        self.cursor = (self.cursor as isize + delta).clamp(0, last) as usize;
        // A report beside the list keeps its place while the list moves.
        if self.doc.is_none() {
            self.vscroll = 0;
            self.hscroll = 0;
        }
        self.ensure_loaded();
        self.clamp_offset();
    }

    /// Move the cursor by `delta` and remember its direction for the marking keys (`mark_step`).
    fn step_dir(&mut self, delta: isize) {
        if delta != 0 {
            self.mark_step = delta.signum();
        }
        self.step(delta);
    }

    /// Jump to the next (`dir` = 1) or previous (-1) skipped CVE fix or revert, wrapping.
    fn jump_skipped(&mut self, dir: isize) {
        if self.skipped.is_empty() {
            self.say("no skipped CVE fixes or reverts", false);
            return;
        }
        let here = self.current_index().unwrap_or(0);
        let next = if dir > 0 {
            self.skipped
                .iter()
                .find(|&&i| i > here)
                .or(self.skipped.first())
        } else {
            self.skipped
                .iter()
                .rev()
                .find(|&&i| i < here)
                .or(self.skipped.last())
        };
        let Some(&target) = next else { return };
        if !self.filter.admits(&self.cat.rows[target]) {
            self.filter = Filter::default();
            self.refilter(None);
            self.say("filters cleared to show the skipped commit", false);
        }
        self.select_catalog_index(target);
    }

    /// The search-history file: `<git-common-dir>/benos-kernel-tool/search-history`, one filter
    /// per line, oldest first.
    fn history_path(&self) -> Option<PathBuf> {
        crate::git::common_dir(&self.cat.repo)
            .ok()
            .map(|d| d.join("benos-kernel-tool").join("search-history"))
    }

    /// Add `text` as the newest history entry (an earlier copy moves up) and save the history.
    fn remember_search(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        self.search_history.retain(|h| h != text);
        self.search_history.push(text.to_string());
        let over = self.search_history.len().saturating_sub(SEARCH_HISTORY_MAX);
        self.search_history.drain(..over);
        if let Some(p) = self.history_path() {
            if let Some(dir) = p.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(p, self.search_history.join("\n") + "\n");
        }
    }

    /// Up (`older`) or Down in the filter line: step through the search history, newest first.
    /// Down past the newest entry restores the line as it was typed.
    fn recall_search(&mut self, older: bool) {
        let Some(Input::Filter(buf)) = self.input.as_mut() else {
            return;
        };
        let n = self.search_history.len();
        if n == 0 {
            return;
        }
        let next = match (&self.search_recall, older) {
            (None, true) => Some((n - 1, buf.clone())),
            (None, false) => None,
            (Some((i, typed)), true) => Some((i.saturating_sub(1), typed.clone())),
            (Some((i, typed)), false) if i + 1 < n => Some((i + 1, typed.clone())),
            (Some((_, typed)), false) => {
                *buf = typed.clone();
                self.search_recall = None;
                return;
            }
        };
        if let Some((i, typed)) = next {
            *buf = self.search_history[i].clone();
            self.search_recall = Some((i, typed));
        }
    }

    fn submit_input(&mut self, input: Input) {
        let keep = self.current_index();
        match input {
            Input::Filter(text) => {
                let text = text.trim().to_string();
                self.remember_search(&text);
                self.filter.text = (!text.is_empty()).then_some(text);
                self.refilter(keep);
                self.center();
            }
            Input::Date(text) => match parse_date(&text) {
                Some(ts) => match self.cat.index_at(ts) {
                    Ok(Some(i)) => {
                        self.refilter(Some(i));
                        self.center();
                        self.say(format!("jumped to {}", text.trim()), false);
                    }
                    Ok(None) => self.say(format!("no commit on or after {}", text.trim()), false),
                    Err(e) => self.say(format!("reading history: {e}"), true),
                },
                None => self.say(format!("not a date (YYYY-MM-DD): {}", text.trim()), true),
            },
            Input::SweepCount(text, redo) => match text.trim().parse::<usize>() {
                Ok(n) if n > 0 => {
                    if let Err(e) = self.start_sweep_with(SweepScope::Next(n), redo) {
                        self.say(format!("sweep failed to start: {e:#}"), true);
                    }
                }
                _ => self.say(format!("not a count: {}", text.trim()), true),
            },
        }
    }

    /// Apply one key press.
    pub fn handle_key(&mut self, key: KeyEvent) -> Outcome {
        if key.kind != KeyEventKind::Press {
            return Outcome::Continue;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && key.code == KeyCode::Char('c') {
            return Outcome::Quit;
        }
        if matches!(self.input, Some(Input::Filter(_)))
            && matches!(key.code, KeyCode::Up | KeyCode::Down)
        {
            self.recall_search(key.code == KeyCode::Up);
            return Outcome::Continue;
        }
        if self.input.is_some() && !matches!(key.code, KeyCode::Up | KeyCode::Down) {
            // Any edit or exit ends a walk through the history; the recalled line stays as typed.
            self.search_recall = None;
        }
        if let Some(input) = self.input.as_mut() {
            let buf = match input {
                Input::Filter(b) | Input::Date(b) | Input::SweepCount(b, _) => b,
            };
            match key.code {
                KeyCode::Esc => self.input = None,
                KeyCode::Enter => {
                    if let Some(done) = self.input.take() {
                        self.submit_input(done);
                    }
                }
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Char(c) if !ctrl => buf.push(c),
                _ => {}
            }
            return Outcome::Continue;
        }
        if self.legend {
            self.legend = false;
            return Outcome::Continue;
        }
        if let Some(action) = self.confirm_merge.take() {
            if key.code == KeyCode::Char('y') {
                self.do_merge(action);
            } else {
                self.say("nothing merged", false);
            }
            return Outcome::Continue;
        }
        if self.confirm_quit_bg {
            self.confirm_quit_bg = false;
            match key.code {
                KeyCode::Char('y') => return Outcome::Quit,
                KeyCode::Char('n') => {
                    if self.bg_running().is_some() {
                        self.control_bg("stop");
                    }
                    if let Some(job) = self.sweep.as_ref().filter(|j| j.status.is_none()) {
                        job.signal(libc::SIGINT);
                    }
                    return Outcome::Quit;
                }
                _ => {
                    self.say("", false);
                    return Outcome::Continue;
                }
            }
        }
        if self.confirm_secure_offer {
            self.confirm_secure_offer = false;
            if key.code == KeyCode::Char('y') {
                let offer = self
                    .secure_offer()
                    .into_iter()
                    .map(|(sha, d)| (sha, Some(d)))
                    .collect();
                self.set_marks(offer);
            }
            if key.code == KeyCode::Esc {
                self.say("integrate cancelled", false);
                return Outcome::Continue;
            }
            self.pending = Some(Pending::Integrate);
            self.say(
                format!("exporting {} commit(s) for integrate...", self.marks.len()),
                false,
            );
            return Outcome::Continue;
        }
        if let Some((scope, redo)) = self.confirm_sweep.take() {
            if key.code == KeyCode::Char('y') {
                if let Err(e) = self.start_sweep_with(scope, redo) {
                    self.say(format!("sweep failed to start: {e:#}"), true);
                }
            } else {
                self.say("sweep cancelled", false);
            }
            return Outcome::Continue;
        }
        if self.welcome.is_some() {
            return self.welcome_key(key);
        }
        if self.tree_seek.is_some() && key.code == KeyCode::Esc {
            self.tree_seek = None;
            self.say("stopped reading history", false);
            return Outcome::Continue;
        }
        if self.picker.is_some() {
            return self.picker_key(key);
        }
        if self.overview.is_some() {
            return self.overview_key(key);
        }
        if self.job.is_some() {
            return self.job_key(key);
        }
        // Esc over the sweep's view closes the view (and the message about it) first.
        if self.sweep_view && self.focus == Focus::List && key.code == KeyCode::Esc {
            self.close_sweep_view();
            self.status.clear();
            return Outcome::Continue;
        }
        // Esc or q while a message shows only dismisses the message: a key meant for the message
        // does not quit the browser.
        if !self.status.is_empty()
            && self.focus == Focus::List
            && matches!(key.code, KeyCode::Esc | KeyCode::Char('q'))
        {
            self.status.clear();
            return Outcome::Continue;
        }
        self.status.clear();
        let half = (self.list_h / 2).max(1) as isize;
        // A key that puts something else in the right pane hides the sweep's view there.
        if self.sweep_view
            && matches!(
                key.code,
                KeyCode::Char('l' | 'v' | 'o' | 'w' | 'O') | KeyCode::Enter | KeyCode::Right
            )
        {
            self.sweep_view = false;
        }
        match self.focus {
            Focus::List => match key.code {
                KeyCode::Esc if self.secure_view.is_some() => self.close_doc(),
                // With a report beside the list that was opened from a picker (`h` related, `O`
                // reports), `h` goes back to that picker; otherwise it opens the related popup.
                KeyCode::Char('h') | KeyCode::Left
                    if self.doc.is_some()
                        && (self.back_to_related.is_some() || self.back_to_reports.is_some()) =>
                {
                    self.close_doc()
                }
                KeyCode::Char('h') | KeyCode::Left => self.open_related_picker(),
                KeyCode::Char('q') | KeyCode::Esc => {
                    let running: Vec<&str> = [
                        self.sweep_running().then_some("a sweep"),
                        self.bg_running().is_some().then_some("the secure worker"),
                    ]
                    .into_iter()
                    .flatten()
                    .collect();
                    if !running.is_empty() {
                        self.confirm_quit_bg = true;
                        let what = running.join(" and ");
                        self.say(
                            format!(
                                "{what} running: y quits and keeps it running in the background \
                                 (toboggan shows it again), n stops it and quits, Esc stays"
                            ),
                            false,
                        );
                        return Outcome::Continue;
                    }
                    return Outcome::Quit;
                }
                KeyCode::Char('J') => self.toggle_sweep_view(),
                KeyCode::Char('W') => {
                    self.bg_enabled = !self.bg_enabled;
                    if self.bg_enabled {
                        self.bg_for = None;
                        if self.vulns_dir.is_none() || self.build_cmd.is_none() {
                            self.say(
                                "the secure worker needs BKT_VULNS_DIR and BKT_BUILD_CMD",
                                true,
                            );
                        } else {
                            self.say("secure worker on: it starts when nothing else runs", false);
                        }
                    } else {
                        if self.bg_running().is_some() {
                            self.control_bg("stop");
                        }
                        self.say("secure worker off (stopped; its progress is kept)", false);
                    }
                }
                KeyCode::Char('w') => self.toggle_secure_report(),
                KeyCode::Char('j') | KeyCode::Down => self.step_dir(1),
                KeyCode::Char('k') | KeyCode::Up => self.step_dir(-1),
                KeyCode::Char('g') | KeyCode::Home => self.step(isize::MIN / 2),
                KeyCode::Char('G') | KeyCode::End => self.step(isize::MAX / 2),
                KeyCode::PageDown => self.step_dir(self.list_h as isize),
                KeyCode::PageUp => self.step_dir(-(self.list_h as isize)),
                KeyCode::Char('d') if ctrl => self.step_dir(half),
                KeyCode::Char('u') if ctrl => self.step_dir(-half),
                KeyCode::Tab => self.open_branch_picker(),
                KeyCode::Char('F') => self.open_state_picker(),
                KeyCode::Char('S') => self.open_sweep_picker(),
                KeyCode::Char('M') => self.request_merge(),
                KeyCode::Char('l') | KeyCode::Enter | KeyCode::Right => {
                    if self.current().is_some() {
                        self.focus = Focus::Diff;
                    }
                }
                KeyCode::Char('b') => {
                    let base = self.cat.base_index;
                    self.select_catalog_index(base);
                }
                KeyCode::Char('f') => match self.cat.frontier() {
                    Some(i) => {
                        // The frontier row may be hidden by the free filters or by the state set;
                        // either way every filter is cleared so the jump lands on it.
                        let cleared = !self.visible.contains(&i);
                        if cleared {
                            self.filter = Filter::default();
                            self.refilter(None);
                        }
                        self.select_catalog_index(i);
                        let r = &self.cat.rows[i];
                        self.say(
                            format!(
                                "frontier: {} {}{}",
                                crate::git::short(&r.sha),
                                r.subject,
                                if cleared { "  (filters cleared)" } else { "" }
                            ),
                            false,
                        );
                    }
                    None => self.say("no frontier: every upstream commit is settled", false),
                },
                KeyCode::Char('v') => self.toggle_log(),
                KeyCode::Char('X') => {
                    if self.current_conflicts() {
                        self.resolve_request = self.current().map(|r| r.sha.clone());
                    } else {
                        self.say(
                            "X resolves a conflicting commit; this row has no conflict",
                            true,
                        );
                    }
                }
                KeyCode::Char('o') => self.toggle_report(),
                KeyCode::Char('O') => self.open_reports_picker(String::new(), 0),
                KeyCode::Char('V') => self.open_overview(),
                KeyCode::Char('m') => self.toggle_marker(),
                KeyCode::Char('t') => self.jump_tree_cve(1),
                KeyCode::Char('T') => self.jump_tree_cve(-1),
                KeyCode::Char('p') => match self.cat.last_processed() {
                    Some(i) => {
                        let cleared = !self.visible.contains(&i);
                        if cleared {
                            self.filter = Filter::default();
                            self.refilter(None);
                        }
                        self.select_catalog_index(i);
                        let above = (0..i)
                            .filter(|&j| self.cat.state(j) == State::Unprocessed)
                            .count();
                        let r = &self.cat.rows[i];
                        self.say(
                            format!(
                                "last processed: {} {}  ({above} unprocessed above; S sweeps from \
                                 the cursor down){}",
                                crate::git::short(&r.sha),
                                r.subject,
                                if cleared { "  (filters cleared)" } else { "" }
                            ),
                            false,
                        );
                    }
                    None => self.say(
                        "nothing processed yet: no sweep record above the base",
                        false,
                    ),
                },
                KeyCode::Char('n') => self.jump_skipped(1),
                KeyCode::Char('N') => self.jump_skipped(-1),
                KeyCode::Char('s') => {
                    self.filter.status = self.filter.status.next();
                    let keep = self.current_index();
                    self.refilter(keep);
                    self.center();
                }
                // The CVE view: CVE rows that touch a compiled file (rows not known yet stay). Off
                // again, the compiled filter is left as it was, since the list opens on it.
                KeyCode::Char('c') => {
                    self.filter.cve_only = !self.filter.cve_only;
                    if self.filter.cve_only && self.cat.has_compiled() {
                        self.auto_compiled = false;
                        self.filter.relevant_only = true;
                    }
                    let keep = self.current_index();
                    self.refilter(keep);
                    self.center();
                }
                KeyCode::Char('i') => {
                    self.filter.hide_settled = !self.filter.hide_settled;
                    let keep = self.current_index();
                    self.refilter(keep);
                    self.center();
                }
                KeyCode::Char('R') => {
                    if !self.cat.has_compiled() {
                        let msg = match &self.compiled_set {
                            Some(p) => format!(
                                "no compiled set at {}; a sweep (S) generates it",
                                p.display()
                            ),
                            None => "no compiled set (--compiled-set / BKT_COMPILED); a sweep (S) \
                                     generates one in the run directory"
                                .to_string(),
                        };
                        self.say(msg, true);
                    } else {
                        self.auto_compiled = false;
                        self.filter.relevant_only = !self.filter.relevant_only;
                        let keep = self.current_index();
                        self.refilter(keep);
                        self.center();
                    }
                }
                KeyCode::Char('x') => self.clear_filters(),
                KeyCode::Char('/') => {
                    let text = self.filter.text.clone().unwrap_or_default();
                    self.input = Some(Input::Filter(text));
                }
                KeyCode::Char('@') => self.input = Some(Input::Date(String::new())),
                KeyCode::Char('?') => self.legend = true,
                KeyCode::Char(' ') => self.mark_current(None),
                KeyCode::Char('r') => self.mark_current(Some(Direction::Revert)),
                KeyCode::Char('u') => self.unmark_current(),
                KeyCode::Char('U') => self.undo_marks(),
                KeyCode::Char('P') | KeyCode::Char('E') => {
                    if self.marks.is_empty() {
                        self.say("nothing marked: Space marks a pick, r a revert", true);
                    } else {
                        let independent = key.code == KeyCode::Char('E');
                        self.pending = Some(Pending::Export { independent });
                        self.say(
                            format!("exporting {} commit(s)...", self.marks.len()),
                            false,
                        );
                    }
                }
                KeyCode::Char('B') => self.open_squish_picker(),
                KeyCode::Char('I') => self.request_integrate(),
                _ => {}
            },
            Focus::Diff => {
                let max_v = self.max_v();
                match key.code {
                    KeyCode::Char('q') => return Outcome::Quit,
                    // The secure report stays open beside the list it filters; `w` closes it.
                    // `h` (and Left) only hand the focus back to the list; the report stays
                    // open, and the next `h` acts from the list. Esc closes the report.
                    KeyCode::Char('h') | KeyCode::Left => self.focus = Focus::List,
                    KeyCode::Esc => {
                        if self.secure_view.is_none() && self.doc.is_some() {
                            self.close_doc();
                            return Outcome::Continue;
                        }
                        self.focus = Focus::List
                    }
                    KeyCode::Char('o') => self.toggle_report(),
                    KeyCode::Char('w') => self.toggle_secure_report(),
                    KeyCode::Char('j') | KeyCode::Char('J') | KeyCode::Down => {
                        self.vscroll = (self.vscroll + 1).min(max_v)
                    }
                    KeyCode::Char('k') | KeyCode::Char('K') | KeyCode::Up => {
                        self.vscroll = self.vscroll.saturating_sub(1)
                    }
                    KeyCode::Char('d') if ctrl => {
                        self.vscroll = (self.vscroll + self.view_h / 2).min(max_v)
                    }
                    KeyCode::Char('u') if ctrl => {
                        self.vscroll = self.vscroll.saturating_sub(self.view_h / 2)
                    }
                    KeyCode::PageDown => self.vscroll = (self.vscroll + self.view_h).min(max_v),
                    KeyCode::PageUp => self.vscroll = self.vscroll.saturating_sub(self.view_h),
                    KeyCode::Char('g') | KeyCode::Home => self.vscroll = 0,
                    KeyCode::Char('G') | KeyCode::End => self.vscroll = max_v,
                    KeyCode::Char('L') | KeyCode::Right => self.hscroll += H_STEP,
                    KeyCode::Char('H') => self.hscroll = self.hscroll.saturating_sub(H_STEP),
                    KeyCode::Char('v') => self.toggle_log(),
                    _ => {}
                }
            }
        }
        Outcome::Continue
    }

    /// Run an export the keys asked for, if any. The event loop calls this after drawing; tests call it
    /// directly after the key.
    pub fn run_pending(&mut self) {
        let independent = match self.pending.take() {
            None => return,
            Some(Pending::Integrate) => {
                if let Err(e) = self.start_integrate() {
                    self.say(format!("integrate failed to start: {e:#}"), true);
                }
                return;
            }
            Some(Pending::Export { independent }) => independent,
        };
        match self.export(independent) {
            Ok(e) => {
                let mut msg = format!(
                    "wrote {} patch(es), {} conflict(s) -> {}",
                    e.written(),
                    e.conflicts(),
                    e.out_dir.display()
                );
                if let Some(b) = &e.branch {
                    msg.push_str(&format!("  branch {b}"));
                }
                self.say(msg, e.conflicts() > 0);
            }
            Err(e) => self.say(format!("export failed: {e:#}"), true),
        }
    }

    /// The marks to carry, oldest upstream commit first, at most `limit` of them.
    fn marks_in_order(&self, limit: Option<usize>) -> Vec<(String, Direction)> {
        let pos: HashMap<&str, usize> = self
            .cat
            .rows
            .iter()
            .enumerate()
            .map(|(i, r)| (r.sha.as_str(), i))
            .collect();
        let mut v: Vec<(String, Direction)> =
            self.marks.iter().map(|(s, d)| (s.clone(), *d)).collect();
        // Rows run newest first, so the oldest commit has the highest index.
        v.sort_by_key(|(s, _)| std::cmp::Reverse(pos.get(s.as_str()).copied().unwrap_or(0)));
        if let Some(n) = limit {
            v.truncate(n);
        }
        v
    }

    fn export(&mut self, independent: bool) -> Result<export::Export> {
        self.export_marks(independent, None)
    }

    fn export_marks(&mut self, independent: bool, limit: Option<usize>) -> Result<export::Export> {
        let chosen = self.marks_in_order(limit);
        let cves = match &self.vulns_dir {
            Some(d) => Some(crate::annotate::CveIndex::build(d)?),
            None => None,
        };
        let records: HashMap<&str, &Row> =
            self.cat.rows.iter().map(|r| (r.sha.as_str(), r)).collect();
        let items = chosen
            .iter()
            .map(|(sha, direction)| {
                let direction = *direction;
                // A swept record's CVE list serves when no vulns checkout is configured.
                let note = records
                    .get(sha.as_str())
                    .and_then(|r| r.record.as_ref())
                    .and_then(|rec| {
                        if cves.is_some() {
                            None
                        } else {
                            export::cve_note(direction, &rec.cve_fixes, &rec.cve_introduces)
                        }
                    });
                export::Item {
                    sha: sha.clone(),
                    direction,
                    note,
                }
            })
            .collect();
        let out_dir = export::stamped_dir(&self.patch_dir);
        let branch = (!independent).then(|| export::default_branch(&out_dir));
        let cfg = export::Config {
            repo: self.cat.repo.clone(),
            base: self.cat.base.clone(),
            items,
            out_dir,
            independent,
            cves,
            branch,
        };
        export::run(&cfg)
    }

    /// The refs state the unmerged-picks list depends on: HEAD and every toboggan/* tip.
    fn pending_key(&self) -> String {
        let head = crate::git::resolve(&self.cat.repo, "HEAD").unwrap_or_default();
        let tips = crate::git::git_out(
            &self.cat.repo,
            &[
                "for-each-ref",
                "--format=%(objectname)",
                "refs/heads/toboggan",
            ],
        )
        .unwrap_or_default();
        format!("{head}\n{tips}")
    }

    /// Whether the unmerged-picks list is read for the current refs; starts the background read
    /// when it is not (and none runs for them).
    fn pending_ready(&mut self) -> bool {
        let key = self.pending_key();
        if self.pending_picks.as_ref().is_some_and(|(k, _)| *k == key) {
            return true;
        }
        if self.pending_scan.as_ref().is_some_and(|(k, _)| *k == key) {
            return false;
        }
        let (tx, rx) = mpsc::channel();
        let repo = self.cat.repo.clone();
        std::thread::spawn(move || {
            let picks: HashSet<String> = crate::git::head(&repo)
                .and_then(|head| crate::pending::scan(&repo, &head, &[]))
                .map(|p| p.picks().map(String::from).collect())
                .unwrap_or_default();
            let _ = tx.send(picks);
        });
        self.pending_scan = Some((key, rx));
        false
    }

    /// Collect the background unmerged-picks read; refresh an open sweep picker with its count.
    fn pump_pending(&mut self) {
        let Some((key, rx)) = &self.pending_scan else {
            return;
        };
        match rx.try_recv() {
            Ok(picks) => {
                self.pending_picks = Some((key.clone(), picks));
                self.pending_scan = None;
                if let Some(p) = &self.picker {
                    if p.kind == PickerKind::Sweep {
                        let (cursor, title) = (p.cursor, p.title.clone());
                        self.open_sweep_picker_with(title, cursor);
                    }
                }
            }
            Err(mpsc::TryRecvError::Disconnected) => self.pending_scan = None,
            Err(mpsc::TryRecvError::Empty) => {}
        }
    }

    /// With no compiled set configured, point the browser at the joined run's own
    /// `compiled.txt`, and load it when it exists. Called whenever the joined run changes.
    fn follow_run_compiled(&mut self) {
        if !self.compiled_in_run {
            return;
        }
        let Some(dir) = self.cat.results_path().and_then(Path::parent) else {
            return;
        };
        let want = dir.join("compiled.txt");
        if self.compiled_set.as_deref() != Some(want.as_path()) {
            self.compiled_set = Some(want);
            self.cat.clear_compiled();
        }
        if self.load_compiled_if_ready() {
            let keep = self.current_index();
            self.refilter(keep);
        }
    }

    /// The candidate list of a stopped config-change sweep in the joined run, when its marker is
    /// there.
    fn reconfig_list(&self) -> Option<Vec<String>> {
        let dir = self.sweep_run_dir().ok()?;
        if !dir.join(RECONFIG_MARKER).exists() {
            return None;
        }
        let text = std::fs::read_to_string(dir.join("browser-candidates.txt")).ok()?;
        Some(
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect(),
        )
    }

    /// The run directory a sweep writes to: the joined run's, else `runs/default`.
    fn sweep_run_dir(&self) -> Result<PathBuf> {
        Ok(match self.cat.results_path() {
            Some(p) => p
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from(".")),
            None => crate::git::common_dir(&self.cat.repo)?
                .join("benos-kernel-tool")
                .join("runs")
                .join("default"),
        })
    }

    /// Open with the compiled filter (BKT_START_FILTER=compiled): on now when a compiled set is
    /// loaded, else as soon as one loads, unless `R` or `x` is pressed first.
    pub fn start_compiled_filter(&mut self) {
        self.auto_compiled = true;
        self.apply_start_filter();
    }

    /// Turn the compiled filter on when the start setting asks for it and a set is loaded: once.
    fn apply_start_filter(&mut self) {
        if !self.auto_compiled || !self.cat.has_compiled() {
            return;
        }
        self.auto_compiled = false;
        if !self.filter.relevant_only {
            self.filter.relevant_only = true;
            let keep = self.current_index();
            self.refilter(keep);
            self.center();
        }
    }

    /// Load the compiled set into the catalog once its file exists (a sweep generates it after its
    /// baseline). Returns whether a set was loaded.
    fn load_compiled_if_ready(&mut self) -> bool {
        if self.cat.has_compiled() {
            return false;
        }
        let Some(path) = self.compiled_set.as_deref() else {
            return false;
        };
        if !crate::candidates::compiled_set_present(path) {
            return false;
        }
        match crate::candidates::load_compiled_set(path) {
            Ok(set) => {
                self.cat.set_compiled(set);
                self.apply_start_filter();
                true
            }
            Err(_) => false,
        }
    }

    /// Follow verdicts the secure worker's first scan writes into the base's run: every few
    /// seconds while a worker runs and no job of the browser's own does, re-read the run's results
    /// when they changed, joining the run if the browser was not in it yet (a first start).
    fn pump_worker_results(&mut self) {
        if self.job.is_some() || self.bg_running().is_none() {
            return;
        }
        if self
            .worker_results
            .0
            .is_some_and(|t| t.elapsed() < Duration::from_secs(3))
        {
            return;
        }
        self.worker_results.0 = Some(Instant::now());
        let Ok(dir) = crate::secure::base_run_dir(&self.cat.repo, &self.cat.base) else {
            return;
        };
        let path = dir.join("results.jsonl");
        let Ok(meta) = std::fs::metadata(&path) else {
            return;
        };
        let stamp = (meta.len(), meta.modified().unwrap_or(std::time::UNIX_EPOCH));
        if self.worker_results.1 == Some(stamp) {
            return;
        }
        self.worker_results.1 = Some(stamp);
        let keep = self.current().map(|r| r.sha.clone());
        let joined = self.cat.results_path().map(Path::to_path_buf);
        if joined.as_deref().is_some_and(|j| j != path.as_path()) {
            // Another run joined on purpose (a named run): left as it is.
            return;
        }
        if joined.is_none() {
            let base = self.cat.base.clone();
            if self.cat.set_base(&base, Some(&path)).is_err() {
                return;
            }
            let _ = self.cat.load_history(crate::catalog::HISTORY_CHUNK);
            self.run_label = crate::merge::run_name_for(&base);
            self.follow_run_compiled();
        } else {
            self.load_compiled_if_ready();
            if self.cat.reload_records(&path).is_err() {
                return;
            }
        }
        self.skipped = self.cat.skipped_notable();
        let keep = keep.and_then(|sha| self.cat.rows.iter().position(|r| r.sha == sha));
        self.refilter(keep);
    }

    /// Whether the overview key (`V`) is lit: the base carries integrated work the checked-out
    /// branch does not hold yet.
    pub fn finalize_pending(&self) -> bool {
        self.finalize_due()
    }

    /// The bottom-bar text (status or key help) as last set.
    pub fn status_text(&self) -> &str {
        &self.status
    }

    /// Read the chain branch's state against the checked-out branch.
    pub fn load_chain(&mut self) {
        self.chain = crate::merge::chain_pending(&self.cat.repo).ok().flatten();
    }

    /// Re-read the list for the base `sha`, joining the run kept for it (`runs/base-<sha12>`, which
    /// need not exist yet); returns the run's name. The one base move that `K` and `follow_head`
    /// share.
    fn move_base(&mut self, sha: &str) -> Result<String> {
        let name = crate::merge::run_name_for(sha);
        let run = crate::git::common_dir(&self.cat.repo)?
            .join("benos-kernel-tool")
            .join("runs")
            .join(&name);
        self.cat.set_base(sha, Some(&run.join("results.jsonl")))?;
        self.cat.load_history(crate::catalog::HISTORY_CHUNK)?;
        self.run_label = name.clone();
        Ok(name)
    }

    /// Settle the browser's own state after `move_base`: cached patches, the integrate outcomes, the
    /// chain and the compiled set are read again, and the cursor stays on the commit `was` (an
    /// upstream commit keeps its row; an integrated one now shows as in the tree).
    fn after_base_moved(&mut self, was: Option<String>) {
        self.views.clear();
        self.mark_undo.clear();
        self.skipped = self.cat.skipped_notable();
        self.load_stack();
        self.load_chain();
        self.follow_run_compiled();
        let keep = was
            .and_then(|sha| self.cat.rows.iter().position(|r| r.sha == sha))
            .unwrap_or(self.cat.base_index);
        self.refilter(Some(keep));
    }

    /// Follow the checked-out branch: when HEAD has moved since it was last seen and the list's base
    /// was the old HEAD, the base moves to the new HEAD, so a merge (`M`, then Esc rather than `K`),
    /// a commit or a reset made outside the browser shows in the tree column at once. A list opened
    /// on another base (`--base`), or moved to a branch that is not checked out (`K` on an unmerged
    /// result), stays where it is. Nothing moves while a job runs or its view is open. Marks whose
    /// direction no longer fits the commit (a pick now in the tree) are dropped; the rest are kept.
    /// The run loop calls this after every key.
    pub fn follow_head(&mut self) {
        if self.job.is_some() {
            return;
        }
        let Ok(head) = crate::git::head(&self.cat.repo) else {
            return;
        };
        let Some(seen) = self.seen_head.replace(head.clone()) else {
            return;
        };
        if seen == head || seen != self.cat.base {
            return;
        }
        let was = self.current().map(|r| r.sha.clone());
        match self.move_base(&head) {
            Ok(name) => {
                self.after_base_moved(was);
                let rows: HashMap<&str, bool> = self
                    .cat
                    .rows
                    .iter()
                    .map(|r| (r.sha.as_str(), r.present()))
                    .collect();
                let before = self.marks.len();
                self.marks.retain(|sha, dir| match rows.get(sha.as_str()) {
                    Some(&present) => present == (*dir == Direction::Revert),
                    None => false,
                });
                let dropped = before - self.marks.len();
                self.after_mark_change();
                self.say(
                    format!(
                        "the checked-out branch moved to {}: the list follows it (run {name}){}",
                        crate::git::short(&head),
                        if dropped > 0 {
                            format!("; {dropped} mark(s) no longer apply and were cleared")
                        } else {
                            String::new()
                        }
                    ),
                    false,
                );
            }
            Err(e) => self.say(
                format!("could not follow the checked-out branch: {e:#}"),
                true,
            ),
        }
    }

    fn max_v(&self) -> usize {
        let view = if let Some((_, d)) = &self.doc {
            Some(d)
        } else if self.log_shown() {
            self.current()
                .and_then(|r| self.logs.get(&r.sha))
                .map(|(v, _)| v)
        } else {
            self.current().and_then(|r| self.views.get(&r.sha))
        };
        view.map_or(0, |v| v.lines.len().saturating_sub(self.view_h.max(1)))
    }

    /// The newest integrate outcome for `sha`, when it is shown in the list.
    pub fn stack_outcome(&self, sha: &str) -> Option<crate::integrate::Outcome> {
        self.stack.get(sha).map(|r| r.outcome)
    }

    /// Read the browser integrates' per-commit outcomes, keeping those made against the current
    /// base or a base below it, the newest per commit.
    pub fn load_stack(&mut self) {
        self.stack.clear();
        self.stack_copies.clear();
        self.logs.clear();
        let Ok(dir) = self.integrate_dir() else {
            return;
        };
        // The last integrate's outcomes hold for its base and for a base built on top of it (after
        // `K`, the integrated branch or its merge), so the reports on dropped conflicts and breaks
        // stay readable once work goes on. An integrate against an unrelated base is left out.
        let mut related: HashMap<String, bool> = HashMap::new();
        // Every pass is read, oldest first, so the newest outcome of a commit stands: a break found
        // by one `I` stays shown after a later `I` that left the commit out.
        for r in crate::integrate::load_all_records(&dir) {
            let ok = *related.entry(r.base.clone()).or_insert_with(|| {
                r.base == self.cat.base
                    || crate::git::is_ancestor(&self.cat.repo, &r.base, &self.cat.base)
                        .unwrap_or(false)
            });
            if ok {
                let key = r.source.clone().unwrap_or_else(|| r.commit.clone());
                if key != r.commit {
                    let copies = self.stack_copies.entry(key.clone()).or_default();
                    if !copies.contains(&r.commit) {
                        copies.push(r.commit.clone());
                    }
                }
                self.stack.insert(key, r);
            }
        }
    }

    /// The build log file of the selected commit's record, if it has one. A relative or moved path
    /// is looked up by file name in the logs directory beside the joined results file.
    /// A break in the last integrate takes precedence over the sweep's own log.
    fn log_file(&self) -> Option<PathBuf> {
        let row = self.current()?;
        if let Some(p) = self
            .stack
            .get(&row.sha)
            .and_then(|s| s.log_path.as_ref())
            .map(PathBuf::from)
            .filter(|p| p.is_file())
        {
            return Some(p);
        }
        let rec = row.record.as_ref()?;
        let p = PathBuf::from(rec.log_path.as_ref()?);
        if p.is_file() {
            return Some(p);
        }
        let alt = self
            .cat
            .results_path()?
            .parent()?
            .join("logs")
            .join(p.file_name()?);
        alt.is_file().then_some(alt)
    }

    /// Whether the selected commit has a build log to show.
    fn current_has_log(&self) -> bool {
        self.log_file().is_some()
    }

    /// Whether the right pane shows a build log now: `v` is on and the selected commit has one.
    fn log_shown(&self) -> bool {
        self.show_log && self.log_file().is_some()
    }

    /// Read the selected commit's build log into the cache, if shown and not read yet.
    fn ensure_log(&mut self) {
        if !self.show_log {
            return;
        }
        let Some(sha) = self.current().map(|r| r.sha.clone()) else {
            return;
        };
        if self.logs.contains_key(&sha) {
            return;
        }
        let Some(path) = self.log_file() else { return };
        let text = match std::fs::read(&path) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(e) => format!("(reading {}: {e})", path.display()),
        };
        self.logs.insert(sha, style_log(&text));
    }

    /// Toggle the build-log view (`v`). Opening it focuses the pane and scrolls to a few lines
    /// above the first error.
    fn toggle_log(&mut self) {
        if self.show_log {
            self.show_log = false;
            self.vscroll = 0;
            self.hscroll = 0;
            return;
        }
        if self.log_file().is_none() {
            self.say(
                "no build log for this commit (only swept builds keep one)",
                false,
            );
            return;
        }
        self.show_log = true;
        self.ensure_log();
        let first = self
            .current()
            .and_then(|r| self.logs.get(&r.sha))
            .and_then(|(_, e)| *e);
        self.vscroll = first.map_or(0, |e| e.saturating_sub(3));
        self.hscroll = 0;
        self.focus = Focus::Diff;
    }

    /// Make sure the selected commit's diff is held or requested: from the worker when one is
    /// attached, read on the spot otherwise (the path tests take).
    pub fn ensure_view(&mut self) {
        if let Some(sha) = self.current().map(|r| r.sha.clone()) {
            if self.last_selected.as_deref() != Some(sha.as_str()) {
                self.last_selected = Some(sha);
            }
        }
        self.ensure_log();
        if let Some(i) = self.current_index() {
            self.cat.resolve_relevance(i);
        }
        let Some(sha) = self.current().map(|r| r.sha.clone()) else {
            return;
        };
        if self.views.contains_key(&sha) || self.inflight.contains(&sha) {
            return;
        }
        match &self.worker {
            Some(w) => {
                w.request(&sha);
                self.inflight.insert(sha);
            }
            None => {
                let view = match show_text(&self.cat.repo, &sha, None) {
                    Ok(t) => style_diff(&t),
                    Err(e) => style_diff(&format!("(git show failed: {e})")),
                };
                self.views.insert(sha, view);
            }
        }
    }

    /// Settle the relevance of every upstream row in the background once a compiled set is loaded,
    /// and apply the result when it arrives. Without this, a row's relevance was read only when the
    /// cursor reached it, so rows turned `irrel` (and the frontier and CVE states moved) as the
    /// cursor passed over them.
    fn pump_relevance(&mut self) {
        if let Some(rx) = &self.relevance_scan {
            match rx.try_recv() {
                Ok(map) => {
                    self.relevance_scan = None;
                    let n = self.cat.apply_changed_paths(&map);
                    self.skipped = self.cat.skipped_notable();
                    let keep = self.current_index();
                    self.refilter(keep);
                    if n > 0 && self.status.is_empty() {
                        self.say(
                            format!("compiled set: {n} upstream commit(s) touch no compiled file"),
                            false,
                        );
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => self.relevance_scan = None,
            }
            return;
        }
        let key = self.cat.relevance_key();
        if self.relevance_for.as_ref() == Some(&key) {
            return;
        }
        self.relevance_for = Some(key);
        let shas = self.cat.unresolved_upstream();
        if shas.is_empty() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let repo = self.cat.repo.clone();
        thread::spawn(move || {
            let map = crate::survey::changed_paths_parallel(&repo, &shas).unwrap_or_default();
            let _ = tx.send(map);
        });
        self.relevance_scan = Some(rx);
    }

    /// The file holding a high-water mark set by hand (an upstream sha) for this base:
    /// `<git-common-dir>/benos-kernel-tool/high-water-<base12>`.
    fn marker_path(&self) -> Option<PathBuf> {
        let base = &self.cat.base;
        crate::git::common_dir(&self.cat.repo).ok().map(|d| {
            d.join("benos-kernel-tool")
                .join(format!("high-water-{}", crate::git::short(base)))
        })
    }

    /// Restore a hand-set high-water mark from `marker_path`, when its commit is upstream.
    fn load_marker(&mut self) {
        let Some(sha) = self
            .marker_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|t| t.trim().to_string())
        else {
            return;
        };
        let idx = self.cat.rows[..self.cat.base_index]
            .iter()
            .position(|r| r.sha == sha);
        if idx.is_some() {
            self.cat.set_marker(idx);
        }
    }

    /// `m`: set the high-water mark to the selected upstream commit, or, on the mark itself, go
    /// back to the derived one.
    fn toggle_marker(&mut self) {
        let Some(i) = self.current_index() else {
            return;
        };
        if i >= self.cat.base_index {
            self.say(
                "the high-water mark goes on an upstream commit (above the base)",
                true,
            );
            return;
        }
        let path = self.marker_path();
        if self.cat.marker_is_manual() && self.cat.high_water() == Some(i) {
            self.cat.set_marker(None);
            if let Some(p) = path {
                let _ = std::fs::remove_file(p);
            }
        } else {
            self.cat.set_marker(Some(i));
            if let Some(p) = path {
                if let Some(d) = p.parent() {
                    let _ = std::fs::create_dir_all(d);
                }
                let _ = std::fs::write(p, format!("{}\n", self.cat.rows[i].sha));
            }
        }
        let hw = self.cat.high_water();
        let backlog = self.cat.backlog().len();
        let how = if self.cat.marker_is_manual() {
            "set by hand"
        } else {
            "derived again"
        };
        let at = hw.map_or("none".to_string(), |h| self.cat.rows[h].short().to_string());
        self.say(
            format!("high-water mark {how}: {at}; backlog below it: {backlog} unprocessed"),
            false,
        );
    }

    /// Run the survey in the background for each base and upstream (and again once a CVE index
    /// is loaded), and apply it when it arrives.
    fn pump_survey(&mut self) {
        if let Some(rx) = &self.survey_scan {
            match rx.try_recv() {
                Ok(survey) => {
                    self.survey_scan = None;
                    let notes = survey.notes.join("; ");
                    let marked = self.cat.apply_survey(survey);
                    self.load_marker();
                    self.skipped = self.cat.skipped_notable();
                    let keep = self.current_index();
                    self.refilter(keep);
                    if self.status.is_empty() || !self.status_is_error {
                        let open = self.cat.tree_cves_open().len();
                        let backlog = self.cat.backlog().len();
                        let mut msg = format!(
                            "survey: {marked} upstream commit(s) already in the tree by patch;                              backlog {backlog}; open CVEs in the tree {open} (t steps)"
                        );
                        if !notes.is_empty() {
                            msg.push_str(&format!("  [{notes}]"));
                        }
                        self.say(msg, false);
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => self.survey_scan = None,
            }
            return;
        }
        let key = self.cat.survey_key();
        if self.survey_for.as_ref() == Some(&key) {
            return;
        }
        self.survey_for = Some(key);
        let (tx, rx) = mpsc::channel();
        let repo = self.cat.repo.clone();
        let base = self.cat.base.clone();
        let upstream = self.cat.upstream.clone();
        let index = self.cat.cve_index().cloned();
        thread::spawn(move || {
            let _ = tx.send(crate::survey::run(&repo, &base, &upstream, index.as_ref()));
        });
        self.survey_scan = Some(rx);
    }

    /// `t` / `T`: the next or previous CVE introduced in the tree and fixed by nothing there,
    /// reading history down to it when needed.
    fn jump_tree_cve(&mut self, dir: isize) {
        let open = self.cat.tree_cves_open();
        if open.is_empty() {
            let why = if self.survey_scan.is_some() {
                "survey still running"
            } else if !self.cat.has_cves() {
                "no CVE index loaded"
            } else {
                "none"
            };
            self.say(format!("open CVEs in the tree: {why}"), false);
            return;
        }
        let n = open.len();
        self.tree_jump = if dir > 0 {
            (self.tree_jump + 1) % n
        } else {
            (self.tree_jump + n - 1) % n
        };
        let (cve, sha, st) = open[self.tree_jump.min(n - 1)].clone();
        let msg = format!(
            "{}/{n}: {cve} {} ({})",
            self.tree_jump + 1,
            st.describe().0,
            crate::git::short(&sha)
        );
        self.go_to_sha(sha, msg);
    }

    /// Select the row for `sha`, clearing filters that hide it; a commit below the history read so
    /// far is reached by reading on a few chunks per tick (keys stay live; Esc stops) instead of
    /// reading up to it in one go.
    fn go_to_sha(&mut self, sha: String, msg: String) {
        match self.cat.rows.iter().position(|r| r.sha == sha) {
            Some(i) => self.land_on(i, msg),
            None => {
                self.tree_seek = Some((sha, msg, self.cat.rows.len()));
                self.say("reading history down to it (Esc stops)", false);
            }
        }
    }

    /// `x`: clear every filter, keeping the cursor on its commit.
    fn clear_filters(&mut self) {
        self.auto_compiled = false;
        if self.secure_view.take().is_some() {
            self.doc = None;
        }
        self.filter = Filter::default();
        let keep = self.current_index();
        self.refilter(keep);
        self.center();
    }

    fn land_on(&mut self, i: usize, msg: String) {
        if !self.filter.admits(&self.cat.rows[i]) {
            self.filter = Filter::default();
            if self.secure_view.take().is_some() {
                self.doc = None;
            }
        }
        self.refilter(Some(i));
        self.center();
        self.say(msg, false);
    }

    /// Advance a pending `t`/`T` jump by a bounded read of history.
    fn pump_tree_seek(&mut self) {
        let Some((sha, msg, start)) = self.tree_seek.clone() else {
            return;
        };
        let from = self.cat.rows.len();
        let read = match self.cat.load_history(crate::catalog::HISTORY_CHUNK * 4) {
            Ok(n) => n,
            Err(e) => {
                self.tree_seek = None;
                self.say(format!("reading history: {e}"), true);
                return;
            }
        };
        if let Some(i) = self.cat.rows[from..].iter().position(|r| r.sha == sha) {
            self.tree_seek = None;
            self.land_on(from + i, msg);
        } else if read == 0 {
            self.tree_seek = None;
            self.say(format!("{sha} not found in the history"), true);
        } else {
            self.say(
                format!(
                    "reading history down to {} … {} commits read (Esc stops)",
                    crate::git::short(&sha),
                    self.cat.rows.len() - start
                ),
                false,
            );
        }
    }

    /// Signal the secure worker `pid`.
    /// Before a foreground sweep: a worker sweeping in the shared work tree is stopped, and the
    /// sweep waits (up to a minute) until it has left the tree, so the two never touch it at once.
    fn yield_shared_tree(&mut self) -> Result<()> {
        let in_tree = |repo: &Path| crate::control::status(repo).is_some_and(|s| s.in_shared_tree);
        if !in_tree(&self.cat.repo) {
            return Ok(());
        }
        self.control_bg("stop");
        self.bg_paused = false;
        self.bg_for = None;
        let start = Instant::now();
        while in_tree(&self.cat.repo) {
            if start.elapsed() > Duration::from_secs(60) {
                anyhow::bail!(
                    "the secure worker is still in the shared work tree after a minute; \
                     try again once it stops (toboggan worker status)"
                );
            }
            thread::sleep(Duration::from_millis(200));
        }
        Ok(())
    }

    /// Record what an export learned about the base (`export::base_verdicts`) in this base's
    /// results, so the list shows it: an empty pick as already applied (on tree), a conflicting one
    /// as a conflict with its files. Commits found already applied are unmarked. Returns how many
    /// were found already applied.
    fn record_export(&mut self, e: &export::Export, independent: bool) -> usize {
        let verdicts = export::base_verdicts(e, independent);
        if verdicts.is_empty() {
            return 0;
        }
        let Ok(dir) = self.sweep_run_dir() else {
            return 0;
        };
        let path = dir.join("results.jsonl");
        let _ = std::fs::create_dir_all(&dir);
        let mut present = 0;
        for (sha, status, files) in verdicts {
            let row = self.cat.rows.iter().find(|r| r.sha == sha);
            let mut rec = match row.and_then(|r| r.record.clone()) {
                Some(r) => r,
                None => {
                    let Ok(c) = crate::git::describe(&self.cat.repo, &sha) else {
                        continue;
                    };
                    let ann = crate::annotate::from_message(
                        &crate::git::message(&self.cat.repo, &sha).unwrap_or_default(),
                    );
                    let changed =
                        crate::git::changed_paths(&self.cat.repo, &sha).unwrap_or_default();
                    crate::spine::base_record(&self.cat.base, &c, status.clone(), changed, &ann)
                }
            };
            rec.base = self.cat.base.clone();
            rec.status = status.clone();
            rec.conflict_files = files;
            if crate::results::append(&path, &rec).is_err() {
                continue;
            }
            if status == crate::results::Status::AlreadyApplied {
                self.marks.remove(&sha);
                present += 1;
            }
        }
        if self.cat.reload_records(&path).is_ok() {
            self.skipped = self.cat.skipped_notable();
            let keep = self.current_index();
            self.refilter(keep);
        }
        present
    }

    /// Before the browser exits: a worker it paused is resumed, so it is never left stopped.
    pub fn release_background(&mut self) {
        if self.bg_paused {
            if crate::secure::running(&self.cat.repo).is_some() {
                self.control_bg("resume");
            }
            self.bg_paused = false;
        }
    }

    /// Whether a worker on `base` belongs with this browser: it works on the browser's base, or on
    /// where the followed ref points now (the worker moved with it ahead of the browser).
    fn bg_base_ok(&self, base: &str) -> bool {
        base == self.cat.base
            || self
                .bg_follow
                .as_deref()
                .and_then(|f| crate::git::resolve(&self.cat.repo, f).ok())
                .is_some_and(|now| now == base)
    }

    /// The pid of a secure worker that belongs with this browser (see `bg_base_ok`).
    fn bg_running(&self) -> Option<i32> {
        crate::secure::running(&self.cat.repo)
            .filter(|(_, b)| self.bg_base_ok(b))
            .map(|(pid, _)| pid)
    }

    /// The top-right note: free space on the build disk and the secure worker's status.
    fn corner_text(&mut self) -> String {
        let stale = self
            .disk
            .as_ref()
            .is_none_or(|(t, _)| t.elapsed() >= Duration::from_secs(10));
        if stale {
            let free = crate::git::common_dir(&self.cat.repo)
                .ok()
                .and_then(|d| crate::config::disk_free(&d))
                .map(crate::text::bytes)
                .unwrap_or_else(|| "?".into());
            self.disk = Some((Instant::now(), free));
        }
        // Space held by old build trees and moved-aside state (`toboggan reset` frees it): sized
        // on a background thread, at most every five minutes.
        if let Some(rx) = &self.reclaim_scan {
            if let Ok(b) = rx.try_recv() {
                self.reclaim = Some((Instant::now(), b));
                self.reclaim_scan = None;
            }
        }
        let due = self
            .reclaim
            .is_none_or(|(t, _)| t.elapsed() >= Duration::from_secs(300));
        if due && self.reclaim_scan.is_none() {
            let (tx, rx) = mpsc::channel();
            let repo = self.cat.repo.clone();
            thread::spawn(move || {
                let total = crate::reset::reclaimable(&repo)
                    .iter()
                    .map(|(_, b)| b)
                    .sum();
                let _ = tx.send(total);
            });
            self.reclaim_scan = Some(rx);
            if self.reclaim.is_none() {
                self.reclaim = Some((Instant::now(), 0));
            }
        }
        let reclaim = match self.reclaim {
            Some((_, b)) if b >= 1 << 30 => {
                format!(", {} reclaimable", crate::text::bytes(b))
            }
            _ => String::new(),
        };
        let mut text = format!(
            " disk {} free{reclaim} ",
            self.disk.as_ref().map_or("?", |(_, f)| f.as_str())
        );
        // Running and enabled states are carried by the colour of the W key hint; the corner
        // names only what the daemon is doing.
        if self.bg_running().is_some() {
            let task = if self.bg_paused {
                "paused".to_string()
            } else {
                short_status(&self.daemon_status())
            };
            text.push_str(&format!("· daemon: {task} "));
        }
        text
    }

    /// `w`: the secure worker's report, or close what the right pane shows. With the worker's
    /// `report.json` the list shows only the report's commits, to be marked there, and the report
    /// shows each commit's mark; an older worker's `report.txt` alone is shown as text.
    fn toggle_secure_report(&mut self) {
        if self.secure_view.is_some() || self.doc.is_some() {
            self.close_doc();
            return;
        }
        if let Some(r) = crate::secure::load_report(&self.cat.repo) {
            let keep = self.current_index();
            self.filter.only = Some(r.shas());
            self.secure_view = Some(r);
            self.refilter(keep);
            self.center();
            self.after_mark_change();
            self.vscroll = 0;
            self.hscroll = 0;
            self.focus = Focus::List;
            self.say(
                "secure report: the list holds its commits; Space marks, I integrates, l scrolls \
                 the report, w closes",
                false,
            );
            return;
        }
        let Ok(path) = crate::secure::dir(&self.cat.repo).map(|d| d.join("report.txt")) else {
            return;
        };
        let Ok(text) = std::fs::read_to_string(&path) else {
            self.say(
                "no secure report yet: W starts the background worker (or toboggan -d)",
                false,
            );
            return;
        };
        let (view, _) = style_log(&text);
        self.doc = Some((format!(" secure  {}  (w closes) ", path.display()), view));
        self.vscroll = 0;
        self.hscroll = 0;
        self.focus = Focus::Diff;
    }

    /// The commits the secure worker has secured for this base that are not marked yet.
    fn secure_offer(&self) -> Vec<(String, Direction)> {
        let Some(p) = crate::secure::load(&self.cat.repo, &self.cat.base) else {
            return Vec::new();
        };
        p.secured()
            .filter(|i| !self.marks.contains_key(&i.sha))
            .map(|i| {
                let d = match i.way {
                    crate::secure::Way::Pick => Direction::Pick,
                    crate::secure::Way::Revert => Direction::Revert,
                };
                (i.sha.clone(), d)
            })
            .collect()
    }

    /// Collect finished diffs from the worker and the results of background reads.
    pub fn pump(&mut self) {
        if !self.adopt_checked {
            self.adopt_checked = true;
            self.adopt_sweep();
        }
        self.pump_relevance();
        self.pump_survey();
        self.pump_pending();
        self.pump_tree_seek();
        self.pump_worker_results();
        self.pump_background();
        let Some(w) = &self.worker else { return };
        let mut got = Vec::new();
        while let Ok(a) = w.done.try_recv() {
            got.push(a);
        }
        for (sha, text) in got {
            self.inflight.remove(&sha);
            if let Some(text) = text {
                let view = match text {
                    Ok(t) => style_diff(&t),
                    Err(e) => style_diff(&format!("(git show failed: {e})")),
                };
                self.views.insert(sha, view);
            }
        }
    }

    /// Draw the whole screen.
    pub fn render(&mut self, frame: &mut Frame) {
        let area = frame.area();
        let left_w = (area.width * 11 / 20)
            .clamp(40, 110)
            .min(area.width.saturating_sub(20));
        let bar_h = self.bar_height(area.width);
        let rows = Layout::vertical([Constraint::Min(1), Constraint::Length(bar_h)]).split(area);
        let cols =
            Layout::horizontal([Constraint::Length(left_w), Constraint::Min(1)]).split(rows[0]);
        // The list takes the whole column, so both columns end on the same row; the skipped bar is
        // drawn over the list's bottom border, as wide as its text.
        self.render_list(frame, cols[0]);
        let tree_open = self.cat.tree_cves_open().len();
        if (!self.skipped.is_empty() || tree_open > 0) && cols[0].height >= 3 {
            let c = cols[0];
            let over = Rect {
                x: c.x + 1,
                y: c.y + c.height - 1,
                width: c.width.saturating_sub(2),
                height: 1,
            };
            self.render_skipped(frame, over, tree_open);
        }
        if let Some(job) = self.shown_job() {
            self.render_job(job, frame, cols[1]);
        } else {
            self.render_right(frame, cols[1]);
        }
        // On the top border of the right column, right-aligned, in that border's colour like a
        // block title. While a job is shown its pane's title runs long (the build headline), so
        // the note moves to the column's bottom border, which belongs to a gray pane there.
        let corner = self.corner_text();
        let c = cols[1];
        let style = Style::new().fg(Color::DarkGray);
        let top = if self.shown_job().is_some() {
            c.y + c.height.saturating_sub(1)
        } else {
            c.y
        };
        let w = (corner.chars().count() as u16).min(c.width.saturating_sub(3));
        if w > 0 && c.height > 0 {
            let at = Rect {
                x: c.x + c.width - 2 - w,
                y: top,
                width: w,
                height: 1,
            };
            frame.render_widget(Paragraph::new(Line::from(Span::styled(corner, style))), at);
        }
        self.render_bar(frame, rows[1]);
        if self.legend {
            self.render_legend(frame, area);
        }
        if self.overview.is_some() {
            self.render_overview(frame, area);
        }
        if self.picker.is_some() {
            self.render_picker(frame, area);
        }
        if self.welcome.is_some() {
            self.render_welcome(frame, area);
        }
    }

    /// The file that records the first-run screen was answered: `<git-common-dir>/benos-kernel-tool/
    /// welcomed`.
    fn welcomed_path(&self) -> Option<PathBuf> {
        crate::git::common_dir(&self.cat.repo)
            .ok()
            .map(|d| d.join("benos-kernel-tool").join("welcomed"))
    }

    /// Show the first-run screen when the repository has never been swept (no run results, no
    /// compiled set for this base) and the screen was not answered before.
    pub fn maybe_welcome(&mut self) {
        let Some(marker) = self.welcomed_path() else {
            return;
        };
        if marker.exists() {
            return;
        }
        let runs = marker.with_file_name("runs");
        let swept = std::fs::read_dir(&runs).is_ok_and(|d| {
            d.flatten()
                .any(|e| e.path().join("results.jsonl").exists() || e.path().join("out").is_dir())
        });
        if swept {
            return;
        }
        let all = std::thread::available_parallelism().map_or(4, |n| n.get());
        self.welcome = Some((0, self.bg_cores.unwrap_or(all.div_ceil(2)).clamp(1, all)));
    }

    fn welcome_done(&mut self) {
        self.welcome = None;
        if let Some(p) = self.welcomed_path() {
            if let Some(d) = p.parent() {
                let _ = std::fs::create_dir_all(d);
            }
            let _ = std::fs::write(&p, "");
        }
    }

    fn welcome_key(&mut self, key: KeyEvent) -> Outcome {
        let Some((sel, cores)) = self.welcome else {
            return Outcome::Continue;
        };
        let all = std::thread::available_parallelism().map_or(4, |n| n.get());
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.welcome = Some((sel.saturating_sub(1), cores)),
            KeyCode::Down | KeyCode::Char('j') => self.welcome = Some(((sel + 1).min(2), cores)),
            KeyCode::Left | KeyCode::Char('-') | KeyCode::Char('h') => {
                self.welcome = Some((sel, cores.saturating_sub(1).max(1)))
            }
            KeyCode::Right | KeyCode::Char('+') | KeyCode::Char('l') => {
                self.welcome = Some((sel, (cores + 1).min(all)))
            }
            KeyCode::Char('a') => self.welcome = Some((sel, all)),
            KeyCode::Esc => {
                self.welcome_done();
                self.say(
                    "first scan left for later: S sweeps, W starts the worker",
                    false,
                );
            }
            KeyCode::Enter => match sel {
                0 => {
                    if self.vulns_dir.is_none() || self.build_cmd.is_none() {
                        self.say(
                            "the background scan needs BKT_VULNS_DIR and BKT_BUILD_CMD (install.sh \
                             --reconfigure sets them)",
                            true,
                        );
                        return Outcome::Continue;
                    }
                    self.welcome_done();
                    self.bg_cores = Some(cores);
                    self.bg_enabled = true;
                    self.bg_for = None;
                    let saved = match crate::config::set_user(
                        crate::config::key::BG_CORES,
                        &cores.to_string(),
                    ) {
                        Ok(p) => format!("BKT_BG_CORES={cores} saved to {}", p.display()),
                        Err(e) => format!("BKT_BG_CORES not saved: {e:#}"),
                    };
                    self.say(
                        format!(
                            "first scan starts in the background on {cores} core(s); the corner \
                             shows its progress. {saved}"
                        ),
                        false,
                    );
                }
                1 => {
                    self.welcome_done();
                    self.open_sweep_picker();
                }
                _ => {
                    self.welcome_done();
                    self.say(
                        "first scan left for later: S sweeps, W starts the worker",
                        false,
                    );
                }
            },
            _ => {}
        }
        Outcome::Continue
    }

    fn render_welcome(&self, frame: &mut Frame, area: Rect) {
        let Some((sel, cores)) = self.welcome else {
            return;
        };
        let all = std::thread::available_parallelism().map_or(4, |n| n.get());
        let opts = [
            format!("Run it in the background on  < {cores} >  of {all} cores (recommended)"),
            "Run it here now (S: pick what to sweep; the browser shows the build)".to_string(),
            "Later (S sweeps, W starts the background worker)".to_string(),
        ];
        let mut lines = vec![
            Line::from(Span::styled(
                "Woah there: first scan needed.",
                Style::new().add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(
                "This tree has not been swept yet. The first scan builds the base once (to learn",
            ),
            Line::from(
                "which files your configuration compiles), then sweeps the backlog: upstream",
            ),
            Line::from(
                "commits below the high-water mark the tree passed over. On a kernel that takes",
            ),
            Line::from(
                "hours. The browser works meanwhile: the survey (no builds) already shows the",
            ),
            Line::from(
                "CVEs in the tree and the commits it carries, and verdicts colour in as they land.",
            ),
            Line::from(""),
        ];
        for (i, o) in opts.iter().enumerate() {
            let style = if i == sel {
                Style::new().add_modifier(Modifier::REVERSED)
            } else {
                Style::new()
            };
            lines.push(Line::from(Span::styled(format!("  {o}  "), style)));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(
            "j/k choose, h/l or -/+ cores (a: all), Enter go, Esc later",
        ));
        let w = (area.width * 4 / 5).clamp(40.min(area.width), 92.min(area.width));
        let h = (lines.len() as u16 + 2).min(area.height);
        let popup = Rect {
            x: area.x + (area.width - w) / 2,
            y: area.y + (area.height - h) / 2,
            width: w,
            height: h,
        };
        frame.render_widget(ratatui::widgets::Clear, popup);
        frame.render_widget(
            Paragraph::new(lines).block(
                Block::bordered()
                    .title(" toboggan: first run ")
                    .border_style(Style::new().fg(Color::Yellow)),
            ),
            popup,
        );
    }

    /// Open the state filter picker, checked as the current filter stands (no state filter = all).
    fn open_state_picker(&mut self) {
        let counts = self.cat.state_counts();
        let items: Vec<String> = State::ALL
            .iter()
            .map(|st| {
                format!(
                    "{:<9} {:<13} {:>6}",
                    st.label(),
                    st.describe().0,
                    counts.get(st).copied().unwrap_or(0)
                )
            })
            .collect();
        let checked = State::ALL
            .iter()
            .map(|st| self.filter.states.as_ref().is_none_or(|s| s.contains(st)))
            .collect();
        self.picker = Some(Picker {
            haystack: Vec::new(),
            kind: PickerKind::States,
            filtered: (0..items.len()).collect(),
            items,
            checked,
            cursor: 0,
            query: String::new(),
            title: None,
        });
    }

    /// Open the upstream-branch picker over local and remote-tracking branches.
    fn open_branch_picker(&mut self) {
        let out = crate::git::for_each_ref(
            &self.cat.repo,
            "%(refname:short)",
            &["refs/heads", "refs/remotes"],
        );
        let mut items: Vec<String> = match out {
            Ok(refs) => refs.into_iter().filter(|l| !l.ends_with("/HEAD")).collect(),
            Err(_) => {
                self.say("could not list branches", true);
                return;
            }
        };
        // The current upstream first, then the rest by name.
        items.sort_by_key(|n| (n != &self.cat.upstream_name, n.clone()));
        self.picker = Some(Picker {
            haystack: Vec::new(),
            kind: PickerKind::Branch,
            filtered: (0..items.len()).collect(),
            checked: vec![false; items.len()],
            items,
            cursor: 0,
            query: String::new(),
            title: None,
        });
    }

    fn picker_key(&mut self, key: KeyEvent) -> Outcome {
        let sweep_running = self.sweep_running();
        let Some(p) = self.picker.as_mut() else {
            return Outcome::Continue;
        };
        let last = p.filtered.len().saturating_sub(1);
        let page = 10;
        match (p.kind, key.code) {
            (_, KeyCode::Esc) => self.picker = None,
            (_, KeyCode::Down) => p.cursor = (p.cursor + 1).min(last),
            (_, KeyCode::Up) => p.cursor = p.cursor.saturating_sub(1),
            (_, KeyCode::PageDown) => p.cursor = (p.cursor + page).min(last),
            (_, KeyCode::PageUp) => p.cursor = p.cursor.saturating_sub(page),
            (PickerKind::States, KeyCode::Char('j')) => p.cursor = (p.cursor + 1).min(last),
            (PickerKind::States, KeyCode::Char('k')) => p.cursor = p.cursor.saturating_sub(1),
            (PickerKind::States, KeyCode::Char(' ')) => {
                if let Some(&i) = p.filtered.get(p.cursor) {
                    p.checked[i] = !p.checked[i];
                }
            }
            (PickerKind::States, KeyCode::Char('a')) => {
                p.checked.iter_mut().for_each(|c| *c = true)
            }
            (PickerKind::States, KeyCode::Char('n')) => {
                p.checked.iter_mut().for_each(|c| *c = false)
            }
            (PickerKind::States, KeyCode::Enter | KeyCode::Char('F')) => {
                let all = p.checked.iter().all(|&c| c);
                let set: std::collections::BTreeSet<State> = State::ALL
                    .iter()
                    .zip(&p.checked)
                    .filter(|(_, &c)| c)
                    .map(|(st, _)| *st)
                    .collect();
                self.picker = None;
                self.filter.states = if all { None } else { Some(set) };
                let keep = self.current_index();
                self.refilter(keep);
                self.center();
            }
            (PickerKind::Reports, KeyCode::Backspace) => {
                p.query.pop();
                p.refilter();
            }
            (PickerKind::Reports, KeyCode::Char(c)) => {
                p.query.push(c);
                p.refilter();
            }
            (PickerKind::Reports, KeyCode::Enter) => {
                if let Some(&i) = p.filtered.get(p.cursor) {
                    let (query, cursor) = (p.query.clone(), p.cursor);
                    self.picker = None;
                    self.open_archived(i, query, cursor);
                }
            }
            (PickerKind::Branch, KeyCode::Backspace) => {
                p.query.pop();
                p.refilter();
            }
            (PickerKind::Branch, KeyCode::Char(c)) => {
                p.query.push(c);
                p.refilter();
            }
            (PickerKind::Branch, KeyCode::Tab) => self.picker = None,
            (PickerKind::Sweep, KeyCode::Char('j')) => p.cursor = (p.cursor + 1).min(last),
            (PickerKind::Sweep, KeyCode::Char('k')) => p.cursor = p.cursor.saturating_sub(1),
            (PickerKind::Sweep, KeyCode::Char(' ')) => self.toggle_sweep_redo(),
            (PickerKind::Sweep, KeyCode::Char('x')) if sweep_running => self.stop_sweep(),
            (PickerKind::Sweep, KeyCode::Enter) => {
                let at = p.cursor.min(SweepScope::ALL.len() - 1);
                let scope = SweepScope::ALL[at];
                let redo = self.picker_redo(at);
                self.picker = None;
                if scope == SweepScope::NextAsk {
                    self.input = Some(Input::SweepCount(String::new(), redo));
                } else if matches!(scope, SweepScope::Unprocessed | SweepScope::Redo) {
                    let msg = self.whole_sweep_warning(scope, redo);
                    self.confirm_sweep = Some((scope, redo));
                    self.say(msg, true);
                } else if let Err(e) = self.start_sweep_with(scope, redo) {
                    self.say(format!("sweep failed to start: {e:#}"), true);
                }
            }
            (PickerKind::Related, KeyCode::Char('j')) => p.cursor = (p.cursor + 1).min(last),
            (PickerKind::Related, KeyCode::Char('k')) => p.cursor = p.cursor.saturating_sub(1),
            (PickerKind::Related, KeyCode::Char('h') | KeyCode::Left) => self.picker = None,
            (PickerKind::Related, KeyCode::Enter | KeyCode::Char(' ')) => {
                let at = p.cursor;
                self.related_act(at, key.code == KeyCode::Enter);
            }
            (PickerKind::Squish, KeyCode::Char('j')) => p.cursor = (p.cursor + 1).min(last),
            (PickerKind::Squish, KeyCode::Char('k')) => p.cursor = p.cursor.saturating_sub(1),
            (PickerKind::Squish, KeyCode::Char(' ')) => {
                if let Some(c) = p.checked.get_mut(p.cursor) {
                    *c = !*c;
                }
            }
            (PickerKind::Squish, KeyCode::Char('a')) => {
                p.checked.iter_mut().for_each(|c| *c = true)
            }
            (PickerKind::Squish, KeyCode::Char('n')) => {
                p.checked.iter_mut().for_each(|c| *c = false)
            }
            // J / K move the selected branch down / up a layer.
            (PickerKind::Squish, KeyCode::Char('J') | KeyCode::Char('K')) => {
                let i = p.cursor;
                let j = if key.code == KeyCode::Char('J') {
                    (i + 1).min(last)
                } else {
                    i.saturating_sub(1)
                };
                if i != j && j < self.squish_names.len() {
                    p.items.swap(i, j);
                    p.checked.swap(i, j);
                    self.squish_names.swap(i, j);
                    p.cursor = j;
                }
            }
            (PickerKind::Squish, KeyCode::Char('d')) => {
                self.squish_rtl = !self.squish_rtl;
                p.title = Some(squish_title(self.squish_rtl));
            }
            (PickerKind::Squish, KeyCode::Enter) => {
                let chosen: Vec<String> = self
                    .squish_names
                    .iter()
                    .zip(&p.checked)
                    .filter(|(_, &c)| c)
                    .map(|(n, _)| n.clone())
                    .collect();
                self.picker = None;
                if chosen.is_empty() {
                    self.say("nothing to squish: Space selects a branch", true);
                } else if let Err(e) = self.start_squish(&chosen) {
                    self.say(format!("squish failed to start: {e:#}"), true);
                }
            }
            (PickerKind::Branch, KeyCode::Enter) => {
                let Some(&i) = p.filtered.get(p.cursor) else {
                    return Outcome::Continue;
                };
                let name = p.items[i].clone();
                self.picker = None;
                self.switch_upstream(&name);
            }
            _ => {}
        }
        Outcome::Continue
    }

    /// Re-read the upstream side for `name` and return to the base.
    pub fn switch_upstream(&mut self, name: &str) {
        match self.cat.set_upstream(name) {
            Ok(()) => {
                self.skipped = self.cat.skipped_notable();
                self.marks.retain(|_, d| *d == Direction::Revert);
                self.mark_undo.clear();
                self.refilter(None);
                let base = self.cat.base_index;
                self.select_catalog_index(base);
                self.say(
                    format!(
                        "upstream {name}: {} commit(s) above the base",
                        self.cat.base_index
                    ),
                    false,
                );
            }
            Err(e) => self.say(format!("{name}: {e:#}"), true),
        }
    }

    fn render_picker(&mut self, frame: &mut Frame, area: Rect) {
        let Some(p) = self.picker.as_ref() else {
            return;
        };
        let w = (area.width * 3 / 5).clamp(40.min(area.width), area.width);
        let h = match p.kind {
            PickerKind::States | PickerKind::Sweep | PickerKind::Squish | PickerKind::Related => {
                (p.items.len() as u16 + 4).min(area.height)
            }
            PickerKind::Branch | PickerKind::Reports => {
                (area.height * 3 / 5).clamp(8.min(area.height), area.height)
            }
        };
        let popup = Rect {
            x: area.x + (area.width - w) / 2,
            y: area.y + (area.height - h) / 2,
            width: w,
            height: h,
        };
        let items: Vec<ListItem> = p
            .filtered
            .iter()
            .map(|&i| match p.kind {
                PickerKind::States => {
                    let st = State::ALL[i];
                    let mark = if p.checked[i] { "[x]" } else { "[ ]" };
                    ListItem::new(Line::from(vec![
                        Span::raw(format!("{mark} ")),
                        Span::styled(p.items[i].clone(), state_style(st)),
                    ]))
                }
                PickerKind::Sweep => ListItem::new(self.sweep_row(p, i, w as usize - 2)),
                PickerKind::Reports => ListItem::new(p.items[i].clone()),
                PickerKind::Related => ListItem::new(self.rel_line_view(i)),
                PickerKind::Squish => {
                    let mark = if p.checked[i] { "[x]" } else { "[ ]" };
                    ListItem::new(format!("{mark} {:>2}. {}", i + 1, p.items[i]))
                }
                PickerKind::Branch => {
                    let cur = if p.items[i] == self.cat.upstream_name {
                        "* "
                    } else {
                        "  "
                    };
                    ListItem::new(format!("{cur}{}", p.items[i]))
                }
            })
            .collect();
        let title = match p.kind {
            PickerKind::States => {
                " Show which states?  Space toggle, a all, n none, Enter apply, Esc cancel "
                    .to_string()
            }
            PickerKind::Branch => format!(
                " Upstream branch: {}_  (type to filter, Enter use, Esc close) ",
                p.query
            ),
            PickerKind::Reports => format!(
                " Reports {}/{}, newest first: {}_  (type to search inside them, Enter open, Esc \
                 close) ",
                p.filtered.len(),
                p.items.len(),
                p.query
            ),
            PickerKind::Squish => p.title.clone().unwrap_or_else(|| squish_title(false)),
            PickerKind::Related => p.title.clone().unwrap_or_default(),
            PickerKind::Sweep => p.title.clone().unwrap_or_else(|| {
                " Sweep which commits?  (Space redo, Enter start, Esc close) ".to_string()
            }),
        };
        let mut state = ListState::default();
        if !p.filtered.is_empty() {
            state.select(Some(p.cursor.min(p.filtered.len() - 1)));
        }
        frame.render_widget(ratatui::widgets::Clear, popup);
        frame.render_stateful_widget(
            List::new(items)
                .block(
                    Block::bordered()
                        .title(title)
                        .border_style(Style::new().fg(Color::Yellow)),
                )
                .highlight_style(Style::new().add_modifier(Modifier::REVERSED)),
            popup,
            &mut state,
        );
    }

    /// The help screen (`?`): every key on the left, the row states and notes on the right.
    fn render_legend(&self, frame: &mut Frame, area: Rect) {
        let heading = |t: &'static str| {
            Line::from(Span::styled(t, Style::new().add_modifier(Modifier::BOLD)))
        };
        let mut keys: Vec<Line> = vec![heading("List keys")];
        for (k, _, long) in LIST_KEYS {
            keys.push(Line::from(vec![
                Span::styled(format!(" {k:<7}"), Style::new().fg(Color::Cyan)),
                Span::raw(*long),
            ]));
        }
        keys.push(Line::from(""));
        keys.push(heading("Patch / log pane keys"));
        for (k, _, long) in DIFF_KEYS {
            keys.push(Line::from(vec![
                Span::styled(format!(" {k:<7}"), Style::new().fg(Color::Cyan)),
                Span::raw(*long),
            ]));
        }
        keys.push(Line::from(""));
        keys.push(heading("Squish, integrate, merge (docs/verbs.md)"));
        keys.push(Line::from(
            " B squish into toboggan/squish-preview (no build), I integrate (build, base moves), \
             M merge (integrates strictly first when needed)",
        ));
        let mut lines: Vec<Line> = vec![Line::from(Span::styled(
            "States",
            Style::new().add_modifier(Modifier::BOLD),
        ))];
        for st in State::ALL {
            let (name, meaning) = st.describe();
            lines.push(Line::from(vec![
                Span::styled(format!(" {:<9}", st.label()), state_style(st)),
                Span::styled(format!("{name:<13}"), state_style(st)),
                Span::raw(meaning),
            ]));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Tags: INTRO = would introduce a CVE if picked; REVERT = a revert commit",
            Style::new().fg(Color::DarkGray),
        )));
        lines.push(Line::from(Span::styled(
            "Tree column: ● in the tree (INCLUDED), ○ not in the tree; ▲ a known break or conflict \
             in play (marked, or the pick is in the tree), △ one not in play",
            Style::new().fg(Color::DarkGray),
        )));
        lines.push(Line::from(Span::styled(
            "Bold: an upstream fix is there to pick (CVE fix, CVE on tree)",
            Style::new().fg(Color::DarkGray),
        )));
        if !self.cat.has_cves() {
            lines.push(Line::from(Span::styled(
                "No CVE index: only swept rows carry CVEs (--vulns-dir / BKT_VULNS_DIR)",
                Style::new().fg(Color::Yellow),
            )));
        }
        if !self.cat.has_compiled() {
            let note = match &self.compiled_set {
                Some(p) => format!(
                    "No compiled set at {}: relevance unknown until a sweep (S) generates it",
                    p.display()
                ),
                None => "No compiled set: relevance unknown (--compiled-set / BKT_COMPILED)".into(),
            };
            lines.push(Line::from(Span::styled(
                note,
                Style::new().fg(Color::Yellow),
            )));
        }
        let w = area.width.min(180);
        let h = (keys.len().max(lines.len()) as u16 + 2).min(area.height);
        let popup = Rect {
            x: area.x + (area.width - w) / 2,
            y: area.y + (area.height - h) / 2,
            width: w,
            height: h,
        };
        frame.render_widget(ratatui::widgets::Clear, popup);
        let block = Block::bordered()
            .title(" help: keys and states  (any key closes) ")
            .border_style(Style::new().fg(Color::Yellow));
        let inner = block.inner(popup);
        frame.render_widget(block, popup);
        let halves = Layout::horizontal([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(inner);
        frame.render_widget(
            Paragraph::new(keys).wrap(ratatui::widgets::Wrap { trim: false }),
            halves[0],
        );
        frame.render_widget(
            Paragraph::new(lines).wrap(ratatui::widgets::Wrap { trim: false }),
            halves[1],
        );
    }

    fn render_skipped(&self, frame: &mut Frame, area: Rect, tree_open: usize) {
        let cves = self
            .skipped
            .iter()
            .filter(|&&i| self.cat.rows[i].fixes_cve())
            .count();
        let reverts = self
            .skipped
            .iter()
            .filter(|&&i| self.cat.rows[i].is_revert())
            .count();
        let mut text = String::new();
        if !self.skipped.is_empty() {
            text.push_str(&format!(
                " ⚠ left behind: {cves} CVE fix(es), {reverts} revert(s)  \
                 n/N to step through "
            ));
        }
        if tree_open > 0 {
            text.push_str(&format!(
                " ⚠ {tree_open} CVE(s) introduced in the tree, not fixed: t/T steps to them "
            ));
        }
        let style = Style::new().fg(Color::Black).bg(Color::Yellow);
        let width = (text.chars().count() as u16).min(area.width);
        let area = Rect { width, ..area };
        frame.render_widget(ratatui::widgets::Clear, area);
        frame.render_widget(Paragraph::new(Line::from(Span::styled(text, style))), area);
    }

    /// The record lines shown above the diff for the selected commit.
    fn detail_lines(&self) -> Vec<Line<'static>> {
        let Some(r) = self.current() else {
            return vec![Line::from("(no commit)")];
        };
        let mut out = Vec::new();
        let head = |k: &str, v: String| {
            Line::from(vec![
                Span::styled(format!("{k:>10}  "), Style::new().fg(Color::DarkGray)),
                Span::raw(v),
            ])
        };
        // First line: whether the change is in the tree, which decides what Space does.
        let (word, style, what) = if r.present() {
            (
                "INCLUDED",
                Style::new().fg(Color::Blue).add_modifier(Modifier::BOLD),
                "already in the tree; Space marks it for revert",
            )
        } else {
            (
                "NOT INCLUDED",
                Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD),
                "not in the tree; Space marks it to pick",
            )
        };
        out.push(Line::from(vec![
            Span::styled(
                format!("{:>10}  ", format!("{} tree", self.tree_cell(r))),
                Style::new().fg(Color::DarkGray),
            ),
            Span::styled(word, style),
            Span::styled(format!("  {what}"), Style::new().fg(Color::DarkGray)),
        ]));
        if let Some((tree, mainline)) = self.cat.carried_as(&r.sha) {
            out.push(head(
                "as",
                format!(
                    "{} {}  (same upstream commit {})",
                    crate::git::short(tree),
                    self.cat.subject_of(tree).unwrap_or_default(),
                    crate::git::short(mainline)
                ),
            ));
        }
        if let Some(i) = self.current_index() {
            let st = self.cat.state(i);
            let (name, meaning) = st.describe();
            out.push(Line::from(vec![
                Span::styled(
                    format!("{:>10}  ", "state"),
                    Style::new().fg(Color::DarkGray),
                ),
                Span::styled(
                    name.to_string(),
                    state_style(st).add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("  {meaning}"), Style::new().fg(Color::DarkGray)),
            ]));
            if self.cat.high_water() == Some(i) {
                let how = if self.cat.marker_is_manual() {
                    "set by hand (m clears)"
                } else {
                    "newest upstream commit the tree carries"
                };
                out.push(head(
                    "◆ mark",
                    format!(
                        "high-water mark, {how}; {} unprocessed below it (S backlog)",
                        self.cat.backlog().len()
                    ),
                ));
            }
        }
        for c in &r.cve_introduces {
            let verdict = match self.cat.cve_facts(c) {
                Some(f) if !f.fixed_present.is_empty() => {
                    let by = self.cat.rows[f.fixed_present[0]].short().to_string();
                    format!("fixed in the tree by {by}")
                }
                Some(f) if !f.fix_available.is_empty() => {
                    let live = self.cat.compiled_fixes(f);
                    let idle = f.fix_available.len() - live.len();
                    if live.is_empty() {
                        // Every fix touches only files this build does not compile, so the
                        // vulnerable code is not built here either: nothing to pick or revert.
                        format!(
                            "fix upstream {} touches no compiled file: not built here, nothing to do",
                            self.cat.rows[f.fix_available[0]].short()
                        )
                    } else {
                        let fixes: Vec<String> = live
                            .iter()
                            .take(3)
                            .map(|&j| {
                                format!(
                                    "{} [{}]",
                                    self.cat.rows[j].short(),
                                    self.cat.state(j).label()
                                )
                            })
                            .collect();
                        let mut v = format!("fix upstream: {}", fixes.join(", "));
                        if idle > 0 {
                            v.push_str(&format!(" (+{idle} not compiled)"));
                        }
                        v
                    }
                }
                _ => "no fix in range: revert to remove it".to_string(),
            };
            out.push(Line::from(vec![
                Span::styled(
                    format!("{:>10}  ", "INTRODUCES"),
                    Style::new().fg(Color::Magenta),
                ),
                Span::styled(
                    c.clone(),
                    Style::new().fg(Color::Magenta).add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!("  {verdict}")),
            ]));
        }
        if !r.cve_fixes.is_empty() {
            let mut v = r.cve_fixes.join(", ");
            if let Some(i) = self.current_index() {
                if self.cat.fix_is_moot(i) {
                    v.push_str("  (moot: the vulnerable commit is not in the tree)");
                }
            }
            out.push(head("fixes", v));
        }
        match r.relevant {
            Some(true) => out.push(head("build", "touches a compiled file".into())),
            Some(false) => out.push(Line::from(vec![
                Span::styled(
                    format!("{:>10}  ", "build"),
                    Style::new().fg(Color::DarkGray),
                ),
                Span::styled(
                    "NOT COMPILED: touches no file this build compiles",
                    Style::new().fg(Color::Yellow),
                ),
            ])),
            None => {}
        }
        if let Some(st) = self.stack.get(&r.sha) {
            let mut v = st.outcome.label().to_string();
            if let Some(code) = st.build_code {
                v.push_str(&format!(" (exit {code})"));
            }
            if st.source.is_some() {
                v.push_str(&format!("  as {}", crate::git::short(&st.commit)));
            }
            out.push(Line::from(vec![
                Span::styled(
                    format!("{:>10}  ", "integrate"),
                    Style::new().fg(Color::DarkGray),
                ),
                Span::styled(
                    v,
                    match st.outcome {
                        crate::integrate::Outcome::Built => Style::new().fg(Color::Green),
                        crate::integrate::Outcome::AlreadyPresent => Style::new(),
                        _ => Style::new()
                            .fg(Color::LightRed)
                            .add_modifier(Modifier::BOLD),
                    },
                ),
            ]));
            if !st.conflict_files.is_empty() {
                out.push(head("conflicts", st.conflict_files.join(", ")));
            }
            if let Some(e) = &st.verdict {
                push_verdict(&mut out, e);
            }
            if let Some((_, line)) = &st.applied {
                out.push(head("applied", line.clone()));
            }
            for (n, l) in st.diagnosis.iter().take(8).enumerate() {
                out.push(Line::from(vec![
                    Span::styled(
                        format!("{:>10}  ", if n == 0 { "why" } else { "" }),
                        Style::new().fg(Color::DarkGray),
                    ),
                    Span::styled(l.clone(), Style::new().fg(Color::Yellow)),
                ]));
            }
            if let Some(when) = &st.remembered {
                out.push(head(
                    "not built",
                    format!("{when}; S 'build breaks again' builds it again"),
                ));
            }
            for l in st.error_excerpt.lines().take(6) {
                out.push(Line::from(Span::styled(
                    format!("            {l}"),
                    Style::new().fg(Color::Red),
                )));
            }
            if let Some(log) = &st.log_path {
                out.push(head("stack log", format!("{log}  (v views it)")));
            }
            for (n, g) in st.suggestions.iter().take(5).enumerate() {
                out.push(head(if n == 0 { "related" } else { "" }, g.clone()));
            }
        }
        match (&r.record, r.side) {
            (None, Side::History) => {
                out.push(head("status", "in the tree (below the base)".into()))
            }
            // A sweep classifies picks only, so a commit in the tree (a revert candidate) never gets
            // a sweep verdict; its integrate line above is the result there is.
            (None, Side::Upstream) if self.stack.contains_key(&r.sha) => out.push(head(
                "status",
                "not swept: a sweep builds picks only; the integrate line above is its result"
                    .into(),
            )),
            (None, Side::Upstream) => out.push(head("status", "not swept".into())),
            (Some(rec), _) => {
                let mut s = rec.status.label().to_string();
                if let Some(code) = rec.build_code {
                    s.push_str(&format!(" (exit {code})"));
                }
                if rec.duration_secs > 0 {
                    s.push_str(&format!(", {}s", rec.duration_secs));
                }
                out.push(head("status", s));
                if !rec.conflict_files.is_empty() {
                    out.push(head("conflicts", rec.conflict_files.join(", ")));
                }
                if let Some(e) = &rec.verdict {
                    push_verdict(&mut out, e);
                }
                if !rec.upstream_shas.is_empty() {
                    let ups: Vec<String> = rec
                        .upstream_shas
                        .iter()
                        .map(|s| s.chars().take(12).collect())
                        .collect();
                    out.push(head("upstream", ups.join(", ")));
                }
                for l in rec.error_excerpt.lines().take(6) {
                    out.push(Line::from(Span::styled(
                        format!("            {l}"),
                        Style::new().fg(Color::Red),
                    )));
                }
                if let Some(log) = &rec.log_path {
                    out.push(head("log", format!("{log}  (v views it)")));
                }
            }
        }
        out
    }

    fn render_right(&mut self, frame: &mut Frame, area: Rect) {
        let detail = self.detail_lines();
        let detail_h = (detail.len() as u16 + 2).min(area.height / 2).max(3);
        let parts =
            Layout::vertical([Constraint::Length(detail_h), Constraint::Min(1)]).split(area);
        frame.render_widget(
            Paragraph::new(detail).block(
                Block::bordered()
                    .title(" record ")
                    .border_style(Style::new().fg(Color::DarkGray)),
            ),
            parts[0],
        );

        let inner_h = parts[1].height.saturating_sub(2) as usize;
        self.view_h = inner_h.max(1);
        let focused = self.focus == Focus::Diff;
        let border = if focused {
            Style::new().fg(Color::Cyan)
        } else {
            Style::new().fg(Color::DarkGray)
        };
        let showing_log = self.log_shown();
        let view = if let Some((_, d)) = &self.doc {
            Some(d)
        } else if showing_log {
            self.current()
                .and_then(|r| self.logs.get(&r.sha))
                .map(|(v, _)| v)
        } else {
            self.current().and_then(|r| self.views.get(&r.sha))
        };
        let (lines, total, max_w) = match view {
            Some(v) => (
                v.lines
                    .iter()
                    .skip(self.vscroll)
                    .take(inner_h)
                    .cloned()
                    .collect::<Vec<_>>(),
                v.lines.len(),
                v.max_width,
            ),
            None => (vec![Line::from("(loading the change…)")], 0, 0),
        };
        self.hscroll = self.hscroll.min(max_w);
        let title = match (&self.doc, self.current()) {
            (Some((t, _)), _) => format!(
                "{t} line {}/{} ",
                (self.vscroll + 1).min(total.max(1)),
                total
            ),
            (None, Some(r)) => format!(
                " {}{}  line {}/{} ",
                r.short(),
                if showing_log {
                    "  build log  (v patch)"
                } else if self.current_has_log() {
                    "  (v build log)"
                } else {
                    ""
                },
                (self.vscroll + 1).min(total.max(1)),
                total
            ),
            (None, None) => " no commit ".to_string(),
        };
        frame.render_widget(
            Paragraph::new(lines)
                .block(Block::bordered().title(title).border_style(border))
                .scroll((0, self.hscroll.min(u16::MAX as usize) as u16)),
            parts[1],
        );
    }

    /// The secure worker's one-line status file, trimmed; empty when absent.
    fn daemon_status(&self) -> String {
        crate::control::status(&self.cat.repo)
            .map(|s| s.line)
            .unwrap_or_default()
    }

    /// Style of the W key hint, a toggle: red when the worker reports a failure; while it builds,
    /// a slow pulse between half and full brightness (`pulse_level`), a passive sign of activity
    /// rather than a call to press the key; white when on (running idle or paused, or enabled and
    /// waiting to start); `DISABLED` when off; grey when it cannot run (no vulns checkout or build
    /// command).
    fn daemon_key_style(&self) -> Style {
        if self.bg_running().is_some() {
            let st = crate::control::status(&self.cat.repo);
            if status_is_error(&st.as_ref().map(|s| s.line.clone()).unwrap_or_default()) {
                return Style::new().fg(Color::Red);
            }
            if self.bg_paused || st.is_some_and(|s| s.idle || s.paused) {
                return Style::new().fg(Color::White);
            }
            return Style::new().fg(pulse_colour(pulse_level(now_ms())));
        }
        if self.vulns_dir.is_none() || self.build_cmd.is_none() {
            Style::new().fg(Color::DarkGray)
        } else if self.bg_enabled {
            Style::new().fg(Color::White)
        } else {
            Style::new().fg(pulse_colour(DISABLED))
        }
    }

    /// Whether a key hint is pulsing now: a job of the browser's own runs, or the worker builds
    /// (the event loop redraws on `PULSE_TICK` while one is).
    fn pulsing(&self) -> bool {
        self.job_running()
            || self.bg_running().is_some()
                && !self.bg_paused
                && crate::control::status(&self.cat.repo).is_some_and(|s| !s.idle && !s.paused)
    }

    /// The bottom bar's key hints, packed into at most two rows of `width`: the job view's keys
    /// first when a job is shown, then the pane's (`key_style` colours each). What does not fit
    /// is left to the help screen, which the last hint names.
    fn footer_lines(&self, width: usize) -> Vec<Line<'static>> {
        let filt = self.filter_label();
        let keys = match self.focus {
            Focus::List => LIST_KEYS,
            Focus::Diff => DIFF_KEYS,
        };
        let grey = Style::new().fg(Color::DarkGray);
        let white = Style::new().fg(Color::White);
        // The job view's own keys first, then the pane's, less those the job view takes.
        let hints = self.job_hints();
        let taken: Vec<&str> = hints.iter().map(|(k, _, _)| *k).collect();
        let mut items: Vec<(String, Style)> = hints
            .into_iter()
            .map(|(k, label, ok)| (format!(" {k} {label} "), if ok { white } else { grey }))
            .collect();
        if !items.is_empty() {
            items.push((" │ ".to_string(), grey));
        }
        items.extend(
            keys.iter()
                .filter(|(k, _, _)| !taken.contains(k))
                .map(|(k, short, _)| (format!(" {k} {short} "), self.key_style(k))),
        );
        let more = "  ? all keys";
        let mut rows: Vec<(usize, Vec<Span<'static>>)> = vec![(0, Vec::new())];
        if !filt.is_empty() {
            let f = format!(" [{filt}] ");
            rows[0].0 = f.chars().count();
            rows[0]
                .1
                .push(Span::styled(f, Style::new().fg(Color::Cyan)));
        }
        for (item, style) in items {
            let n = item.chars().count();
            let last = rows.len() == 2;
            let room = if last {
                width.saturating_sub(more.len())
            } else {
                width
            };
            if rows.last().unwrap().0 + n > room {
                if last {
                    rows[1].1.push(Span::styled(more.to_string(), white));
                    break;
                }
                rows.push((0, Vec::new()));
            }
            let row = rows.last_mut().unwrap();
            row.0 += n;
            row.1.push(Span::styled(item, style));
        }
        rows.into_iter()
            .map(|(_, spans)| Line::from(spans))
            .collect()
    }

    /// Rows the bottom bar needs at `width`: one for input and status, else the key hints.
    fn bar_height(&self, width: u16) -> u16 {
        if self.input.is_some() {
            1
        } else {
            // A message takes its own row above the key hints, which stay visible.
            u16::from(!self.status.is_empty()) + self.footer_lines(width as usize).len() as u16
        }
    }

    fn render_bar(&self, frame: &mut Frame, area: Rect) {
        if let Some(input) = &self.input {
            let (label, buf, hint) = match input {
                Input::Filter(b) => (
                    "/",
                    b,
                    "Enter filter, empty clears, Up/Down history, Esc cancel",
                ),
                Input::Date(b) => ("@", b, "date YYYY-MM-DD, Enter jump, Esc cancel"),
                Input::SweepCount(b, redo) => (
                    "sweep the next ",
                    b,
                    if *redo {
                        "oldest commits, verdicts redone, Enter start, Esc cancel"
                    } else {
                        "oldest unprocessed commits, Enter start, Esc cancel"
                    },
                ),
            };
            let style = Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD);
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    format!(" {label}{buf}_  ({hint})"),
                    style,
                ))),
                area,
            );
            return;
        }
        if !self.status.is_empty() {
            let style = if self.status_is_error {
                Style::new().fg(Color::Red)
            } else {
                Style::new().fg(Color::Yellow)
            };
            let mut lines = vec![Line::from(Span::styled(format!(" {}", self.status), style))];
            lines.extend(self.footer_lines(area.width as usize));
            frame.render_widget(Paragraph::new(lines), area);
            return;
        }
        let lines = self.footer_lines(area.width as usize);
        frame.render_widget(Paragraph::new(lines), area);
    }
}

/// The list keys: the key, its short label for the bottom bar, and its description for the help
/// screen (`?`).
/// The squish picker's title, naming the layer direction.
fn squish_title(rtl: bool) -> String {
    let dir = if rtl {
        "right to left: the FIRST branch wins"
    } else {
        "left to right: the LAST branch wins"
    };
    format!(
        " Squish which branches? {dir}  Space select, J/K move, d direction, Enter start, Esc \
         close "
    )
}

const LIST_KEYS: &[(&str, &str, &str)] = &[
    (
        "j/k",
        "move",
        "move; PgUp/PgDn, ^d/^u page; g/G top and bottom",
    ),
    ("l", "diff", "focus the patch pane (Enter, right arrow)"),
    (
        "v",
        "log",
        "the selected commit's build log in place of the patch",
    ),
    (
        "X",
        "resolve",
        "resolve the selected conflict on the resolve screen (a/b/m graft, trim) onto the base; \
         recorded, so later runs apply it",
    ),
    (
        "o",
        "report",
        "what the saved reports say about the selected commit, newest first",
    ),
    (
        "O",
        "reports",
        "every saved report, newest first; type to search inside them, Enter opens",
    ),
    ("b", "base", "back to the base"),
    ("f", "frontier", "where the sweep left off"),
    (
        "p",
        "last processed",
        "the newest upstream commit with a verdict",
    ),
    (
        "n/N",
        "left behind",
        "next / previous CVE fix or revert left behind",
    ),
    (
        "t/T",
        "open CVE",
        "step to the next / previous commit IN THE TREE that introduced a CVE the tree has not \
         fixed yet (pick its upstream fix, or revert it); the yellow bar counts them",
    ),
    (
        "w",
        "secure report",
        "the secure worker's report beside a list of its commits, to mark there; w closes",
    ),
    (
        "W",
        "secure worker",
        "start / stop the background secure worker (on at start with BKT_BG_CORES)",
    ),
    (
        "m",
        "high-water",
        "set the high-water mark (◆) here; again on the mark: back to the derived one",
    ),
    (
        "s",
        "status",
        "cycle the status filter: all, actionable, builds, conflict",
    ),
    (
        "c",
        "CVE view",
        "CVE rows that touch a compiled file; lit when a CVE asks for action",
    ),
    (
        "i",
        "settled",
        "hide settled rows (already applied, irrelevant)",
    ),
    ("R", "compiled", "hide rows that touch no compiled file"),
    ("F", "states", "state filter picker"),
    ("/", "text", "filter by sha or subject text"),
    ("@", "date", "jump to a date (YYYY-MM-DD)"),
    ("x", "clear", "clear every filter"),
    ("Tab", "upstream", "upstream branch picker"),
    (
        "h",
        "related",
        "at the list's left edge: CVEs, related commits, reports that mention it, files touched",
    ),
    (
        "space",
        "mark",
        "mark the recommended action: a commit NOT in the tree (○) to pick; in the tree (●) only \
         a CVE to revert; a marked commit keeps its mark (hold Space over a stretch)",
    ),
    ("r", "revert", "mark as a revert (in the tree: ●)"),
    ("u", "unmark", "unmark the selected commit"),
    ("U", "undo", "undo the last mark change (Space, r, u)"),
    (
        "B",
        "squish",
        "squish batches into toboggan/squish-preview without building, to build and boot \
         outside the tool (pick, order, direction)",
    ),
    (
        "P",
        "patches",
        "export the marks as one stacked series and branch",
    ),
    (
        "E",
        "each-alone",
        "export each mark as an independent patch",
    ),
    (
        "I",
        "integrate",
        "export the marks as a batch and integrate every batch onto the last result (build); \
         the base moves onto it",
    ),
    (
        "S",
        "sweep",
        "sweep in the background: CVE fixes, to cursor, unprocessed, marked, redo, next 10/100/N, \
         breaks; over a running sweep, the entry chosen replaces it and x stops it",
    ),
    (
        "J",
        "sweep view",
        "show or hide the background sweep (running or last ended) in the right pane",
    ),
    (
        "M",
        "merge",
        "merge the newest built result when it holds every batch; otherwise integrate strictly \
         first and merge once it builds (docs/verbs.md M1-M5)",
    ),
    (
        "V",
        "overview",
        "the state of the work: carried commits, toboggan/* branches waiting (merge M, retire D, \
         squish B), newest reports, free disk",
    ),
    ("?", "help", "this screen"),
    ("q", "quit", "quit (also ^c)"),
];

/// The patch / log pane keys, as `LIST_KEYS`.
const DIFF_KEYS: &[(&str, &str, &str)] = &[
    ("j/k", "scroll", "scroll a line"),
    ("^d/^u", "page", "half a page; PgUp/PgDn a page"),
    ("g/G", "ends", "top and bottom"),
    ("H/L", "sideways", "scroll sideways"),
    (
        "v",
        "log/patch",
        "switch between the build log and the patch",
    ),
    ("o", "report", "close the report"),
    (
        "h",
        "back",
        "back to the list, or to the O picker for a report opened there (Esc, left arrow)",
    ),
    ("q", "quit", "quit"),
];

/// One W-hint pulse, from half to full brightness and back.
pub const PULSE_PERIOD_MS: u64 = 2400;

/// Brightness of a toggle hint that is off (`W` with the worker disabled): below the pulse's low
/// tide (0.5), above the grey of an unavailable key (0.0).
pub const DISABLED: f64 = 0.25;

/// Milliseconds since the epoch, the pulse's clock.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Redraw interval while a key hint pulses.
const PULSE_TICK: Duration = Duration::from_millis(120);

/// The pulse's brightness at wall-clock `ms`: 0.5 to 1.0 on a cosine, where 0.0 is the grey of an
/// idle hint and 1.0 white.
pub fn pulse_level(ms: u64) -> f64 {
    let phase = (ms % PULSE_PERIOD_MS) as f64 / PULSE_PERIOD_MS as f64;
    0.75 + 0.25 * (2.0 * std::f64::consts::PI * phase).cos()
}

/// The hint colour at brightness `level`: grey (128) at 0.0, white (255) at 1.0.
pub fn pulse_colour(level: f64) -> Color {
    let v = (128.0 + 127.0 * level.clamp(0.0, 1.0)).round() as u8;
    Color::Rgb(v, v, v)
}

/// The colour of a state in the list.
///
/// Bold means one thing: an upstream fix is there to pick (the fix itself, or a commit in the tree
/// whose CVE an upstream commit fixes). Every other state is drawn at normal weight.
pub fn state_style(st: State) -> Style {
    match st {
        State::CveToRevert => Style::new().fg(Color::Magenta),
        State::CveOnTree => Style::new()
            .fg(Color::LightMagenta)
            .add_modifier(Modifier::BOLD),
        State::CveFix => Style::new()
            .fg(Color::LightCyan)
            .add_modifier(Modifier::BOLD),
        State::CvePatched => Style::new().fg(Color::Cyan),
        State::Green => Style::new().fg(Color::Green),
        State::Applies => Style::new().fg(Color::LightGreen),
        State::Conflict => Style::new().fg(Color::Red),
        State::Breaks => Style::new().fg(Color::LightRed),
        State::Unprocessed => Style::new(),
        State::OnTree => Style::new().fg(Color::Blue),
        State::Reverted => Style::new()
            .fg(Color::Blue)
            .add_modifier(Modifier::CROSSED_OUT),
        State::Irrelevant => Style::new().fg(Color::DarkGray),
        State::Error => Style::new().fg(Color::Yellow),
    }
}

/// Run the browser on the real terminal until the operator quits.
/// Browser settings from the command line.
pub struct Options {
    pub patch_dir: PathBuf,
    pub vulns_dir: Option<PathBuf>,
    pub build_cmd: Option<String>,
    pub build_dir: Option<PathBuf>,
    /// Compiled-set file, absolute; generated by a browser sweep when missing.
    pub compiled_set: Option<PathBuf>,
    /// A line shown in the status bar at start.
    pub note: Option<String>,
    /// `compiled_set` is the joined run's own file (none configured); it follows the run.
    pub compiled_in_run: bool,
    /// Cores for the background secure worker (BKT_BG_CORES); `None` leaves it off.
    pub bg_cores: Option<usize>,
    /// The ref the secure worker follows (see `secure::Config::follow`).
    pub follow: Option<String>,
    /// Open with the compiled filter on once a compiled set is loaded (BKT_START_FILTER).
    pub start_compiled: bool,
    /// The starting point the overview counts carried commits from (`App::origin`).
    pub origin: Option<String>,
}

pub fn run(cat: Catalog, run_label: String, opts: Options) -> Result<()> {
    let mut app = App::new(cat, run_label)?;
    app.patch_dir = opts.patch_dir;
    app.vulns_dir = opts.vulns_dir;
    app.build_cmd = opts.build_cmd;
    app.build_dir = opts.build_dir;
    app.compiled_set = opts.compiled_set;
    app.compiled_in_run = opts.compiled_in_run;
    app.bg_cores = opts.bg_cores;
    app.bg_follow = opts.follow;
    app.bg_enabled = opts.bg_cores.is_some();
    app.origin = opts.origin;
    if opts.start_compiled {
        app.start_compiled_filter();
    }
    app.load_chain();
    app.maybe_welcome();
    if let Some(note) = opts.note {
        app.say(note, false);
    }
    app.worker = Some(DiffWorker::start(app.cat.repo.clone()));
    let mut terminal = ratatui::try_init()?;
    let result = (|| -> Result<()> {
        loop {
            app.pump();
            app.ensure_view();
            terminal.draw(|f| app.render(f))?;
            if app.pending.is_some() {
                app.run_pending();
                continue;
            }
            let was_running = app.job_running();
            let running = app.tick();
            // A job that ended in this tick changed the screen (title, status); draw it now rather
            // than after the next key.
            if was_running && !running {
                continue;
            }
            let wait = if !app.inflight.is_empty() || running || app.background_busy() {
                POLL
            } else if app.pulsing() {
                // The W key hint pulses while the worker builds: redraw often enough for a smooth
                // pulse.
                PULSE_TICK
            } else if app.bg_running().is_some() {
                // The corner's daemon status still changes while the worker idles.
                Duration::from_secs(2)
            } else {
                Duration::from_secs(3600)
            };
            if !event::poll(wait)? {
                continue;
            }
            if let Event::Key(key) = event::read()? {
                if app.handle_key(key) == Outcome::Quit {
                    return Ok(());
                }
                app.follow_head();
            }
            if let Some(sha) = app.take_resolve_request() {
                // The editor needs the terminal: the screen is restored around it.
                ratatui::restore();
                let base = app.cat.base.clone();
                let done = crate::resolve::interactive(&app.cat.repo, &sha, &base);
                terminal = ratatui::try_init()?;
                match done {
                    Ok(f) => {
                        let msg = f.message(crate::git::short(&sha));
                        app.say(msg, false);
                    }
                    Err(e) => app.say(format!("resolve: {e:#}"), true),
                }
            }
        }
    })();
    app.release_background();
    ratatui::restore();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pulse_stays_between_half_and_full_brightness() {
        let levels: Vec<f64> = (0..PULSE_PERIOD_MS).step_by(10).map(pulse_level).collect();
        let lo = levels.iter().cloned().fold(f64::MAX, f64::min);
        let hi = levels.iter().cloned().fold(f64::MIN, f64::max);
        assert!(
            (lo - 0.5).abs() < 0.01 && (hi - 1.0).abs() < 1e-9,
            "{lo} {hi}"
        );
        assert_eq!(pulse_colour(1.0), Color::Rgb(255, 255, 255));
        assert_eq!(pulse_colour(0.5), Color::Rgb(192, 192, 192));
        // An off toggle sits below the pulse's low tide and above an unavailable key's grey.
        assert_eq!(pulse_colour(DISABLED), Color::Rgb(160, 160, 160));
    }

    #[test]
    fn bar_line_fills_in_proportion_and_pads_the_row() {
        let line = bar_line("abc", 10, 1, 2, Style::new());
        assert_eq!(line.spans.len(), 2);
        assert_eq!(line.spans[0].content, "abc  ");
        assert_eq!(line.spans[1].content, "     ");
        assert!(line.spans[0]
            .style
            .add_modifier
            .contains(Modifier::REVERSED));
        assert_eq!(line.spans[1].style.bg, Some(Color::DarkGray));
        let empty = bar_line("abc", 4, 0, 5, Style::new());
        assert_eq!(empty.spans[0].content, "");
        assert_eq!(empty.spans[1].content, "abc ");
        let full = bar_line("abcdef", 4, 9, 5, Style::new());
        assert_eq!(full.spans[0].content, "abcd");
    }

    #[test]
    fn style_diff_colours_patch_lines_only() {
        let v =
            style_diff("commit abc\n\n+not a patch line\ndiff --git a/x b/x\n+added\n-removed\n");
        assert_eq!(v.lines.len(), 6);
        assert_eq!(v.lines[2].spans[0].style, Style::new());
        assert_eq!(v.lines[4].spans[0].style, Style::new().fg(Color::Green));
        assert_eq!(v.lines[5].spans[0].style, Style::new().fg(Color::Red));
    }

    #[test]
    fn style_diff_replaces_control_characters() {
        let v = style_diff("a\u{1b}[31mb\tc");
        let text: String = v.lines[0]
            .spans
            .iter()
            .map(|s| s.content.as_ref())
            .collect();
        assert_eq!(text, "a\u{b7}[31mb    c");
    }
}

/// Whether a secure worker status line reports a failure.
fn status_is_error(status: &str) -> bool {
    let s = status.to_ascii_lowercase();
    s.contains("failed") || s.starts_with("error")
}

/// Short form of a secure worker status line for the corner of the list box.
pub fn short_status(status: &str) -> String {
    let s = status.trim();
    if s.is_empty() {
        return "starting".into();
    }
    if status_is_error(s) {
        return "error (w shows the report)".into();
    }
    if s.starts_with("surveying") {
        return "surveying".into();
    }
    if s.starts_with("waiting for disk") {
        return s.to_string();
    }
    if let Some(rest) = s.strip_prefix("first scan: ") {
        if let Some(n) = rest.strip_prefix("backlog ") {
            return format!("backlog {}", n.split_whitespace().next().unwrap_or(""));
        }
        return "baseline build".into();
    }
    if let Some(i) = s.find("batch ") {
        let k = s[i + 6..].split_whitespace().next().unwrap_or("");
        return format!("CVE batch {k}");
    }
    if s.contains("idle") {
        return "idle".into();
    }
    if s.starts_with("base moved") {
        return "base moved, restarting".into();
    }
    s.chars().take(40).collect()
}

/// The list tag for an examined conflict: `carried?`, `part k/n`, `superseded?`; none for a plain
/// conflict or an exact inclusion (the row's state already says those).
fn verdict_tag(e: &crate::verdict::Examination) -> Option<String> {
    use crate::verdict::{HunkState, Verdict};
    match e.verdict {
        Verdict::IncludedVerify => Some("carried?".into()),
        Verdict::SameOrigin => Some("carried".into()),
        Verdict::Partial => {
            let have = e.count(HunkState::Present) + e.count(HunkState::Moved);
            Some(format!("part {have}/{}", e.hunks.len()))
        }
        Verdict::Superseded => Some("superseded?".into()),
        Verdict::Applies | Verdict::Included | Verdict::Conflict => None,
    }
}

/// The record pane's lines for an examined conflict: the verdict and counts, then the siblings and
/// the hunks that are not plainly present, at most eight lines in all.
fn push_verdict(out: &mut Vec<Line<'static>>, e: &crate::verdict::Examination) {
    let detail = e.detail();
    let style = match e.verdict {
        crate::verdict::Verdict::Conflict => Style::new().fg(Color::LightRed),
        _ => Style::new().fg(Color::Yellow),
    };
    for (n, l) in detail.into_iter().take(8).enumerate() {
        let label = if n == 0 { "apply" } else { "" };
        out.push(Line::from(vec![
            Span::styled(format!("{label:>10}  "), Style::new().fg(Color::DarkGray)),
            Span::styled(l, style),
        ]));
    }
}
