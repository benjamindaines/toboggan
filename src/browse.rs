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
    /// How many of the oldest unprocessed commits to sweep.
    SweepCount(String),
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
    /// Outcomes of the last integrate run from the browser against the current base, by the catalog
    /// sha they concern (the original of an exported copy).
    stack: HashMap<String, crate::integrate::StackRecord>,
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
    /// `M` in the list asked to merge the chain; the next key answers y / n.
    confirm_finalize: bool,
    /// A sweep over every upstream commit waits for `y` after its warning.
    confirm_sweep: Option<SweepScope>,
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
    /// Free space on the disk holding the run directories, and when it was read.
    disk: Option<(Instant, String)>,
    /// The secure report shown by `w`: while set, the list shows only its commits
    /// (`Filter::only`) and the right pane shows the report with each commit's mark.
    secure_view: Option<crate::secure::Report>,
    /// The related popup's commits (`h` at the list's left edge), in picker order.
    related: Vec<crate::catalog::Related>,
    /// Whether any `toboggan/*` branch exists, and when that was read (`has_side_branches`).
    side_branches: std::cell::Cell<(Option<Instant>, Option<bool>)>,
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
}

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
}

impl Picker {
    fn refilter(&mut self) {
        let q = self.query.to_lowercase();
        self.filtered = (0..self.items.len())
            .filter(|&i| q.is_empty() || self.items[i].to_lowercase().contains(&q))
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
    child: std::process::Child,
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
    /// What a sweep covers, for `r` (run it again) once it has ended.
    scope: Option<SweepScope>,
    /// When the job started.
    started: Instant,
    /// When the child or its build last printed anything, with what was seen then (output length
    /// and the newest build-log line), so a silent job shows as such.
    heard: (Instant, usize, Option<String>),
    /// Whether the job finished with success (integrate: the stack builds).
    ok: bool,
    /// The merge commit, once a finished integrate's branch was merged (`M`).
    merged: Option<String>,
    /// A merge was asked for and waits for `y`.
    confirm_merge: bool,
    /// First line of the job's text output shown (j/k scroll it); `None` follows the end.
    scroll: Option<usize>,
    /// Rows the text output's box had at the last draw, for scrolling by pages and to its end.
    text_rows: std::cell::Cell<usize>,
}

impl Job {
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
    /// command, which a resume keeps as they are.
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
            SweepScope::Breaks => "build breaks again (rebuild each recorded break)",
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
            confirm_finalize: false,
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
            disk: None,
            secure_view: None,
            related: Vec::new(),
            side_branches: std::cell::Cell::new((None, None)),
        };
        app.search_history = app
            .history_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|t| {
                t.lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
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
            Input::SweepCount(text) => match text.trim().parse::<usize>() {
                Ok(n) if n > 0 => {
                    if let Err(e) = self.start_sweep(SweepScope::Next(n)) {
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
                Input::Filter(b) | Input::Date(b) | Input::SweepCount(b) => b,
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
        if self.confirm_finalize {
            self.confirm_finalize = false;
            if key.code == KeyCode::Char('y') {
                self.finalize();
            } else {
                self.say("merge of the integrated chain cancelled", false);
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
                for (sha, d) in self.secure_offer() {
                    self.marks.insert(sha, d);
                }
                self.after_mark_change();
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
        if let Some(scope) = self.confirm_sweep.take() {
            if key.code == KeyCode::Char('y') {
                if let Err(e) = self.start_sweep(scope) {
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
        if self.job.is_some() {
            return self.job_key(key);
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
        match self.focus {
            Focus::List => match key.code {
                KeyCode::Esc if self.secure_view.is_some() => self.close_doc(),
                KeyCode::Char('h') | KeyCode::Left => self.open_related_picker(),
                KeyCode::Char('q') | KeyCode::Esc => {
                    if self.bg_running().is_some() {
                        self.confirm_quit_bg = true;
                        self.say(
                            "the secure worker is running: y keeps it running in the background, n \
                             stops it, Esc stays",
                            false,
                        );
                        return Outcome::Continue;
                    }
                    return Outcome::Quit;
                }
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
                KeyCode::Char('j') | KeyCode::Down => self.step(1),
                KeyCode::Char('k') | KeyCode::Up => self.step(-1),
                KeyCode::Char('g') | KeyCode::Home => self.step(isize::MIN / 2),
                KeyCode::Char('G') | KeyCode::End => self.step(isize::MAX / 2),
                KeyCode::PageDown => self.step(self.list_h as isize),
                KeyCode::PageUp => self.step(-(self.list_h as isize)),
                KeyCode::Char('d') if ctrl => self.step(half),
                KeyCode::Char('u') if ctrl => self.step(-half),
                KeyCode::Tab => self.open_branch_picker(),
                KeyCode::Char('F') => self.open_state_picker(),
                KeyCode::Char('S') => self.open_sweep_picker(),
                KeyCode::Char('M') => {
                    let (msg, ok) = self.finalize_prompt();
                    self.confirm_finalize = ok;
                    self.say(msg, !ok);
                }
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
                KeyCode::Char('o') => self.toggle_report(),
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
                KeyCode::Char('x') => {
                    self.auto_compiled = false;
                    if self.secure_view.take().is_some() {
                        self.doc = None;
                    }
                    self.filter = Filter::default();
                    let keep = self.current_index();
                    self.refilter(keep);
                    self.center();
                }
                KeyCode::Char('/') => {
                    let text = self.filter.text.clone().unwrap_or_default();
                    self.input = Some(Input::Filter(text));
                }
                KeyCode::Char('@') => self.input = Some(Input::Date(String::new())),
                KeyCode::Char('?') => self.legend = true,
                KeyCode::Char(' ') => self.toggle_mark(None),
                KeyCode::Char('r') => self.toggle_mark(Some(Direction::Revert)),
                KeyCode::Char('U') => {
                    let n = self.marks.len();
                    self.marks.clear();
                    self.after_mark_change();
                    self.say(format!("cleared {n} mark(s)"), false);
                }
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
                KeyCode::Char('I') => {
                    if self.marks.is_empty() {
                        self.say("nothing marked: Space marks a pick, r a revert", true);
                    } else if self.build_cmd.is_none() {
                        self.say(
                            "no build command: set BKT_BUILD_CMD or pass --build-cmd",
                            true,
                        );
                    } else if !self.secure_offer().is_empty() {
                        let n = self.secure_offer().len();
                        self.confirm_secure_offer = true;
                        self.say(
                            format!(
                                "{n} CVE commit(s) the secure worker verified on this base are \
                                 not marked: y adds them, n integrates the marks alone, Esc cancels"
                            ),
                            false,
                        );
                    } else {
                        self.pending = Some(Pending::Integrate);
                        self.say(
                            format!("exporting {} commit(s) for integrate...", self.marks.len()),
                            false,
                        );
                    }
                }
                _ => {}
            },
            Focus::Diff => {
                let max_v = self.max_v();
                match key.code {
                    KeyCode::Char('q') => return Outcome::Quit,
                    // The secure report stays open beside the list it filters; `w` closes it.
                    KeyCode::Char('h') | KeyCode::Esc | KeyCode::Left => {
                        if self.secure_view.is_none() {
                            self.doc = None;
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

    /// Mark or unmark the selected commit. Without a forced direction (Space): a commit not in
    /// the tree is marked as a pick; a commit in the tree is marked as a revert only when its
    /// state asks for one (`State::CveToRevert`). Any other commit in the tree is left unmarked
    /// with a note naming `r`, so Space never turns a pick-minded pass into reverts of work the
    /// tree already carries. A key that forces a direction re-marks a commit marked the other way
    /// instead of unmarking it.
    fn toggle_mark(&mut self, force: Option<Direction>) {
        let Some(r) = self.current() else { return };
        let sha = r.sha.clone();
        let present = r.present();
        let idx = self.current_index();
        let asks_revert = idx.is_some_and(|i| self.cat.state(i) == State::CveToRevert);
        let dir = match force {
            Some(d) => d,
            None if !present => Direction::Pick,
            None if asks_revert => Direction::Revert,
            None => {
                if self.marks.remove(&sha).is_none() {
                    self.say(
                        "already IN THE TREE: Space does not revert it (r marks it for revert)",
                        true,
                    );
                    return;
                }
                self.after_mark_change();
                self.step(1);
                return;
            }
        };
        match self.marks.get(&sha) {
            Some(&d) if d == dir || force.is_none() => {
                self.marks.remove(&sha);
            }
            _ => {
                self.marks.insert(sha, dir);
                if idx.and_then(|i| self.cat.resolve_relevance(i)) == Some(false) {
                    self.say(
                        "marked, but it touches no file this build compiles (no effect on the device)",
                        true,
                    );
                } else if dir == Direction::Revert {
                    self.say("marked to REVERT: it is in the tree and comes out", false);
                }
            }
        }
        self.after_mark_change();
        self.step(1);
    }

    /// The marked commits.
    pub fn marks(&self) -> &HashMap<String, Direction> {
        &self.marks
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

    /// Export the marks as a stacked branch and start `integrate --stack` on it as a child process.
    /// `I`: export the marks (at most `config::batch()`, oldest first) as a side branch, then
    /// replay every pending `toboggan/*` branch, that one included, onto the checked-out branch with
    /// `squish --continue` and build it: conflicts and breakers are dropped and listed, and the
    /// result (`toboggan/squish-<stamp>`) reflects everything pending, not the marks alone.
    fn start_integrate(&mut self) -> Result<()> {
        let batch = crate::config::batch();
        let left_over = self.marks.len().saturating_sub(batch);
        let e = self.export_marks(false, Some(batch))?;
        let settled = self.record_export(&e, false);
        let Some(branch) = e.branch.clone() else {
            let conflicts: Vec<String> = e
                .steps
                .iter()
                .filter_map(|s| match &s.outcome {
                    export::Outcome::Conflict(files) => {
                        Some(format!("{} ({})", s.short, files.join(", ")))
                    }
                    _ => None,
                })
                .collect();
            if conflicts.is_empty() {
                self.say(
                    format!(
                        "nothing to integrate: all {settled} marked commit(s) are already on the base; \
                         recorded as on tree and unmarked"
                    ),
                    false,
                );
            } else {
                self.say(
                    format!(
                        "nothing to integrate: conflicts with the base: {}; recorded, Space unmarks",
                        conflicts.join("; ")
                    ),
                    true,
                );
            }
            return Ok(());
        };
        let _ = branch;
        self.start_squish_with(&[], true)?;
        if left_over > 0 {
            self.say(
                format!(
                    "integrating the oldest {batch} marks with everything pending ({left_over} \
                     still marked for the next batch; BKT_BATCH sets the size); Esc stops it"
                ),
                false,
            );
        }
        Ok(())
    }

    /// The upstream commits a sweep of `scope` covers, oldest first.
    fn sweep_set(&self, scope: SweepScope) -> Vec<String> {
        let upstream = 0..self.cat.base_index;
        let mut v: Vec<usize> = match scope {
            SweepScope::Backlog => self.cat.backlog(),
            SweepScope::Cves => upstream
                .filter(|&i| {
                    self.cat.rows[i].record.is_none() && self.cat.state(i) == State::CveFix
                })
                .collect(),
            SweepScope::Marked => upstream
                .filter(|&i| self.marks.get(&self.cat.rows[i].sha) == Some(&Direction::Pick))
                .collect(),
            SweepScope::ToCursor => {
                let from = self.current_index().unwrap_or(self.cat.base_index);
                upstream
                    .filter(|&i| i >= from && self.cat.state(i) == State::Unprocessed)
                    .collect()
            }
            SweepScope::Unprocessed => upstream
                .filter(|&i| self.cat.state(i) == State::Unprocessed)
                .collect(),
            SweepScope::Redo => upstream.collect(),
            // A stopped config change resumes over the list it was started with (kept in the run
            // directory): the joined run may hold only the part of it recorded so far.
            SweepScope::Reconfig if self.reconfig_list().is_some() => {
                let list = self.reconfig_list().unwrap_or_default();
                let at: HashMap<&str, usize> = self
                    .cat
                    .rows
                    .iter()
                    .enumerate()
                    .map(|(i, r)| (r.sha.as_str(), i))
                    .collect();
                let mut v: Vec<usize> = list
                    .iter()
                    .filter_map(|sha| at.get(sha.as_str()).copied())
                    .filter(|&i| i < self.cat.base_index)
                    .collect();
                v.sort_unstable();
                v
            }
            SweepScope::Reconfig => upstream
                .filter(|&i| self.cat.rows[i].record.is_some())
                .collect(),
            SweepScope::Breaks => upstream
                .filter(|&i| {
                    matches!(
                        self.cat.rows[i].status(),
                        Some(
                            crate::results::Status::BuildBreaks
                                | crate::results::Status::BuildTimeout
                        )
                    )
                })
                .collect(),
            SweepScope::Next(n) => {
                let mut v: Vec<usize> = upstream
                    .rev()
                    .filter(|&i| self.cat.state(i) == State::Unprocessed)
                    .take(n)
                    .collect();
                v.reverse();
                v
            }
            SweepScope::NextAsk => upstream
                .filter(|&i| self.cat.state(i) == State::Unprocessed)
                .collect(),
            // Picks only: a sweep classifies upstream commits; the reverts a branch carries are
            // left to `export --list` with the `toboggan pending` file.
            SweepScope::Pending => match &self.pending_picks {
                Some((_, picks)) => upstream
                    .filter(|&i| picks.contains(&self.cat.rows[i].sha))
                    .collect(),
                None => Vec::new(),
            },
        };
        v.reverse();
        v.into_iter()
            .map(|i| self.cat.rows[i].sha.clone())
            .collect()
    }

    /// The warning shown before a sweep of every upstream commit: how many builds, roughly how
    /// long at this run's recorded build times, and that the verdicts last only until the base
    /// moves (the next integrate and `K`).
    fn whole_sweep_warning(&self, scope: SweepScope) -> String {
        let set: HashSet<String> = self.sweep_set(scope).into_iter().collect();
        // Rows known to be in the tree or outside the compiled set cost no build.
        let builds = (0..self.cat.base_index)
            .filter(|&i| {
                let r = &self.cat.rows[i];
                set.contains(&r.sha) && !r.present() && !r.irrelevant()
            })
            .count();
        let timed: Vec<u64> = self
            .cat
            .rows
            .iter()
            .filter_map(|r| r.record.as_ref())
            .filter(|r| {
                matches!(
                    r.status,
                    crate::results::Status::Builds | crate::results::Status::BuildBreaks
                )
            })
            .map(|r| r.duration_secs)
            .collect();
        let avg = if timed.is_empty() {
            20
        } else {
            timed.iter().sum::<u64>() / timed.len() as u64
        };
        let secs = avg * builds as u64;
        format!(
            "{} commits, ~{builds} builds, roughly {} at {avg}s each. The verdicts hold only for \
             this base and are discarded at the next integrate + K; 'CVE fixes not swept yet' \
             covers what matters.  y sweeps anyway, any other key cancels",
            set.len(),
            short_duration(Duration::from_secs(secs))
        )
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

    /// Open the sweep picker: what to sweep, with counts.
    /// Opens on the backlog while it holds anything, else on the CVE fixes.
    fn open_sweep_picker(&mut self) {
        let at = if self.cat.backlog().is_empty() { 1 } else { 0 };
        self.open_sweep_picker_with(None, at);
    }

    /// The sweep picker with another title and a starting entry (used after `K`, which leaves every
    /// upstream commit unprocessed against the new base).
    fn open_sweep_picker_with(&mut self, title: Option<String>, cursor: usize) {
        if self.build_cmd.is_none() {
            self.say(
                "no build command: set BKT_BUILD_CMD or pass --build-cmd",
                true,
            );
            return;
        }
        let items = SweepScope::ALL
            .iter()
            .map(|&s| {
                let pending = s == SweepScope::Reconfig
                    && self
                        .sweep_run_dir()
                        .is_ok_and(|d| d.join(RECONFIG_MARKER).exists());
                let set = self.sweep_set(s);
                if s == SweepScope::Pending && !self.pending_ready() {
                    return format!("{:<44} {:>6}", s.describe(), "…");
                }
                let label = if pending {
                    let recorded: HashSet<&str> = self
                        .cat
                        .rows
                        .iter()
                        .filter(|r| r.record.is_some())
                        .map(|r| r.sha.as_str())
                        .collect();
                    let left = set
                        .iter()
                        .filter(|sha| !recorded.contains(sha.as_str()))
                        .count();
                    format!("config changed: RESUME the stopped sweep ({left} left of)")
                } else {
                    s.describe()
                };
                format!("{label:<44} {:>6}", set.len())
            })
            .collect::<Vec<_>>();
        self.picker = Some(Picker {
            kind: PickerKind::Sweep,
            filtered: (0..items.len()).collect(),
            checked: vec![false; items.len()],
            items,
            cursor,
            query: String::new(),
            title,
        });
    }

    /// Start `run` on the commits of `scope` as a child, into the run whose results the browser shows
    /// (a run named `default` when none is joined).
    pub fn start_sweep(&mut self, scope: SweepScope) -> Result<()> {
        if scope == SweepScope::Pending && !self.pending_ready() {
            self.say(
                "still reading the unmerged toboggan/* branch picks; the count shows when done",
                true,
            );
            return Ok(());
        }
        let set = self.sweep_set(scope);
        if set.is_empty() {
            self.say(format!("nothing to sweep: {}", scope.describe()), true);
            return Ok(());
        }
        self.yield_shared_tree()?;
        // A run holds verdicts for one base. When the joined run was made against another
        // base (the branch moved, or was reset), its verdicts do not hold here and the spine
        // would refuse to resume it; every scope but redo goes to the run for this base
        // instead, which is joined from now on. Nothing in the old run is touched.
        let stale = self
            .cat
            .rows
            .iter()
            .filter_map(|r| r.record.as_ref())
            .find(|rec| rec.base != self.cat.base)
            .map(|rec| rec.base.clone());
        let mut moved_to = None;
        if let (Some(old), true) = (&stale, scope != SweepScope::Redo) {
            let name = crate::merge::run_name_for(&self.cat.base);
            let results = crate::git::common_dir(&self.cat.repo)?
                .join("benos-kernel-tool")
                .join("runs")
                .join(&name)
                .join("results.jsonl");
            let keep = self.current().map(|r| r.sha.clone());
            let base = self.cat.base.clone();
            self.cat.set_base(&base, Some(&results))?;
            self.cat.load_history(crate::catalog::HISTORY_CHUNK)?;
            self.skipped = self.cat.skipped_notable();
            self.run_label = name.clone();
            let keep = keep.and_then(|sha| self.cat.rows.iter().position(|r| r.sha == sha));
            self.refilter(keep);
            self.follow_run_compiled();
            moved_to = Some(format!(
                "joined run was for base {}, now {}: sweeping into run {name}",
                crate::git::short(old),
                crate::git::short(&base)
            ));
        }
        let run_dir = self.sweep_run_dir()?;
        // The secure worker's first scan sweeps this run in the run's own work tree: two sweeps
        // there would reset each other's tree.
        let wt = crate::spine::shared_dir(&run_dir).join("worktree");
        if let Some(other) = crate::active::list(&self.cat.repo)
            .unwrap_or_default()
            .into_iter()
            .find(|a| a.worktree == wt && a.pid != std::process::id())
        {
            self.say(
                format!(
                    "the background worker (pid {}) is sweeping this run (first scan); its \
                     verdicts show as they land. W stops it",
                    other.pid
                ),
                true,
            );
            return Ok(());
        }
        if self.compiled_in_run {
            self.compiled_set = Some(run_dir.join("compiled.txt"));
        }
        // A config-change sweep leaves a marker until it finishes, so one that was stopped (or
        // whose browser was closed) resumes on the new configuration's build output instead of
        // removing it again and rebuilding the baseline.
        let marker = run_dir.join(RECONFIG_MARKER);
        let resuming = scope == SweepScope::Reconfig && marker.exists();
        if scope == SweepScope::Reconfig && !resuming {
            // Objects and `.cmd` files of the old configuration would otherwise be reused by an
            // incremental build and read back as the compiled set.
            let out = crate::spine::shared_dir(&run_dir).join("out");
            let _ = std::fs::remove_file(crate::spine::baseline_marker(&run_dir));
            if out.is_dir() {
                std::fs::remove_dir_all(&out)
                    .map_err(|e| anyhow::anyhow!("removing {}: {e}", out.display()))?;
            }
            let compiled = self
                .compiled_set
                .get_or_insert_with(|| run_dir.join("compiled.txt"))
                .clone();
            if compiled.exists() {
                std::fs::remove_file(&compiled)
                    .map_err(|e| anyhow::anyhow!("removing {}: {e}", compiled.display()))?;
            }
            self.cat.clear_compiled();
            self.refilter(self.current_index());
            std::fs::write(&marker, "")
                .map_err(|e| anyhow::anyhow!("writing {}: {e}", marker.display()))?;
        }
        std::fs::create_dir_all(run_dir.join("logs"))?;
        let list = run_dir.join("browser-candidates.txt");
        std::fs::write(&list, set.join("\n") + "\n")?;
        let mut cmd = Command::new(&self.exe);
        cmd.arg("run")
            .arg("--repo")
            .arg(&self.cat.repo)
            .args(["--base", &self.cat.base])
            .arg("--candidates")
            .arg(&list)
            .arg("--run-dir")
            .arg(&run_dir)
            .args(["--build-cmd", self.build_cmd.as_deref().unwrap_or("false")]);
        if let Some(d) = &self.build_dir {
            cmd.arg("--build-dir").arg(d);
        }
        // The child filters against the browser's compiled set and, when the file is missing or
        // empty, generates it from the run's build output (as `run --compiled-set`). With none
        // configured, the run directory's own `compiled.txt` is used once `<run-dir>/out` exists:
        // generation reads that directory, and a build that never writes it would otherwise fail
        // every sweep.
        if self.compiled_set.is_none() && crate::spine::shared_dir(&run_dir).join("out").is_dir() {
            self.compiled_set = Some(run_dir.join("compiled.txt"));
        }
        if let Some(compiled) = &self.compiled_set {
            cmd.arg("--compiled-set").arg(compiled);
        }
        // The run's own file is generated from the run's build output, which a build command
        // may not write; then the sweep goes on unfiltered rather than failing.
        if self.compiled_in_run {
            cmd.arg("--compiled-set-optional");
        }
        // Redo ignores every recorded verdict; for the breaks and pending scopes the candidate list
        // holds only the recorded breaks or the unmerged branch picks, so only those are built again.
        if matches!(
            scope,
            SweepScope::Redo | SweepScope::Breaks | SweepScope::Pending
        ) {
            cmd.arg("--redo");
        }
        // A warm build directory from an earlier pass makes the baseline build redundant. A config
        // change stopped before its compiled set was written was stopped in the baseline, whose
        // output is incomplete; the baseline runs again (incrementally) in that case.
        let baseline_done = !resuming
            || self
                .compiled_set
                .as_deref()
                .is_some_and(crate::candidates::compiled_set_present);
        if crate::spine::baseline_ok(&run_dir, &self.cat.base) && baseline_done {
            cmd.arg("--skip-baseline");
        }
        let (child, output, events) = spawn_child(cmd)?;
        let results = run_dir.join("results.jsonl");
        self.job = Some(Job {
            kind: JobKind::Sweep,
            child,
            label: format!("{} commit(s)", set.len()),
            tail: crate::progress::LogTail::new(&run_dir.join("logs"), 200).fresh_only(),
            output,
            events,
            status: None,
            stopping: false,
            results: Some(results),
            reloaded: (Instant::now(), 0),
            current: None,
            progress: None,
            marker: (scope == SweepScope::Reconfig).then(|| marker.clone()),
            stop_sent: None,
            scope: Some(scope),
            started: Instant::now(),
            heard: (Instant::now(), 0, None),
            ok: false,
            merged: None,
            confirm_merge: false,
            scroll: None,
            text_rows: std::cell::Cell::new(1),
        });
        self.say(
            match moved_to {
                _ if resuming => format!(
                    "resuming the config-change sweep ({} commit(s), recorded ones skipped); \
                     Esc stops it",
                    set.len()
                ),
                Some(why) => format!("{why}, {} commit(s); Esc stops", set.len()),
                None => format!("sweeping {} commit(s); Esc stops it", set.len()),
            },
            false,
        );
        Ok(())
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

    /// Re-read the sweep's results into the catalog, keeping the selection.
    fn reload_results(&mut self) {
        let Some(path) = self.job.as_ref().and_then(|j| j.results.clone()) else {
            return;
        };
        self.load_compiled_if_ready();
        if self.cat.reload_records(&path).is_ok() {
            self.skipped = self.cat.skipped_notable();
            let keep = self.current_index();
            self.refilter(keep);
        }
    }

    /// Advance the job: read new output, follow the sweep's progress into the list, and notice the
    /// child's exit. Returns whether the job is still running.
    pub fn tick(&mut self) -> bool {
        let Some(job) = self.job.as_mut() else {
            return false;
        };
        job.tail.poll();
        {
            let n = lock(&job.output).len();
            let last = job.tail.lines.back().cloned();
            if n != job.heard.1 || last != job.heard.2 {
                job.heard = (Instant::now(), n, last);
            }
        }
        if job.kind == JobKind::Sweep {
            // The commit in progress and the sweep's position (1-based), from the latest
            // `progress` event.
            if let Some((done, total, sha, _)) = job.progress_event() {
                if total > 0 {
                    job.progress = Some(((done + 1).min(total), total));
                }
                job.current = sha.map(|s| crate::git::short(&s).to_string());
            }
            // New verdicts mean new records in the results file.
            let n = lock(&job.events).len();
            if n != job.reloaded.1 && job.reloaded.0.elapsed() >= Duration::from_secs(1) {
                job.reloaded = (Instant::now(), n);
                self.reload_results();
            }
        }
        let Some(job) = self.job.as_mut() else {
            return false;
        };
        if job.status.is_some() {
            return false;
        }
        let Ok(Some(st)) = job.child.try_wait() else {
            return true;
        };
        job.status = Some(st);
        job.current = None;
        job.tail.poll();
        job.tail.record_count();
        // The reader threads may still be draining the pipes; give them a moment.
        thread::sleep(Duration::from_millis(50));
        let report: Vec<String> = lock(&job.output).clone();
        // The outcome as the child reported it; a child that died without reporting one failed.
        let (outcome, reason, summary) = job.finished_event().unwrap_or((
            crate::events::Outcome::Failed,
            None,
            format!("{} exited ({st}) without reporting an outcome", job.label),
        ));
        let reported_ok = st.success() && outcome == crate::events::Outcome::Ok;
        let label = job.label.clone();
        // The child's report outlives the job view (closed by Esc, replaced by the next job, or
        // cleared by K): it is kept as a file that `o` opens.
        let saved = match job.kind {
            JobKind::Squish { integrate: true } => {
                self.integrate_dir().ok().map(|d| d.join("report.txt"))
            }
            JobKind::Squish { integrate: false } => self.squish_report_path().ok(),
            JobKind::Sweep => job
                .results
                .as_deref()
                .and_then(Path::parent)
                .map(|d| d.join("sweep-report.txt")),
        };
        if let Some(path) = saved {
            let _ = std::fs::write(&path, report.join("\n") + "\n");
        }
        let Some(job) = self.job.as_mut() else {
            return false;
        };
        match job.kind {
            JobKind::Squish { integrate } => {
                if integrate {
                    self.load_stack();
                }
                let Some(job) = self.job.as_mut() else {
                    return false;
                };
                let verdict = summary.clone();
                let ok = reported_ok;
                job.ok = ok;
                if ok {
                    self.say(
                        format!(
                            "{verdict}  [{label}]  M merge it into your branch, K keep working on it, \
                             Esc leave it"
                        ),
                        false,
                    );
                } else {
                    self.say(
                        format!("{verdict}  [{label}]  (o shows the report)  Esc closes"),
                        true,
                    );
                }
            }
            JobKind::Sweep => {
                // A stopped sweep exits cleanly too; only a sweep that ran to its end has finished.
                let stopped = self.job.as_ref().is_some_and(|j| j.stopping)
                    || outcome == crate::events::Outcome::Stopped;
                if st.success() && !stopped {
                    if let Some(m) = self.job.as_ref().and_then(|j| j.marker.clone()) {
                        let _ = std::fs::remove_file(m);
                    }
                }
                self.reload_results();
                let last = summary.clone();
                // The spine refuses to resume a run made against another base; a redo proceeds.
                let base_moved = outcome == crate::events::Outcome::Refused
                    && reason.as_deref() == Some("base_moved");
                let msg = if stopped {
                    "sweep STOPPED; verdicts so far are kept.  r resumes it, Esc back to the list"
                        .to_string()
                } else if reported_ok {
                    format!("sweep finished ({label}); list updated  Esc closes")
                } else if base_moved {
                    "sweep refused: this run was made against another base. S, then redo, \
                     re-sweeps it against the current base  Esc closes"
                        .to_string()
                } else {
                    format!("sweep failed ({st}): {last}  r runs it again, Esc closes")
                };
                let is_error = !reported_ok && !stopped;
                self.say(msg, is_error);
            }
        }
        false
    }

    /// Whether a job is running.
    pub fn job_running(&self) -> bool {
        self.job.as_ref().is_some_and(|j| j.status.is_none())
    }

    /// The job child's printed lines so far.
    pub fn job_output(&self) -> Vec<String> {
        self.job
            .as_ref()
            .map(|j| lock(&j.output).clone())
            .unwrap_or_default()
    }

    /// The bottom-bar text (status or key help) as last set.
    pub fn status_text(&self) -> &str {
        &self.status
    }

    /// Keys while a job view is up: Esc / q stop a running job (SIGINT to the child, which forwards it
    /// to its build) or close a finished one.
    fn job_key(&mut self, key: KeyEvent) -> Outcome {
        let Some(job) = self.job.as_mut() else {
            return Outcome::Continue;
        };
        if matches!(job.kind, JobKind::Squish { .. }) && job.ok {
            let branch = job.label.clone();
            if job.confirm_merge {
                job.confirm_merge = false;
                if key.code == KeyCode::Char('y') {
                    self.merge_branch(&branch);
                } else {
                    self.say("merge cancelled; M merge, K keep working, Esc leave", false);
                }
                return Outcome::Continue;
            }
            match key.code {
                KeyCode::Char('M') if job.merged.is_none() => {
                    let msg = self.merge_prompt(&branch);
                    if let Some(job) = self.job.as_mut() {
                        job.confirm_merge = msg.1;
                    }
                    self.say(msg.0, !msg.1);
                    return Outcome::Continue;
                }
                KeyCode::Char('K') => {
                    let target = job.merged.clone().unwrap_or(branch);
                    self.keep_working(&target);
                    return Outcome::Continue;
                }
                _ => {}
            }
        }
        // `r` on an ended sweep starts it again over the same scope; recorded commits are skipped,
        // so a stopped sweep carries on where it stopped (a config change keeps its new output).
        if key.code == KeyCode::Char('r') && job.status.is_some() {
            if let Some(scope) = job.scope {
                self.job = None;
                if let Err(e) = self.start_sweep(scope) {
                    self.say(format!("could not resume the sweep: {e:#}"), true);
                }
                return Outcome::Continue;
            }
        }
        if matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) {
            if job.status.is_none() {
                // Every Esc sends the stop again: the child forwards each one to the build it is
                // running, and a step that ignored the first (a checkout) takes the next.
                unsafe {
                    libc::kill(job.child.id() as i32, libc::SIGINT);
                }
                let again = job.stopping;
                job.stopping = true;
                job.stop_sent = Some(Instant::now());
                self.say(
                    if again {
                        "stop sent again; the job ends after its current step"
                    } else {
                        "stopping: the job ends after its current step (Esc sends the stop again)"
                    },
                    false,
                );
            } else {
                self.job = None;
                self.status.clear();
            }
            return Outcome::Continue;
        }
        if job.scroll_key(&key) {
            return Outcome::Continue;
        }
        if job.status.is_some() {
            // A finished job's view stays until it is left on purpose (Esc, h, left arrow), so
            // its report can be read and scrolled. Other keys still reach the list beside it
            // (marking, unmarking, the next job) with the view kept open; a key that starts
            // another job replaces it.
            if matches!(key.code, KeyCode::Char('h') | KeyCode::Left) {
                self.job = None;
                self.status.clear();
                return Outcome::Continue;
            }
            let kept = self.job.take();
            let out = self.handle_key(key);
            if self.job.is_none() && self.pending.is_none() {
                self.job = kept;
            }
            return out;
        }
        self.say(
            "a job is running: j/k scroll its output, Esc stops it; the list is back when it ends",
            false,
        );
        Outcome::Continue
    }

    /// The base the job's branch was built on: the checked-out branch, which every squish child
    /// (the integrate flow's included) replays onto, as recorded in its run directory.
    fn tested_base(&self) -> String {
        match self.job.as_ref() {
            Some(j) if matches!(j.kind, JobKind::Squish { .. }) => {
                crate::squish::run_dir(&self.cat.repo, &j.label)
                    .ok()
                    .and_then(|d| std::fs::read_to_string(d.join("base")).ok())
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|| self.cat.base.clone())
            }
            _ => self.cat.base.clone(),
        }
    }

    /// The question asked before merging `branch`, and whether a merge can go ahead at all.
    fn merge_prompt(&self, branch: &str) -> (String, bool) {
        let repo = &self.cat.repo;
        match crate::merge::blocker(repo) {
            Ok(Some(why)) => return (format!("cannot merge: {why}"), false),
            Err(e) => return (format!("cannot merge: {e:#}"), false),
            Ok(None) => {}
        }
        let into = crate::merge::current_branch(repo).unwrap_or_default();
        let moved = crate::git::head(repo).is_ok_and(|h| h != self.tested_base());
        let warn = if moved {
            format!(" ({into} is not at the tested base, so the merged tree has not been built)")
        } else {
            String::new()
        };
        (
            format!("merge {branch} into {into} with git merge --no-ff{warn}? y / n"),
            true,
        )
    }

    /// Merge the integrated branch into the checked-out branch.
    fn merge_branch(&mut self, branch: &str) {
        let tested = self.tested_base();
        match crate::merge::merge(&self.cat.repo, branch, Some(&tested)) {
            Ok(m) => {
                if let Some(job) = self.job.as_mut() {
                    job.merged = Some(m.head.clone());
                }
                self.load_chain();
                self.say(
                    format!(
                        "merged {branch} into {} ({} commit(s), merge {}); nothing pushed, undo with \
                         git reset --hard ORIG_HEAD.  K keep working from it, Esc leave",
                        m.into,
                        m.commits,
                        crate::git::short(&m.head)
                    ),
                    false,
                );
            }
            Err(e) => self.say(format!("{e:#}"), true),
        }
    }

    /// Read the chain branch's state against the checked-out branch.
    pub fn load_chain(&mut self) {
        self.chain = crate::merge::chain_pending(&self.cat.repo).ok().flatten();
    }

    /// The question asked before merging the integrated chain, and whether a merge can go ahead.
    fn finalize_prompt(&mut self) -> (String, bool) {
        self.load_chain();
        let repo = &self.cat.repo;
        let Some((tip, n)) = self.chain.clone() else {
            return (
                format!(
                    "no integrated chain yet: {} is set by K after a green integrate",
                    crate::merge::CHAIN
                ),
                false,
            );
        };
        if n == 0 {
            let into = crate::merge::current_branch(repo).unwrap_or_else(|_| "HEAD".into());
            return (
                format!("{into} already holds every integrated commit"),
                false,
            );
        }
        match crate::merge::blocker(repo) {
            Ok(Some(why)) => return (format!("cannot merge: {why}"), false),
            Err(e) => return (format!("cannot merge: {e:#}"), false),
            Ok(None) => {}
        }
        let into = crate::merge::current_branch(repo).unwrap_or_default();
        // The merged tree is the built one only when HEAD is an ancestor of the chain tip.
        let built = crate::git::head(repo)
            .and_then(|h| crate::git::is_ancestor(repo, &h, &tip))
            .unwrap_or(false);
        let warn = if built {
            String::new()
        } else {
            format!(" ({into} has commits the chain was not built with, so the result is untested)")
        };
        (
            format!(
                "merge {} ({n} integrated commit(s), tip {}) into {into} with \
                 git merge --no-ff{warn}? y / n",
                crate::merge::CHAIN,
                crate::git::short(&tip)
            ),
            true,
        )
    }

    /// Merge the integrated chain into the checked-out branch.
    fn finalize(&mut self) {
        let chain = crate::merge::CHAIN;
        match crate::merge::merge(&self.cat.repo, chain, None) {
            Ok(m) => {
                self.load_chain();
                self.say(
                    format!(
                        "merged {chain} into {} ({} commit(s), merge {}); nothing pushed, \
                         undo with git reset --hard ORIG_HEAD",
                        m.into,
                        m.commits,
                        crate::git::short(&m.head)
                    ),
                    false,
                );
            }
            Err(e) => self.say(format!("{e:#}"), true),
        }
    }

    /// Move the base to `target` (the integrated branch, or the merge made from it) and carry on: the
    /// list is read again for the new base, and its verdicts go to a run of their own, since a verdict
    /// holds only for the base it was built on.
    fn keep_working(&mut self, target: &str) {
        let repo = self.cat.repo.clone();
        let was = self.current().map(|r| r.sha.clone());
        let mut step = || -> Result<(String, String)> {
            let sha = crate::git::resolve(&repo, target)?;
            // The chain branch follows the base, so every later batch stacks on this one and a
            // restart picks the chain up again.
            crate::merge::set_chain(&repo, &sha)?;
            let name = crate::merge::run_name_for(&sha);
            let run = crate::git::common_dir(&repo)?
                .join("benos-kernel-tool")
                .join("runs")
                .join(&name);
            self.cat.set_base(&sha, Some(&run.join("results.jsonl")))?;
            self.cat.load_history(crate::catalog::HISTORY_CHUNK)?;
            Ok((sha, name))
        };
        match step() {
            Ok((sha, name)) => {
                self.job = None;
                self.marks.clear();
                self.views.clear();
                self.run_label = name.clone();
                self.skipped = self.cat.skipped_notable();
                self.load_stack();
                self.load_chain();
                self.follow_run_compiled();
                // The cursor stays on the commit it was on: an upstream commit keeps its row (an
                // integrated one now shows as in the tree), so the place in the list is not lost.
                let keep = was
                    .and_then(|sha| self.cat.rows.iter().position(|r| r.sha == sha))
                    .unwrap_or(self.cat.base_index);
                self.refilter(Some(keep));
                let filt = self.filter_label();
                self.say(
                    format!(
                        "base is now {} ({target}); verdicts for it go to run {name}.  S sweeps{}",
                        crate::git::short(&sha),
                        if filt.is_empty() {
                            String::new()
                        } else {
                            format!("  filters kept [{filt}], x clears")
                        }
                    ),
                    false,
                );
                // Every verdict belonged to the old base: offer a re-sweep against the new one,
                // starting on "next 10".
                if self.build_cmd.is_some() {
                    let next10 = SweepScope::ALL
                        .iter()
                        .position(|&s| s == SweepScope::Next(10))
                        .unwrap_or(0);
                    self.open_sweep_picker_with(
                        Some(
                            " New base: sweep against it now?  (Enter start, Esc not now) "
                                .to_string(),
                        ),
                        next10,
                    );
                }
            }
            Err(e) => self.say(format!("could not move the base: {e:#}"), true),
        }
    }

    /// The short sha the running sweep is working on, if any.
    fn sweeping(&self) -> Option<&str> {
        self.job
            .as_ref()
            .filter(|j| j.status.is_none())
            .and_then(|j| j.current.as_deref())
    }

    /// The border colour of the job pane: cyan while running, yellow when silent, then green or
    /// red by the outcome.
    fn job_border(&self, job: &Job) -> Style {
        match job.status {
            None if job.heard.0.elapsed() >= QUIET_AFTER => Style::new().fg(Color::Yellow),
            None => Style::new().fg(Color::Cyan),
            Some(_) if self.status_is_error => Style::new().fg(Color::Red),
            Some(_) => Style::new().fg(Color::Green),
        }
    }

    fn render_job(&self, frame: &mut Frame, area: Rect) {
        let Some(job) = &self.job else { return };
        let output: Vec<String> = lock(&job.output).clone();
        // A squish or integrate child's overall position, from its latest `progress` event.
        let overall = job
            .progress_event()
            .map(|(k, n, _, label)| (k, n, label.unwrap_or_default()));
        let quiet = job.heard.0.elapsed();
        let state = match job.status {
            None if job.stopping => format!(
                "stopping {} (Esc sends the stop again)",
                short_duration(job.stop_sent.map_or(Duration::ZERO, |t| t.elapsed()))
            ),
            None if quiet >= QUIET_AFTER => format!(
                "running {}, NO OUTPUT for {} (Esc stops)",
                short_duration(job.started.elapsed()),
                short_duration(quiet)
            ),
            None => format!("running {}", short_duration(job.started.elapsed())),
            Some(_) if job.stopping => "STOPPED  (r resumes, Esc back)".to_string(),
            Some(_) if !self.status_is_error => "done".to_string(),
            Some(st) => format!("failed ({st})"),
        };
        let border = self.job_border(job);
        let log_lines = |rows: usize, width: usize| -> Vec<Line> {
            let skip = job.tail.lines.len().saturating_sub(rows);
            job.tail
                .lines
                .iter()
                .skip(skip)
                .map(|l| {
                    let style = if l.contains("error") {
                        Style::new().fg(Color::Red)
                    } else if l.contains("warning") {
                        Style::new().fg(Color::Yellow)
                    } else if crate::progress::kbuild_stage(l).is_some() {
                        Style::new().fg(Color::DarkGray)
                    } else {
                        Style::new()
                    };
                    Line::from(Span::styled(crate::text::clip(l, width), style))
                })
                .collect()
        };
        let text_lines = |lines: &[String], rows: usize, width: usize, color: bool| -> Vec<Line> {
            job.text_rows.set(rows);
            let end = lines.len().saturating_sub(rows);
            let skip = job.scroll.map_or(end, |s| s.min(end));
            lines
                .iter()
                .skip(skip)
                .map(|l| {
                    let style = if !color {
                        Style::new()
                    } else if l.contains("— builds") || l.contains("-> builds") {
                        Style::new().fg(Color::Green)
                    } else if l.contains("conflict") || l.contains("build-breaks") {
                        Style::new().fg(Color::Red)
                    } else if l.contains("irrelevant") || l.contains("already-applied") {
                        Style::new().fg(Color::DarkGray)
                    } else if l.contains("building") {
                        Style::new().fg(Color::Yellow)
                    } else {
                        Style::new()
                    };
                    Line::from(Span::styled(crate::text::clip(l, width), style))
                })
                .collect()
        };
        match job.kind {
            JobKind::Squish { integrate } => {
                // Once the job has ended its report is what is left to read: it takes most of the
                // pane, the build log keeps a few rows.
                let cap = if job.status.is_some() {
                    (area.height * 3 / 4).max(3)
                } else {
                    (area.height / 2).max(3)
                };
                let report_h = (output.len() as u16 + 2).clamp(3, cap);
                // Log box, overall bar, report box: the bar sits between the two boxes so the log
                // box's top border lines up with the list's.
                let rows3 = Layout::vertical([
                    Constraint::Min(3),
                    Constraint::Length(1),
                    Constraint::Length(report_h),
                ])
                .split(area);
                // Overall bar: commits settled out of those chosen, with the phase; before the
                // first progress event it reads as starting.
                let (k, n, phase) = overall.unwrap_or((0, 1, "starting".to_string()));
                let done = if job.status.is_some() && job.ok { n } else { k };
                let text = format!(" overall {done}/{n} commits settled  {phase}");
                let style = Style::new().fg(Color::Cyan);
                frame.render_widget(
                    Paragraph::new(bar_line(&text, area.width as usize, done, n, style)),
                    rows3[1],
                );
                let parts = [rows3[0], rows3[2]];
                let width = parts[0].width.saturating_sub(2) as usize;
                let rows = parts[0].height.saturating_sub(2) as usize;
                let what = if integrate {
                    "integrate"
                } else {
                    "squish into"
                };
                let title = format!(" {what} {}  {state}  {} ", job.label, job.tail.headline());
                frame.render_widget(
                    Paragraph::new(log_lines(rows, width))
                        .block(Block::bordered().title(title).border_style(border)),
                    parts[0],
                );
                let rows = report_h.saturating_sub(2) as usize;
                let report_title = match (job.status.is_some(), output.len() > rows) {
                    (true, true) => " report  (j/k scroll, Esc back) ",
                    (true, false) => " report  (Esc back) ",
                    _ => " report ",
                };
                frame.render_widget(
                    Paragraph::new(text_lines(&output, rows, width, false)).block(
                        Block::bordered()
                            .title(report_title)
                            .border_style(Style::new().fg(Color::DarkGray)),
                    ),
                    parts[1],
                );
            }
            JobKind::Sweep => {
                let log_h = 10.min(area.height / 3).max(3);
                let parts =
                    Layout::vertical([Constraint::Min(3), Constraint::Length(log_h)]).split(area);
                let width = parts[0].width.saturating_sub(2) as usize;
                let rows = parts[0].height.saturating_sub(2) as usize;
                let title = format!(" sweep {}  {state} ", job.label);
                frame.render_widget(
                    Paragraph::new(text_lines(&output, rows, width, true))
                        .block(Block::bordered().title(title).border_style(border)),
                    parts[0],
                );
                let rows = log_h.saturating_sub(2) as usize;
                // Until this sweep writes its first build log there is nothing to follow; the
                // candidate's log name (its short sha) titles the pane once there is.
                let (lines, title) = match job.tail.current() {
                    Some(p) => (
                        log_lines(rows, width),
                        format!(
                            " build {}  {} ",
                            p.file_stem()
                                .map(|s| s.to_string_lossy())
                                .unwrap_or_default(),
                            job.tail.headline()
                        ),
                    ),
                    None => (
                        vec![Line::from(Span::styled(
                            "waiting for this sweep's first build",
                            Style::new().fg(Color::DarkGray),
                        ))],
                        " build ".to_string(),
                    ),
                };
                frame.render_widget(
                    Paragraph::new(lines).block(
                        Block::bordered()
                            .title(title)
                            .border_style(Style::new().fg(Color::DarkGray)),
                    ),
                    parts[1],
                );
            }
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

    /// Make sure the selected commit's diff is held or requested: from the worker when one is attached,
    /// read on the spot otherwise (the path tests take).
    /// Open the newest saved report (the last integrate's, or the joined run's last sweep) in the
    /// right pane, or close the one shown (`o`).
    /// The newest integrate, squish or sweep report on disk.
    fn newest_report(&self) -> Option<PathBuf> {
        let mut found: Vec<PathBuf> = Vec::new();
        if let Ok(d) = self.integrate_dir() {
            found.push(d.join("report.txt"));
        }
        if let Ok(p) = self.squish_report_path() {
            found.push(p);
        }
        if let Some(d) = self.cat.results_path().and_then(Path::parent) {
            found.push(d.join("sweep-report.txt"));
        }
        found
            .into_iter()
            .filter_map(|p| Some((std::fs::metadata(&p).ok()?.modified().ok()?, p)))
            .max_by_key(|(t, _)| *t)
            .map(|(_, p)| p)
    }

    /// Whether the key hint `key` has nothing it can act on now (drawn grey in the bottom bar).
    /// Every other hint is drawn white: available is the default. Only a real precondition
    /// greys a key (no row, no marks, no report, no build command, no branch to act on); a key
    /// that merely has nothing new behind it stays white.
    fn key_unavailable(&self, key: &str) -> bool {
        let no_row = self.current().is_none();
        match key {
            "l" | "space" | "r" => no_row,
            "v" => !self.current_has_log() && !self.log_shown(),
            "o" => self.newest_report().is_none() && self.doc.is_none(),
            "f" => self.cat.frontier().is_none(),
            "p" => self.cat.last_processed().is_none(),
            "n/N" => self.skipped.is_empty(),
            "t/T" => self.cat.tree_cves_open().is_empty(),
            "h" => self
                .current_index()
                .is_none_or(|i| self.cat.related(i).is_empty()),
            "w" => {
                self.secure_view.is_none()
                    && !crate::secure::dir(&self.cat.repo)
                        .is_ok_and(|d| d.join("report.txt").exists())
            }
            "c" => !self.cat.has_cves() && !self.filter.cve_only,
            "R" => !self.cat.has_compiled(),
            "x" => self.filter_label().is_empty(),
            "P" | "E" | "U" => self.marks.is_empty(),
            "I" => {
                self.build_cmd.is_none()
                    || (self.marks.is_empty() && self.secure_offer().is_empty())
            }
            "S" => self.build_cmd.is_none(),
            "M" => !self.chain.as_ref().is_some_and(|(_, n)| *n > 0),
            "B" => !self.has_side_branches(),
            _ => false,
        }
    }

    /// Whether the job behind key hint `key` is running now (its hint pulses, as the secure
    /// worker's does).
    fn key_running(&self, key: &str) -> bool {
        let Some(job) = self.job.as_ref().filter(|j| j.status.is_none()) else {
            return false;
        };
        matches!(
            (key, job.kind),
            ("S", JobKind::Sweep)
                | ("I", JobKind::Squish { integrate: true })
                | ("B", JobKind::Squish { integrate: false })
        )
    }

    /// The colour of key hint `key` in the bottom bar: a pulse while its job runs, the toggle
    /// colours for `W`, grey when unavailable, else white.
    fn key_style(&self, key: &str) -> Style {
        if key == "W" {
            return self.daemon_key_style();
        }
        if self.key_running(key) {
            return Style::new().fg(pulse_colour(pulse_level(now_ms())));
        }
        if self.key_unavailable(key) {
            Style::new().fg(Color::DarkGray)
        } else {
            Style::new().fg(Color::White)
        }
    }

    /// Whether any `toboggan/*` branch exists (what `B` squishes). Read from git at most every
    /// few seconds, since the bottom bar is drawn several times a second while something pulses.
    fn has_side_branches(&self) -> bool {
        let (at, known) = self.side_branches.get();
        if let (Some(at), Some(known)) = (at, known) {
            if at.elapsed() < Duration::from_secs(3) {
                return known;
            }
        }
        let any = crate::git::for_each_ref(
            &self.cat.repo,
            "%(refname:short)",
            &[crate::gate::ns::full(crate::gate::ns::BRANCH_PREFIX).trim_end_matches('/')],
        )
        .is_ok_and(|refs| !refs.is_empty());
        self.side_branches.set((Some(Instant::now()), Some(any)));
        any
    }

    /// Key hints for the job view on the right, shown ahead of the list's: what the job view
    /// takes now. Each is `(key, label, available)`.
    fn job_hints(&self) -> Vec<(&'static str, &'static str, bool)> {
        let Some(job) = &self.job else {
            return Vec::new();
        };
        if job.status.is_none() {
            return vec![("Esc", "stop", true), ("j/k", "scroll", true)];
        }
        let mut v = Vec::new();
        if matches!(job.kind, JobKind::Squish { .. }) && job.ok {
            v.push(("M", "merge it", job.merged.is_none()));
            v.push(("K", "keep working", true));
        }
        if job.kind == JobKind::Sweep && job.scope.is_some() {
            v.push(("r", "resume", job.stopping));
        }
        v.push(("j/k", "scroll", true));
        v.push(("Esc", "back", true));
        v
    }

    fn toggle_report(&mut self) {
        if self.secure_view.is_some() || self.doc.is_some() {
            self.close_doc();
            return;
        }
        let Some(path) = self.newest_report() else {
            self.say(
                "no report yet: one is kept after each integrate (I) and sweep (S)",
                false,
            );
            return;
        };
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let (view, _) = style_log(&text);
        self.doc = Some((format!(" report  {}  (o closes) ", path.display()), view));
        self.vscroll = 0;
        self.hscroll = 0;
        self.focus = Focus::Diff;
    }

    /// Where the output of the last squish started from the browser is kept (for `o`).
    fn squish_report_path(&self) -> Result<PathBuf> {
        Ok(crate::git::common_dir(&self.cat.repo)?
            .join("benos-kernel-tool")
            .join("squish")
            .join("browser-report.txt"))
    }

    /// Open the squish picker (`B`): every `toboggan/*` branch with the commits it carries that the
    /// checked-out branch does not hold; those with any are selected.
    fn open_squish_picker(&mut self) {
        let repo = &self.cat.repo;
        let scan = crate::git::head(repo)
            .and_then(|head| crate::pending::scan(repo, &head, &[]).map(|p| (head, p)));
        let (_, p) = match scan {
            Ok(x) => x,
            Err(e) => {
                self.say(
                    format!("could not read the toboggan/* branches: {e:#}"),
                    true,
                );
                return;
            }
        };
        let branches = p.branches;
        if branches.is_empty() {
            self.say("no toboggan/* branches to squish", true);
            return;
        }
        let width = branches.iter().map(|(b, _)| b.len()).max().unwrap_or(0);
        self.squish_names = branches.iter().map(|(b, _)| b.clone()).collect();
        let items = branches
            .iter()
            .map(|(b, n)| format!("{b:<width$}  {n:>4} unmerged"))
            .collect::<Vec<_>>();
        let checked = branches.iter().map(|(_, n)| *n > 0).collect();
        self.picker = Some(Picker {
            kind: PickerKind::Squish,
            filtered: (0..items.len()).collect(),
            items,
            checked,
            cursor: 0,
            query: String::new(),
            title: Some(squish_title(self.squish_rtl)),
        });
    }

    /// Run `toboggan squish` on `branches` (layer order) as a child, into a new branch
    /// `toboggan/squish-<stamp>` on the checked-out branch, built once with the browser's build
    /// command when it has one.
    fn start_squish(&mut self, branches: &[String]) -> Result<()> {
        self.start_squish_with(branches, false)
    }

    /// Squish `branches` (none: every pending `toboggan/*` branch) onto the checked-out branch;
    /// `keep_going` drops conflicts and breakers instead of halting (`squish --continue`).
    fn start_squish_with(&mut self, branches: &[String], keep_going: bool) -> Result<()> {
        let stamp = crate::export::stamped_dir(Path::new(""));
        let into = crate::gate::ns::branch(&format!("squish-{}", stamp.display()));
        let dir = crate::squish::run_dir(&self.cat.repo, &into)?;
        let logs = dir.join("logs");
        std::fs::create_dir_all(&logs)?;
        let mut cmd = Command::new(&self.exe);
        cmd.arg("squish")
            .arg("--repo")
            .arg(&self.cat.repo)
            .args(["--into", &into, "--base", "HEAD"])
            .args(branches);
        if self.squish_rtl {
            cmd.arg("--right-to-left");
        }
        if keep_going {
            // The integrate flow (`I`): drop and continue, and leave per-commit records where the
            // list reads an integrate's outcomes.
            cmd.arg("--continue");
            let records = self.integrate_dir()?;
            std::fs::create_dir_all(&records)?;
            let _ = std::fs::remove_file(crate::integrate::records_path(&records));
            cmd.arg("--records").arg(records);
        }
        match &self.build_cmd {
            Some(b) => {
                cmd.args(["--build-cmd", b]);
            }
            None => {
                cmd.arg("--no-build");
            }
        }
        if let Some(d) = &self.build_dir {
            cmd.arg("--build-dir").arg(d);
        }
        let (child, output, events) = spawn_child(cmd)?;
        self.job = Some(Job {
            kind: JobKind::Squish {
                integrate: keep_going,
            },
            child,
            label: into.clone(),
            tail: crate::progress::LogTail::new(&logs, 200),
            output,
            events,
            status: None,
            stopping: false,
            results: None,
            reloaded: (Instant::now(), 0),
            current: None,
            progress: None,
            marker: None,
            stop_sent: None,
            scope: None,
            started: Instant::now(),
            heard: (Instant::now(), 0, None),
            ok: false,
            merged: None,
            confirm_merge: false,
            scroll: None,
            text_rows: std::cell::Cell::new(1),
        });
        self.say(
            format!(
                "squish of {} branch(es) into {into}; Esc stops it",
                branches.len()
            ),
            false,
        );
        Ok(())
    }

    /// The run directory of integrate passes started from the browser.
    fn integrate_dir(&self) -> Result<PathBuf> {
        Ok(crate::git::common_dir(&self.cat.repo)?
            .join("benos-kernel-tool")
            .join("integrate")
            .join("browser"))
    }

    /// Read the last browser integrate's per-commit outcomes, keeping those made against the
    /// current base.
    /// The last integrate's outcome for `sha`, when it is shown in the list.
    pub fn stack_outcome(&self, sha: &str) -> Option<crate::integrate::Outcome> {
        self.stack.get(sha).map(|r| r.outcome)
    }

    pub fn load_stack(&mut self) {
        self.stack.clear();
        self.logs.clear();
        let Ok(dir) = self.integrate_dir() else {
            return;
        };
        // The last integrate's outcomes hold for its base and for a base built on top of it (after
        // `K`, the integrated branch or its merge), so the reports on dropped conflicts and breaks
        // stay readable once work goes on. An integrate against an unrelated base is left out.
        let mut related: HashMap<String, bool> = HashMap::new();
        for r in crate::integrate::load_records(&dir) {
            let ok = *related.entry(r.base.clone()).or_insert_with(|| {
                r.base == self.cat.base
                    || crate::git::is_ancestor(&self.cat.repo, &r.base, &self.cat.base)
                        .unwrap_or(false)
            });
            if ok {
                let key = r.source.clone().unwrap_or_else(|| r.commit.clone());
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

    /// `h` at the list's left edge: the commits related to the selected one through its CVEs
    /// (upstream fixes, fixes in the tree, introducing commits), to go to (Enter) or mark
    /// (Space).
    fn open_related_picker(&mut self) {
        let Some(i) = self.current_index() else {
            return;
        };
        let related = self.cat.related(i);
        if related.is_empty() {
            let why = if !self.cat.has_cves() {
                "no CVE index loaded"
            } else {
                "it fixes or introduces no CVE the index names"
            };
            self.say(format!("nothing related: {why}"), false);
            return;
        }
        let n = related.len();
        let title = format!(
            " Related to {}  (Enter go to, Space mark, Esc close) ",
            self.cat.rows[i].short()
        );
        self.related = related;
        self.picker = Some(Picker {
            kind: PickerKind::Related,
            items: vec![String::new(); n],
            checked: vec![false; n],
            filtered: (0..n).collect(),
            cursor: 0,
            query: String::new(),
            title: Some(title),
        });
    }

    /// One related-popup line: mark, in-tree glyph, sha, state, how it relates, subject.
    fn related_line(&self, r: &crate::catalog::Related) -> Line<'static> {
        let mark = match self.marks.get(&r.sha) {
            Some(Direction::Pick) => "+",
            Some(Direction::Revert) => "-",
            None => " ",
        };
        match r.idx {
            Some(i) => {
                let row = &self.cat.rows[i];
                let st = self.cat.state(i);
                Line::from(vec![
                    Span::raw(format!("{mark} {} ", tree_glyph(row.present()))),
                    Span::styled(
                        format!("{}  {:<8} ", row.short(), st.label()),
                        state_style(st),
                    ),
                    Span::styled(format!("{:<34}", r.why), Style::new().fg(Color::Cyan)),
                    Span::raw(row.subject.clone()),
                ])
            }
            None => Line::from(vec![
                Span::raw(format!("{mark} {} ", tree_glyph(true))),
                Span::raw(format!("{}  {:<8} ", crate::git::short(&r.sha), "tree")),
                Span::styled(format!("{:<34}", r.why), Style::new().fg(Color::Cyan)),
                Span::styled(
                    "(deeper in history than read so far)",
                    Style::new().fg(Color::DarkGray),
                ),
            ]),
        }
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

    /// Whether a background read (relevance, survey) is still running.
    pub fn background_busy(&self) -> bool {
        self.relevance_scan.is_some()
            || self.survey_scan.is_some()
            || self.pending_scan.is_some()
            || self.tree_seek.is_some()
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

    /// Send `command` (`pause`, `resume`, `stop`) to the background worker over its control
    /// socket (`control.rs`). A worker that does not answer is not running.
    fn control_bg(&self, command: &str) {
        let _ = crate::control::send(&self.cat.repo, command);
    }

    /// Keep the background secure worker in step with the browser: pause it while a job of the
    /// browser's own runs and resume it after, stop one left running for another base, and start
    /// one for this base when idle (once per base, when enabled with BKT_BG_CORES or `W`).
    fn pump_background(&mut self) {
        if let Some(c) = self.bg_child.as_mut() {
            if !matches!(c.try_wait(), Ok(None)) {
                self.bg_child = None;
            }
        }
        let foreground = self.job.as_ref().is_some_and(|j| j.status.is_none());
        let sweeping = self
            .job
            .as_ref()
            .is_some_and(|j| j.status.is_none() && j.kind == JobKind::Sweep);
        if let Some(st) = crate::control::status(&self.cat.repo) {
            let base = st.base.clone();
            if !self.bg_base_ok(&base) {
                // Its stack was for another base: stopped; one for this base starts next.
                self.control_bg("stop");
                self.bg_paused = false;
                return;
            }
            if sweeping && st.in_shared_tree {
                // A foreground sweep shares the worker's work tree and build output. A paused
                // worker would resume onto a tree the sweep reset under it and record a verdict
                // for the wrong tree, so it is stopped instead; its sweep resumes where it
                // stopped. One the browser started comes back after the sweep (bg_for cleared).
                self.control_bg("stop");
                self.bg_paused = false;
                self.bg_for = None;
                if !self.bg_enabled {
                    self.say(
                        "secure worker stopped: it shares the sweep's work tree (W starts it again)",
                        false,
                    );
                }
                return;
            }
            self.bg_for = Some(self.cat.base.clone());
            if foreground && !self.bg_paused {
                self.control_bg("pause");
                self.bg_paused = true;
            } else if !foreground && self.bg_paused {
                self.control_bg("resume");
                self.bg_paused = false;
            }
            return;
        }
        self.bg_paused = false;
        if !self.bg_enabled || foreground || self.bg_for.as_deref() == Some(self.cat.base.as_str())
        {
            return;
        }
        let (Some(vulns), Some(cmd)) = (self.vulns_dir.clone(), self.build_cmd.clone()) else {
            return;
        };
        self.bg_for = Some(self.cat.base.clone());
        let mut args = vec![
            "--repo".to_string(),
            self.cat.repo.to_string_lossy().into_owned(),
        ];
        args.extend(crate::cli::secure_args(
            &self.cat.base,
            &self.cat.upstream,
            &vulns,
            self.compiled_set.as_deref(),
            &cmd,
            self.build_dir.as_deref(),
            self.bg_cores,
            self.bg_follow.as_deref(),
        ));
        match crate::secure::spawn_detached(&self.exe, &self.cat.repo, &args) {
            Ok((child, _)) => self.bg_child = Some(child),
            Err(e) => self.say(format!("secure worker did not start: {e:#}"), true),
        }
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

    /// Close the report shown in the right pane; closing the secure report also lifts its list
    /// filter.
    fn close_doc(&mut self) {
        self.doc = None;
        self.vscroll = 0;
        self.focus = Focus::List;
        if self.secure_view.take().is_some() {
            self.filter.only = None;
            let keep = self.current_index();
            self.refilter(keep);
            self.center();
        }
    }

    /// Redraw what shows the marks outside the list: the secure report's mark column.
    fn after_mark_change(&mut self) {
        let Some(r) = &self.secure_view else { return };
        let shas = r.shas();
        let marked = shas.iter().filter(|s| self.marks.contains_key(*s)).count();
        let body = r.text_with(|e| {
            match self.marks.get(&e.sha) {
                Some(Direction::Pick) => "[+]",
                Some(Direction::Revert) => "[-]",
                None => "[ ]",
            }
            .to_string()
        });
        let text = format!(
            "marked {marked} of {} commit(s): [+] pick, [-] revert, [ ] not marked\n{body}",
            shas.len()
        );
        let (view, _) = style_log(&text);
        self.doc = Some((" secure report  (w closes) ".to_string(), view));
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
        if self.job.is_some() {
            self.render_job(frame, cols[1]);
        } else {
            self.render_right(frame, cols[1]);
        }
        // On the top border of the right column, right-aligned, in that border's colour like a
        // block title. While a job is shown its pane's title runs long (the build headline), so
        // the note moves to the column's bottom border, which belongs to a gray pane there.
        let corner = self.corner_text();
        let c = cols[1];
        let style = Style::new().fg(Color::DarkGray);
        let top = if self.job.is_some() {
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
            (PickerKind::Sweep, KeyCode::Enter) => {
                let scope = SweepScope::ALL[p.cursor.min(SweepScope::ALL.len() - 1)];
                self.picker = None;
                if scope == SweepScope::NextAsk {
                    self.input = Some(Input::SweepCount(String::new()));
                } else if matches!(scope, SweepScope::Unprocessed | SweepScope::Redo) {
                    let msg = self.whole_sweep_warning(scope);
                    self.confirm_sweep = Some(scope);
                    self.say(msg, true);
                } else if let Err(e) = self.start_sweep(scope) {
                    self.say(format!("sweep failed to start: {e:#}"), true);
                }
            }
            (PickerKind::Related, KeyCode::Char('j')) => p.cursor = (p.cursor + 1).min(last),
            (PickerKind::Related, KeyCode::Char('k')) => p.cursor = p.cursor.saturating_sub(1),
            (PickerKind::Related, KeyCode::Char('h') | KeyCode::Left) => self.picker = None,
            (PickerKind::Related, KeyCode::Enter | KeyCode::Char(' ')) => {
                let Some(r) = self.related.get(p.cursor).cloned() else {
                    return Outcome::Continue;
                };
                let msg = format!("{} {}", r.why, crate::git::short(&r.sha));
                if key.code == KeyCode::Enter {
                    self.picker = None;
                    self.go_to_sha(r.sha, msg);
                } else if let Some(i) = r.idx {
                    // Space marks the related commit in place: the list follows it so the mark
                    // lands on that row, and the popup stays open for the next one.
                    self.land_on(i, msg);
                    self.toggle_mark(None);
                } else {
                    self.say("not read yet: Enter goes to it, then Space marks it", false);
                }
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
            PickerKind::Branch => (area.height * 3 / 5).clamp(8.min(area.height), area.height),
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
                PickerKind::Sweep => ListItem::new(p.items[i].clone()),
                PickerKind::Related => match self.related.get(i) {
                    Some(r) => ListItem::new(self.related_line(r)),
                    None => ListItem::new(""),
                },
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
            PickerKind::Squish => p.title.clone().unwrap_or_else(|| squish_title(false)),
            PickerKind::Related => p.title.clone().unwrap_or_default(),
            PickerKind::Sweep => p
                .title
                .clone()
                .unwrap_or_else(|| " Sweep which commits?  (Enter start, Esc close) ".to_string()),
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
        keys.push(heading("After an integrate"));
        keys.push(Line::from(
            " M merge the stack, K keep working on it (new base), Esc leave it",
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
            "Tree column: ● in the tree (INCLUDED), ○ not in the tree",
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

    fn row_style(&self, idx: usize, r: &Row) -> Style {
        use crate::integrate::Outcome;
        let mut base = match self.stack.get(&r.sha).map(|s| s.outcome) {
            Some(Outcome::Built) => Style::new().fg(Color::Green),
            Some(Outcome::Breaks | Outcome::Conflict) => Style::new().fg(Color::LightRed),
            _ => state_style(self.cat.state(idx)),
        };
        if self.sweeping().is_some_and(|s| r.sha.starts_with(s)) {
            base = base
                .bg(Color::Yellow)
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD);
        }
        if idx == self.cat.base_index || Some(idx) == self.cat.high_water() {
            base.add_modifier(Modifier::UNDERLINED)
        } else {
            base
        }
    }

    fn render_list(&mut self, frame: &mut Frame, area: Rect) {
        self.list_h = area.height.saturating_sub(2).max(1) as usize;
        self.clamp_offset();
        let end = (self.offset + self.list_h).min(self.visible.len());
        let width = area.width.saturating_sub(2) as usize;
        let selected = self.visible.get(self.cursor).copied();
        // While a sweep runs, the cursor row shows its progress; otherwise the row is padded to
        // the full width so the highlight covers the whole row evenly.
        let bar = self
            .job
            .as_ref()
            .filter(|j| j.kind == JobKind::Sweep && j.status.is_none())
            .map(|j| j.progress.map_or((0, 1), |(i, n)| (i.saturating_sub(1), n)));
        // Rows on screen have their relevance settled before they are drawn, so a row's state does
        // not change when the cursor reaches it (history rows are not covered by the background
        // read of the upstream side).
        let shown: Vec<usize> = self.visible[self.offset..end].to_vec();
        self.cat.resolve_relevance_many(&shown);
        let hw = self.cat.high_water();
        let items: Vec<ListItem> = self.visible[self.offset..end]
            .iter()
            .map(|&i| {
                let r = &self.cat.rows[i];
                let status = self.cat.state(i).label();
                let mut tags = String::new();
                // A commit not in the tree that would introduce a CVE if picked.
                if r.introduces_cve() && !r.present() {
                    tags.push_str(" INTRO");
                }
                if r.is_revert() {
                    tags.push_str(" REVERT");
                }
                if self.cat.fix_is_moot(i) {
                    tags.push_str(" moot");
                }
                let base_mark = if i == self.cat.base_index {
                    "▶"
                } else if Some(i) == hw {
                    "◆"
                } else {
                    " "
                };
                use crate::integrate::Outcome;
                let stack = self.stack.get(&r.sha).map(|s| s.outcome);
                match stack {
                    Some(Outcome::Built) => tags.push_str(" stack ok"),
                    Some(Outcome::Breaks) => tags.push_str(" stack BREAKS"),
                    Some(Outcome::Conflict) => tags.push_str(" stack CONFLICT"),
                    _ => {}
                }
                // `!` flags a commit with an integrate report (a break or conflict) to read with
                // `v` and the record pane, where no mark is shown.
                let mark = match (self.marks.get(&r.sha), stack) {
                    (Some(Direction::Pick), _) => "+",
                    (Some(Direction::Revert), _) => "-",
                    (None, Some(Outcome::Breaks | Outcome::Conflict)) => "!",
                    (None, _) => " ",
                };
                // One column for the mark: a pick, revert or report mark replaces the base or
                // high-water glyph (the row's underline still tells those rows apart). The column
                // after it stays blank, so a glyph a terminal draws two cells wide does not cover
                // the first character of the sha.
                let mark = if mark == " " { base_mark } else { mark };
                // The tree column says whether the change is in the tree, whatever the state: a
                // swept upstream commit the tree also carries is filled in like history.
                let text = format!(
                    "{mark} {} {}  {}  {:<8} {}{}",
                    tree_glyph(r.present()),
                    r.short(),
                    format_date(r.when),
                    status,
                    r.subject,
                    if tags.is_empty() {
                        String::new()
                    } else {
                        format!("  [{}]", tags.trim())
                    }
                );
                let style = self.row_style(i, r);
                match bar {
                    Some((done, total)) if Some(i) == selected => {
                        ListItem::new(bar_line(&text, width, done, total, style))
                    }
                    _ if Some(i) == selected => {
                        ListItem::new(Line::from(Span::styled(format!("{text:<width$}"), style)))
                    }
                    _ => ListItem::new(Line::from(Span::styled(text, style))),
                }
            })
            .collect();
        let focused = self.focus == Focus::List;
        let border = if focused {
            Style::new().fg(Color::Cyan)
        } else {
            Style::new().fg(Color::DarkGray)
        };
        // `+` only when unread history could still add rows to this filter.
        let more = if self.cat.history_can_match(&self.filter) {
            "+"
        } else {
            ""
        };
        let filt = self.filter_label();
        // Which side of the base the cursor is on: upstream above it (not in the tree unless a row
        // says otherwise), the tree's own history below it.
        let side = match selected.map(|i| i.cmp(&self.cat.base_index)) {
            Some(std::cmp::Ordering::Less) => "▲ above ",
            Some(std::cmp::Ordering::Equal) => "▶ at ",
            Some(std::cmp::Ordering::Greater) => "▼ below ",
            None => "",
        };
        let title = format!(
            " {}{}  {}/{}{more}  {side}base {}  upstream {}{} ",
            self.run_label,
            if filt.is_empty() {
                String::new()
            } else {
                format!(" [{filt}]")
            },
            if self.visible.is_empty() {
                0
            } else {
                self.cursor + 1
            },
            self.visible.len(),
            crate::git::short(&self.cat.base),
            self.cat.upstream_name,
            if self.marks.is_empty() {
                String::new()
            } else {
                format!("  marked {}", self.marks.len())
            },
        ) + &match &self.chain {
            Some((_, n)) if *n > 0 => format!("chain +{n} unmerged (M) "),
            _ => String::new(),
        };
        let cursor_style = if bar.is_some() {
            Style::new()
        } else if focused {
            Style::new().add_modifier(Modifier::REVERSED)
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        };
        let mut state = ListState::default();
        if !self.visible.is_empty() {
            state.select(Some(self.cursor - self.offset));
        }
        let list = List::new(items)
            .block(Block::bordered().title(title).border_style(border))
            .highlight_style(cursor_style);
        frame.render_stateful_widget(list, area, &mut state);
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
                "already in the tree; r marks it for revert",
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
                format!("{:>10}  ", format!("{} tree", tree_glyph(r.present()))),
                Style::new().fg(Color::DarkGray),
            ),
            Span::styled(word, style),
            Span::styled(format!("  {what}"), Style::new().fg(Color::DarkGray)),
        ]));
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
                Input::SweepCount(b) => (
                    "sweep the next ",
                    b,
                    "oldest unprocessed commits, Enter start, Esc cancel",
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
        "o",
        "report",
        "the last integrate or sweep report, scrollable",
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
        "at the list's left edge: commits related through CVEs (upstream fix, introducer)",
    ),
    (
        "space",
        "mark",
        "mark a commit NOT in the tree (○) to pick; in the tree (●) only a CVE to revert",
    ),
    ("r", "revert", "mark as a revert (in the tree: ●)"),
    ("U", "unmark", "clear every mark"),
    (
        "B",
        "squish",
        "squish toboggan/* branches into one new branch (pick, order, direction)",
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
        "export the marks and integrate (build) them as a stack",
    ),
    (
        "S",
        "sweep",
        "sweep: CVE fixes, to cursor, unprocessed, marked, redo, next 10/100/N, breaks",
    ),
    (
        "M",
        "merge chain",
        "--chain only: merge every integrated batch (toboggan/integrated) into the checked-out \
         branch; after I or B, M on the job view merges that result",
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
    ("h", "back", "back to the list (Esc, left arrow)"),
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

/// The list's tree column: `●` for a commit the tree carries, `○` for one it does not.
pub fn tree_glyph(present: bool) -> &'static str {
    if present {
        "●"
    } else {
        "○"
    }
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
