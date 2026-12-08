// Build progress from a build log as it is written: the last lines, a count of compiled objects, the
// current Kbuild stage, and the elapsed time.
//
// The build command writes its combined output to a log file (see `build::run`); this module reads what
// has been appended since the last poll, so it works for a build in this process and for one in a child
// process alike. Kbuild prints one short line per step (`  CC      kernel/fork.o`, `  LD [M]  ...`), which
// gives a live object count; no total is known in advance (an incremental build recompiles only what
// changed), so the count is shown as a count rather than a percentage, next to the previous build's count
// for the same log directory when one was recorded.
//
// `Window` draws the progress to a terminal in place (ANSI cursor movement on standard error) for the
// command-line `integrate`; the browser renders the same `LogTail` in a pane.

use std::collections::VecDeque;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// File in the log directory holding the object count of the last finished build.
const LAST_COUNT: &str = "last-objects";

/// Follows the newest `.log` file in a directory.
pub struct LogTail {
    dir: PathBuf,
    current: Option<PathBuf>,
    offset: u64,
    partial: String,
    cap: usize,
    /// The most recent complete lines, oldest first.
    pub lines: VecDeque<String>,
    /// Kbuild compile steps (`CC`, `CC [M]`, `AS`) seen in the current log.
    pub objects: usize,
    /// The current Kbuild stage (`CC`, `LD`, `MODPOST`, ...), from the latest step line.
    pub stage: String,
    /// The object count recorded for the previous finished build, if any.
    pub previous: Option<usize>,
    pub started: Instant,
    /// Logs last modified before this time are not followed (see `fresh_only`).
    not_before: Option<std::time::SystemTime>,
}

impl LogTail {
    /// Follow the newest log in `dir`, keeping the last `cap` lines.
    pub fn new(dir: &Path, cap: usize) -> LogTail {
        let previous = std::fs::read_to_string(dir.join(LAST_COUNT))
            .ok()
            .and_then(|s| s.trim().parse().ok());
        LogTail {
            dir: dir.to_path_buf(),
            current: None,
            offset: 0,
            partial: String::new(),
            cap: cap.max(1),
            lines: VecDeque::new(),
            objects: 0,
            stage: String::new(),
            previous,
            started: Instant::now(),
            not_before: None,
        }
    }

    /// Follow only logs written from now on. A sweep's log directory keeps every earlier
    /// candidate's log, and the newest of those (often the last failure) would otherwise be shown
    /// as the build in progress until the new sweep writes its first log.
    pub fn fresh_only(mut self) -> LogTail {
        self.not_before = Some(std::time::SystemTime::now());
        self
    }

    /// The log being followed.
    pub fn current(&self) -> Option<&Path> {
        self.current.as_deref()
    }

    /// Read whatever was appended since the last call. A newer log appearing in the directory (the next
    /// build of a breaker search) is switched to, with the counters reset. Returns whether anything
    /// changed.
    pub fn poll(&mut self) -> bool {
        let newest = newest_log(&self.dir, self.not_before);
        if newest.is_some() && newest != self.current {
            self.current = newest;
            self.offset = 0;
            self.partial.clear();
            self.lines.clear();
            self.objects = 0;
            self.stage.clear();
        }
        let Some(path) = &self.current else {
            return false;
        };
        let Ok(mut f) = std::fs::File::open(path) else {
            return false;
        };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        if len < self.offset {
            // Truncated and rewritten: start over.
            self.offset = 0;
        }
        if len == self.offset || f.seek(SeekFrom::Start(self.offset)).is_err() {
            return false;
        }
        let mut buf = Vec::new();
        if f.read_to_end(&mut buf).is_err() {
            return false;
        }
        self.offset += buf.len() as u64;
        self.partial.push_str(&String::from_utf8_lossy(&buf));
        while let Some(nl) = self.partial.find('\n') {
            let line: String = self.partial.drain(..=nl).collect();
            self.push_line(line.trim_end().replace('\r', ""));
        }
        true
    }

    fn push_line(&mut self, line: String) {
        if let Some(stage) = kbuild_stage(&line) {
            if matches!(stage, "CC" | "AS") {
                self.objects += 1;
            }
            self.stage = stage.to_string();
        }
        if self.lines.len() == self.cap {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
    }

    /// Seconds since the tail was created.
    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    /// One-line summary: elapsed time, object count (against the previous build's), stage.
    pub fn headline(&self) -> String {
        let e = self.elapsed().as_secs();
        let mut s = format!("{}:{:02}  {} objects", e / 60, e % 60, self.objects);
        if let Some(p) = self.previous {
            s.push_str(&format!(" (last build {p})"));
        }
        if !self.stage.is_empty() {
            s.push_str(&format!("  [{}]", self.stage));
        }
        s
    }

    /// Record this build's object count for the next build's headline.
    pub fn record_count(&self) {
        if self.objects > 0 {
            let _ = std::fs::write(self.dir.join(LAST_COUNT), self.objects.to_string());
        }
    }
}

/// The Kbuild step keyword of a quiet-mode line (`  CC      kernel/fork.o` -> `CC`), if it is one.
pub fn kbuild_stage(line: &str) -> Option<&str> {
    if !line.starts_with("  ") {
        return None;
    }
    let word = line.split_whitespace().next()?;
    let is_step = word.len() >= 2
        && word
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    is_step.then_some(word)
}

fn newest_log(dir: &Path, not_before: Option<std::time::SystemTime>) -> Option<PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "log"))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .filter(|(t, _)| not_before.is_none_or(|nb| *t >= nb))
        .max_by_key(|(t, _)| *t)
        .map(|(_, p)| p)
}

/// Terminal width of standard error, or 100 when it cannot be read.
fn stderr_width() -> usize {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let ok = unsafe { libc::ioctl(libc::STDERR_FILENO, libc::TIOCGWINSZ, &mut ws) } == 0;
    if ok && ws.ws_col > 0 {
        ws.ws_col as usize
    } else {
        100
    }
}

/// Whether standard error is a terminal.
pub fn stderr_is_tty() -> bool {
    unsafe { libc::isatty(libc::STDERR_FILENO) == 1 }
}

/// A live progress window on standard error, redrawn in place until dropped.
pub struct Window {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Window {
    /// Start drawing the progress of the newest log in `dir` with a header line `title` and the last
    /// `rows` lines. Returns `None` when standard error is not a terminal.
    pub fn start(dir: &Path, title: String, rows: usize) -> Option<Window> {
        if !stderr_is_tty() {
            return None;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let dir = dir.to_path_buf();
        let thread = std::thread::spawn(move || {
            let mut tail = LogTail::new(&dir, rows);
            let mut drawn = 0usize;
            let spin = ['|', '/', '-', '\\'];
            let mut tick = 0usize;
            let mut err = std::io::stderr();
            loop {
                let done = flag.load(Ordering::SeqCst);
                tail.poll();
                let width = stderr_width().saturating_sub(1).max(20);
                let mut out = String::new();
                if drawn > 0 {
                    out.push_str(&format!("\x1b[{drawn}A"));
                }
                out.push_str("\x1b[J");
                let head = format!("{} {title}  {}", spin[tick % 4], tail.headline());
                out.push_str(&format!(
                    "\x1b[1m{}\x1b[0m\n",
                    crate::text::clip(&head, width)
                ));
                for l in &tail.lines {
                    out.push_str(&format!(
                        "\x1b[2m  {}\x1b[0m\n",
                        crate::text::clip(l, width - 2)
                    ));
                }
                drawn = 1 + tail.lines.len();
                if done {
                    // Leave only the headline behind.
                    out = format!("\x1b[{drawn}A\x1b[J{}\n", crate::text::clip(&head, width));
                    let _ = err.write_all(out.as_bytes());
                    tail.record_count();
                    break;
                }
                let _ = err.write_all(out.as_bytes());
                let _ = err.flush();
                tick += 1;
                std::thread::sleep(Duration::from_millis(200));
            }
        });
        Some(Window {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kbuild_steps_are_recognised() {
        assert_eq!(kbuild_stage("  CC      kernel/fork.o"), Some("CC"));
        assert_eq!(kbuild_stage("  CC [M]  drivers/x.o"), Some("CC"));
        assert_eq!(
            kbuild_stage("  MODPOST modules-only.symvers"),
            Some("MODPOST")
        );
        assert_eq!(kbuild_stage("kernel/fork.c:12: error: x"), None);
        assert_eq!(kbuild_stage("  In file included from"), None);
    }

    #[test]
    fn fresh_tail_ignores_logs_from_before_it_started() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("old.log"), "error: earlier failure\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut t = LogTail::new(dir.path(), 4).fresh_only();
        assert!(!t.poll());
        assert!(t.current().is_none());
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(dir.path().join("new.log"), "  CC      a.o\n").unwrap();
        assert!(t.poll());
        assert_eq!(t.current(), Some(dir.path().join("new.log").as_path()));
        assert_eq!(t.lines, ["  CC      a.o"]);
    }

    #[test]
    fn tail_follows_appends_and_counts_objects() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("stack.log");
        std::fs::write(&log, "  CC      a.o\n  CC      b.o\npartial").unwrap();
        let mut t = LogTail::new(dir.path(), 2);
        assert!(t.poll());
        assert_eq!(t.objects, 2);
        assert_eq!(t.lines, ["  CC      a.o", "  CC      b.o"]);
        let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        f.write_all(b" line\n  LD      vmlinux\n").unwrap();
        assert!(t.poll());
        assert_eq!(t.lines, ["partial line", "  LD      vmlinux"]);
        assert_eq!(t.stage, "LD");
        assert!(!t.poll());
        t.record_count();
        assert_eq!(LogTail::new(dir.path(), 2).previous, Some(2));
    }
}
