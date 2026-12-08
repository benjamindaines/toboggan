// Structured events: the machine-readable channel between a toboggan command and whatever drives it
// (the browser, a script).
//
// A command's human-readable output is unchanged; when `BKT_EVENTS` is set, the command also writes
// one JSON object per line to the place it names:
//
//   BKT_EVENTS=-        standard output; the human text moves to standard error, so the events can
//                       be piped (`BKT_EVENTS=- toboggan integrate … | jq`);
//   BKT_EVENTS=fd:N     an already-open file descriptor (the browser passes a pipe as fd 3);
//   BKT_EVENTS=<path>   a file, appended to.
//
// Every command emits `started` first and exactly one `finished` last. `finished.outcome` is the
// verdict; a consumer never has to read the human text to learn it. Objects carry an `event` tag;
// a consumer skips tags it does not know, and `started.version` is raised whenever an existing
// event changes shape. docs/events.md lists every event and field.

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

/// Version of the event shapes below, carried by `started`.
pub const VERSION: u32 = 1;

/// How a command ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Did what was asked (integrate: the stack builds; squish: the branch was written).
    Ok,
    /// Ran, and there was nothing to do (every commit already present).
    Nothing,
    /// Stopped at a problem in the work itself: a conflict, a build break, a timeout. `reason`
    /// names which.
    Halted,
    /// Stopped by the user (SIGINT, the browser's stop); work so far is kept for a resume.
    Stopped,
    /// Declined to start; `reason` names why (for example `base_moved`).
    Refused,
    /// An error; `summary` carries it.
    Failed,
}

/// One event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    /// The command started. Always first.
    Started { version: u32, command: String },
    /// A stage with no count (setting up the work tree, the baseline build).
    Phase { phase: String },
    /// Position in the work: `done` of `total` settled; `sha` is the commit in hand, `label` a
    /// short description of the step.
    Progress {
        done: usize,
        total: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    /// A sweep's verdict for one commit (`results::Status` label).
    Verdict { sha: String, status: String },
    /// The command ended. Always last.
    Finished {
        outcome: Outcome,
        /// A short machine-readable cause for `halted` / `refused` (`conflict`, `breaks`,
        /// `timeout`, `base_moved`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        /// One line for a person.
        summary: String,
        /// The branch written, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        branch: Option<String>,
        /// The commit at the tip of what was produced, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        head: Option<String>,
        /// A report file written, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        report: Option<PathBuf>,
    },
}

static SINK: OnceLock<Mutex<Option<File>>> = OnceLock::new();
static FINISHED: AtomicBool = AtomicBool::new(false);

/// Open the sink `BKT_EVENTS` names, if any. Called once in `cli::main`, after `config::load` and
/// before anything is printed or a thread is started.
pub fn init() {
    let file = crate::config::get(crate::config::key::EVENTS).and_then(|spec| match open(&spec) {
        Ok(f) => Some(f),
        Err(e) => {
            eprintln!("toboggan: {}={spec}: {e}", crate::config::key::EVENTS);
            None
        }
    });
    let _ = SINK.set(Mutex::new(file));
}

fn open(spec: &str) -> std::io::Result<File> {
    use std::os::fd::FromRawFd;
    if spec == "-" {
        // Keep the real standard output for events; send fd 1 (println!) to standard error.
        let fd = unsafe { libc::dup(1) };
        if fd < 0 || unsafe { libc::dup2(2, 1) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        return Ok(unsafe { File::from_raw_fd(fd) });
    }
    if let Some(n) = spec.strip_prefix("fd:") {
        let fd: i32 = n
            .parse()
            .map_err(|_| std::io::Error::other("fd:N needs a number"))?;
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        return Ok(unsafe { File::from_raw_fd(fd) });
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(spec)
}

/// Whether events are being written (callers may skip text that only existed for machines).
pub fn enabled() -> bool {
    SINK.get()
        .and_then(|m| m.lock().ok().map(|g| g.is_some()))
        .unwrap_or(false)
}

/// Write `event` as one JSON line. A write error (the reader went away) disables the sink.
pub fn emit(event: &Event) {
    let Some(m) = SINK.get() else { return };
    let Ok(mut guard) = m.lock() else { return };
    let Some(f) = guard.as_mut() else { return };
    let Ok(mut line) = serde_json::to_string(event) else {
        return;
    };
    line.push('\n');
    if f.write_all(line.as_bytes())
        .and_then(|_| f.flush())
        .is_err()
    {
        *guard = None;
    }
}

/// Emit `finished`. Only the first call counts, so the module that knows the outcome reports it
/// and `cli::main`'s fallback (ok / failed from the return value) stays silent.
pub fn finish(
    outcome: Outcome,
    reason: Option<&str>,
    summary: impl Into<String>,
    branch: Option<&str>,
    head: Option<&str>,
    report: Option<&std::path::Path>,
) {
    if FINISHED.swap(true, Ordering::SeqCst) {
        return;
    }
    emit(&Event::Finished {
        outcome,
        reason: reason.map(str::to_string),
        summary: summary.into(),
        branch: branch.map(str::to_string),
        head: head.map(str::to_string),
        report: report.map(|p| p.to_path_buf()),
    });
}

/// Whether `finish` has been called.
pub fn finished() -> bool {
    FINISHED.load(Ordering::SeqCst)
}

/// Shorthand: `progress` with a step label.
pub fn progress(done: usize, total: usize, sha: Option<&str>, label: Option<&str>) {
    emit(&Event::Progress {
        done,
        total,
        sha: sha.map(str::to_string),
        label: label.map(str::to_string),
    });
}

/// Shorthand: `phase`.
pub fn phase(phase: &str) {
    emit(&Event::Phase {
        phase: phase.to_string(),
    });
}

/// Parse one line of an event stream; `None` for a line that is not a known event.
pub fn parse(line: &str) -> Option<Event> {
    serde_json::from_str(line).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_shape() {
        let e = Event::Finished {
            outcome: Outcome::Refused,
            reason: Some("base_moved".into()),
            summary: "x".into(),
            branch: None,
            head: None,
            report: None,
        };
        let s = serde_json::to_string(&e).unwrap();
        assert_eq!(
            s,
            r#"{"event":"finished","outcome":"refused","reason":"base_moved","summary":"x"}"#
        );
        assert_eq!(parse(&s), Some(e));
        assert_eq!(parse(r#"{"event":"from_the_future","x":1}"#), None);
        assert_eq!(parse("[3/40] abc subject"), None);
    }
}
