// Build-command execution with a timeout and no polling loop.
//
// The build command is run through `sh -c` in its own process group. A waiter thread blocks on the
// child and reports completion over a channel; the main thread blocks on that channel with a timeout.
// On timeout the whole process group is signalled (TERM, then KILL after a grace period) so that make
// and every compiler it spawned are reaped rather than orphaned. A SIGINT handler forwards the
// interrupt to the active build's process group, so Ctrl-C during a long compile does not leave a
// detached make running.
//
// The design avoids a periodic wakeup: the only timed wait is the single bounded channel receive.

use anyhow::{Context, Result};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Process-group id of the build that is currently running, or 0 when none is. Read by the SIGINT
/// handler, which must restrict itself to async-signal-safe operations (an atomic load and `killpg`).
static ACTIVE_PGID: AtomicI32 = AtomicI32::new(0);

/// Set by the SIGINT handler to request an orderly stop. The run loop observes it between candidates and
/// `run` reports it, so one interrupt ends the run after the current build rather than being swallowed.
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// Whether an interrupt has been requested.
pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

/// Whether a pause was requested (SIGUSR1) and not yet lifted (SIGUSR2). Set by the handlers.
static PAUSED: AtomicBool = AtomicBool::new(false);

/// Monotonic time, in milliseconds, at which the current pause began; meaningful while `PAUSED`.
static PAUSE_START_MS: AtomicU64 = AtomicU64::new(0);

/// Milliseconds spent paused by pauses that have ended, over the life of the process.
static PAUSED_TOTAL_MS: AtomicU64 = AtomicU64::new(0);

/// Monotonic clock in milliseconds; `clock_gettime` is async-signal-safe, so the handlers use it too.
fn now_ms() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000
}

/// Milliseconds spent paused so far, the pause in progress included.
fn paused_ms() -> u64 {
    let mut total = PAUSED_TOTAL_MS.load(Ordering::SeqCst);
    if PAUSED.load(Ordering::SeqCst) {
        total += now_ms().saturating_sub(PAUSE_START_MS.load(Ordering::SeqCst));
    }
    total
}

/// Whether a pause is in force.
pub fn paused() -> bool {
    PAUSED.load(Ordering::SeqCst)
}

/// Block while a pause is in force, returning early on an interrupt.
pub fn wait_while_paused() {
    while paused() && !interrupted() {
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Install the pause handlers once: SIGUSR1 stops the active build's process group (SIGSTOP) and
/// holds the caller at `wait_while_paused`; SIGUSR2 continues it. Time spent paused does not count
/// against a build's timeout. Used by the background worker, which a foreground job pauses.
pub fn install_pause_handlers() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| unsafe {
        libc::signal(
            libc::SIGUSR1,
            handle_pause as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGUSR2,
            handle_resume as *const () as libc::sighandler_t,
        );
    });
}

extern "C" fn handle_pause(_sig: libc::c_int) {
    pause();
}

/// Pause: stop the active build's process group (SIGSTOP) and hold the caller at
/// `wait_while_paused`. Shared by the SIGUSR1 handler and the worker's control socket; uses only
/// atomics and `killpg`, so it is safe in a signal handler.
pub fn pause() {
    if !PAUSED.swap(true, Ordering::SeqCst) {
        PAUSE_START_MS.store(now_ms(), Ordering::SeqCst);
    }
    let pgid = ACTIVE_PGID.load(Ordering::SeqCst);
    if pgid > 0 {
        unsafe {
            libc::killpg(pgid, libc::SIGSTOP);
        }
    }
}

extern "C" fn handle_resume(_sig: libc::c_int) {
    resume();
}

/// Resume after `pause` (SIGCONT to the build). Shared by the SIGUSR2 handler and the socket.
pub fn resume() {
    let pgid = ACTIVE_PGID.load(Ordering::SeqCst);
    if pgid > 0 {
        unsafe {
            libc::killpg(pgid, libc::SIGCONT);
        }
    }
    if PAUSED.swap(false, Ordering::SeqCst) {
        let spent = now_ms().saturating_sub(PAUSE_START_MS.load(Ordering::SeqCst));
        PAUSED_TOTAL_MS.fetch_add(spent, Ordering::SeqCst);
    }
}

/// Grace period between TERM and KILL when terminating a build's process group.
const KILL_GRACE: Duration = Duration::from_secs(5);

/// Result of running the build command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildOutcome {
    /// The command exited zero.
    Ok,
    /// The command exited non-zero; `code` is the exit status or -1 for signal death.
    Failed { code: i32 },
    /// The command exceeded the timeout and was terminated.
    TimedOut,
    /// An interrupt (SIGINT) terminated the command; the candidate is left unclassified so a resumed
    /// run re-evaluates it.
    Interrupted,
}

/// Install the SIGINT handler once. Subsequent calls are no-ops. The handler forwards SIGINT to the
/// active build's process group; with no active build it does nothing, leaving default termination to
/// the caller's own signal handling.
pub fn install_sigint_forwarder() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| unsafe {
        libc::signal(
            libc::SIGINT,
            handle_sigint as *const () as libc::sighandler_t,
        );
    });
}

extern "C" fn handle_sigint(_sig: libc::c_int) {
    interrupt();
}

/// Stop: mark the process interrupted and forward SIGINT to the active build. Shared by the SIGINT
/// handler and the worker's control socket.
pub fn interrupt() {
    INTERRUPTED.store(true, Ordering::SeqCst);
    let pgid = ACTIVE_PGID.load(Ordering::SeqCst);
    if pgid > 0 {
        unsafe {
            libc::killpg(pgid, libc::SIGINT);
        }
    }
}

/// The variables exported to every build command: the work tree, the base, the candidate (for a
/// stack, its head), the run directory for out-of-tree output, and the job count for this process's
/// role (`config::jobs()`). Every caller that runs a build takes its environment from here, so the
/// contract documented in docs/configuration.md holds for sweep, integrate, squish and secure alike.
pub fn env(wt: &Path, base: &str, candidate: &str, run_dir: &Path) -> Vec<(&'static str, String)> {
    use crate::config::key;
    vec![
        (key::WORKTREE, wt.to_string_lossy().into_owned()),
        (key::BASE, base.to_string()),
        (key::CANDIDATE, candidate.to_string()),
        (key::RUNDIR, run_dir.to_string_lossy().into_owned()),
        (key::JOBS, crate::config::jobs().to_string()),
    ]
}

/// Run `cmd` through `sh -c` in `cwd` with `env` exported, writing combined stdout and stderr to
/// `log_path`. Blocks until the command finishes or `timeout` elapses.
pub fn run(
    cmd: &str,
    cwd: &Path,
    env: &[(&str, String)],
    log_path: &Path,
    timeout: Duration,
) -> Result<BuildOutcome> {
    let log = std::fs::File::create(log_path)
        .with_context(|| format!("creating build log {}", log_path.display()))?;
    let log_err = log.try_clone().context("cloning log handle for stderr")?;

    let mut command = Command::new("sh");
    command
        .arg("-c")
        .arg(cmd)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    for (k, v) in env {
        command.env(k, v);
    }
    // Place the child in a new process group whose id equals its pid, so the whole tree can be
    // signalled as a unit.
    unsafe {
        command.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = command
        .spawn()
        .with_context(|| format!("spawning build: {cmd}"))?;
    let pid = child.id() as i32;
    ACTIVE_PGID.store(pid, Ordering::SeqCst);
    // A pause requested between the spawn and the store above would miss this group.
    if paused() {
        unsafe {
            libc::killpg(pid, libc::SIGSTOP);
        }
    }

    // The waiter thread owns the child and reports its exit status once. `wait` reaps the direct child;
    // the process group is signalled separately on timeout to reach grandchildren.
    let (tx, rx) = mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let status = child.wait();
        let _ = tx.send(status);
    });

    let start = Instant::now();
    let paused_at_start = paused_ms();
    // Time spent paused is not counted: on a timeout the wait resumes for what is left of the
    // budget once the paused time is taken off.
    let mut wait = timeout;
    let received = loop {
        match rx.recv_timeout(wait) {
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let idle = Duration::from_millis(paused_ms().saturating_sub(paused_at_start));
                let busy = start.elapsed().saturating_sub(idle);
                if paused() || busy < timeout {
                    wait = timeout.saturating_sub(busy).max(Duration::from_secs(1));
                    continue;
                }
                break Err(mpsc::RecvTimeoutError::Timeout);
            }
            other => break other,
        }
    };
    let outcome = match received {
        Ok(Ok(status)) => {
            if status.success() {
                BuildOutcome::Ok
            } else {
                BuildOutcome::Failed {
                    code: status.code().unwrap_or(-1),
                }
            }
        }
        Ok(Err(e)) => return Err(e).context("waiting on build process"),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            terminate_group(pid);
            // The waiter unblocks once the signalled child dies; join it to reap and avoid a leak.
            let _ = rx.recv();
            BuildOutcome::TimedOut
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            // The sender dropped without a value; treat as a failed run rather than panicking.
            BuildOutcome::Failed { code: -1 }
        }
    };

    ACTIVE_PGID.store(0, Ordering::SeqCst);
    let _ = waiter.join();
    let _ = start; // start is retained for potential duration logging by the caller via its own clock.

    // An interrupt kills the build, which surfaces above as a non-zero exit. Report it as Interrupted so
    // the caller leaves the candidate unclassified rather than recording a spurious build failure.
    if interrupted() && !matches!(outcome, BuildOutcome::Ok) {
        return Ok(BuildOutcome::Interrupted);
    }
    Ok(outcome)
}

/// Terminate a process group: TERM, wait a grace period, then KILL. `pgid` equals the child pid because
/// the child was made a group leader in `pre_exec`.
fn terminate_group(pgid: i32) {
    unsafe {
        libc::killpg(pgid, libc::SIGTERM);
    }
    std::thread::sleep(KILL_GRACE);
    unsafe {
        libc::killpg(pgid, libc::SIGKILL);
    }
}

/// Extract a short diagnostic excerpt from a build log: the first lines containing `error:`, capped so
/// that the stored result stays small. Falls back to the last lines of the log when no `error:` marker
/// is present (a linker or make failure may not use that token).
pub fn error_excerpt(log_path: &Path, max_lines: usize) -> String {
    let text = match std::fs::read_to_string(log_path) {
        Ok(t) => t,
        Err(_) => return String::new(),
    };
    let lines: Vec<&str> = text.lines().collect();
    // make's own `*** [...] Error N` lines only say that a step failed; the diagnostic is
    // elsewhere.
    let is_make_error = |l: &str| l.contains("*** [") || l.trim_start().starts_with("make");
    // Compiler and linker errors (`error:`), modpost and other Kbuild errors (`ERROR:`), and
    // undefined references, matched without regard to case.
    let diagnostic = |l: &str| {
        let lower = l.to_lowercase();
        !is_make_error(l)
            && (lower.contains("error:")
                || lower.contains("undefined reference")
                || lower.contains("fatal:"))
    };
    let errors: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| diagnostic(l))
        .take(max_lines)
        .collect();
    if !errors.is_empty() {
        return errors.join("\n");
    }
    // No recognisable diagnostic: the lines leading up to make's first failure line carry it.
    let end = lines
        .iter()
        .position(|l| l.contains("*** [") && l.contains("Error"))
        .map_or(lines.len(), |i| i + 1);
    let start = end.saturating_sub(max_lines);
    lines[start..end].join("\n")
}

#[cfg(test)]
mod excerpt_tests {
    use super::error_excerpt;

    fn excerpt(text: &str, n: usize) -> String {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("b.log");
        std::fs::write(&p, text).unwrap();
        error_excerpt(&p, n)
    }

    #[test]
    fn modpost_errors_are_kept_and_make_failure_lines_dropped() {
        let log = "  CC      fs/f2fs/gc.o\n\
                   ERROR: modpost: \"f2fs_foo\" [fs/f2fs/f2fs.ko] undefined!\n\
                   make[2]: *** [scripts/Makefile.modpost:133: modules-only.symvers] Error 1\n\
                   make: *** [Makefile:192: __sub-make] Error 2\n";
        assert_eq!(
            excerpt(log, 5),
            "ERROR: modpost: \"f2fs_foo\" [fs/f2fs/f2fs.ko] undefined!"
        );
    }

    #[test]
    fn without_a_diagnostic_the_lines_before_the_first_make_failure_are_kept() {
        let log = "  CC      a.o\nsomething odd happened\n\
                   make[1]: *** [x] Error 1\nmake: *** [y] Error 2\n";
        assert_eq!(
            excerpt(log, 2),
            "something odd happened\nmake[1]: *** [x] Error 1"
        );
    }
}
