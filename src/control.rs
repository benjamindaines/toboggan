// The secure worker's control channel: a Unix socket the worker serves and the browser (or a script,
// `toboggan worker …`) queries.
//
// The socket lives in Linux's abstract namespace under a name derived from the repository
// (`toboggan-secure-<hash>`), so it has no file to go stale and no path-length limit, and it exists
// exactly as long as the worker process: a worker that answers is alive, which a pid file cannot
// promise once the pid is reused. Abstract sockets carry no file permissions, so the worker checks
// the caller's uid (SO_PEERCRED) and serves only its own user.
//
// Protocol: one command per connection, a line of text (`status`, `pause`, `resume`, `stop`); one
// reply, a line of JSON (`Reply`). The signals the worker has always taken (SIGUSR1, SIGUSR2,
// SIGINT) keep working and act through the same functions (`build::pause` etc.).

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

/// Version of `Status` and `Reply`, raised when a field changes meaning.
pub const VERSION: u32 = 1;

/// What the worker is doing, as the socket reports it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub version: u32,
    pub pid: u32,
    /// The base the worker is securing.
    pub base: String,
    /// The current status line (also written to the status file for people).
    pub line: String,
    pub paused: bool,
    /// CVEs secured and CVEs selected on this base, once known.
    #[serde(default)]
    pub secured: Option<usize>,
    #[serde(default)]
    pub total: Option<usize>,
    /// The worker is sweeping in the shared work tree and build output (`runs/shared`), which a
    /// foreground sweep also uses: pausing it there is not enough, it must stop first.
    #[serde(default)]
    pub in_shared_tree: bool,
    /// The worker is not building: idle and watching for new work, or waiting for disk space
    /// (the browser's W hint pulses only while this is false).
    #[serde(default)]
    pub idle: bool,
}

/// The answer to a command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    pub status: Status,
}

static STATE: Mutex<Option<Status>> = Mutex::new(None);

/// Update the status the socket serves.
pub fn update(f: impl FnOnce(&mut Status)) {
    if let Ok(mut g) = STATE.lock() {
        let s = g.get_or_insert_with(|| Status {
            version: VERSION,
            pid: std::process::id(),
            ..Status::default()
        });
        f(s);
    }
}

fn current() -> Status {
    let mut s = STATE.lock().ok().and_then(|g| g.clone()).unwrap_or(Status {
        version: VERSION,
        pid: std::process::id(),
        ..Status::default()
    });
    s.paused = crate::build::paused();
    s
}

/// This process's own recorded counts (secured, total), for its status line.
pub fn status_local() -> (Option<usize>, Option<usize>) {
    let s = current();
    (s.secured, s.total)
}

/// The socket's abstract name for `repo` (the same name as the worker's systemd unit, when it
/// has one).
pub fn name(repo: &Path) -> String {
    let repo = repo.canonicalize().unwrap_or_else(|_| repo.to_path_buf());
    crate::secure::unit_name(&repo)
}

fn addr(repo: &Path) -> Result<SocketAddr> {
    SocketAddr::from_abstract_name(name(repo).as_bytes()).context("socket name")
}

/// The socket being served; dropping it stops serving and releases the name, so the worker is
/// seen as gone the moment its run ends (not only when its process exits).
pub struct Serving {
    addr: SocketAddr,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        // Wake the accept loop so it sees the flag and drops the listener.
        let _ = UnixStream::connect_addr(&self.addr);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Bind the worker's socket and answer commands on a thread until the returned `Serving` is
/// dropped. Fails when another worker for the repository already holds the name.
pub fn serve(repo: &Path) -> Result<Serving> {
    let addr = addr(repo)?;
    let listener = UnixListener::bind_addr(&addr)
        .context("binding the worker's control socket (is another worker running?)")?;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = std::sync::Arc::clone(&stop);
    let thread = std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if flag.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            let _ = answer(stream);
        }
    });
    Ok(Serving {
        addr,
        stop,
        thread: Some(thread),
    })
}

fn peer_uid(stream: &UnixStream) -> Option<u32> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    (rc == 0).then_some(cred.uid)
}

fn answer(mut stream: UnixStream) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    if peer_uid(&stream) != Some(unsafe { libc::getuid() }) {
        return Ok(());
    }
    let mut line = String::new();
    BufReader::new(&stream).read_line(&mut line)?;
    let error = match line.trim() {
        "status" => None,
        "pause" => {
            crate::build::pause();
            None
        }
        "resume" => {
            crate::build::resume();
            None
        }
        "stop" => {
            crate::build::resume();
            crate::build::interrupt();
            None
        }
        other => Some(format!("unknown command {other:?}")),
    };
    let reply = Reply {
        ok: error.is_none(),
        error,
        status: current(),
    };
    let mut out = serde_json::to_string(&reply)?;
    out.push('\n');
    stream.write_all(out.as_bytes())?;
    Ok(())
}

/// Send `command` to the worker for `repo` and return its reply. Fails when no worker answers.
pub fn send(repo: &Path, command: &str) -> Result<Reply> {
    let mut stream = UnixStream::connect_addr(&addr(repo)?).context("no secure worker answers")?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(format!("{command}\n").as_bytes())?;
    let mut line = String::new();
    BufReader::new(&stream).read_line(&mut line)?;
    let reply: Reply = serde_json::from_str(line.trim()).context("reading the worker's reply")?;
    if let Some(e) = &reply.error {
        bail!("worker: {e}");
    }
    Ok(reply)
}

/// The running worker's status, `None` when no worker answers.
pub fn status(repo: &Path) -> Option<Status> {
    send(repo, "status").ok().map(|r| r.status)
}
