// Registry of toboggan jobs that hold a linked work tree in a repository, for
// `toboggan build-safe`.
//
// Each work tree a sweep, integrate, export or revert check creates is registered as one file under
// `<git-common-dir>/benos-kernel-tool/active/<pid>-<n>.json`, written when the tree is created and
// removed when it is dropped. An entry whose process no longer exists (a crash, a kill -9) is stale
// and is removed by the next `list`. The registry is advisory: it does not stop git or any other
// tool, it lets a script that is about to reset or clean the repository ask first.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::git;

/// One registered job.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Active {
    pub pid: u32,
    /// The command line of the process, for the listing.
    pub command: String,
    /// The linked work tree the job holds.
    pub worktree: PathBuf,
    /// Unix seconds when the work tree was created.
    pub started: u64,
}

/// Removes its registry entry on drop.
pub struct Guard {
    path: PathBuf,
}

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

static SEQ: AtomicUsize = AtomicUsize::new(0);

/// The registry directory of `repo`.
pub fn dir(repo: &Path) -> Result<PathBuf> {
    Ok(git::common_dir(repo)?
        .join("benos-kernel-tool")
        .join("active"))
}

/// Register the current process as holding `worktree` in `repo`.
pub fn register(repo: &Path, worktree: &Path) -> Result<Guard> {
    let d = dir(repo)?;
    std::fs::create_dir_all(&d).with_context(|| format!("creating {}", d.display()))?;
    let pid = std::process::id();
    let path = d.join(format!(
        "{pid}-{}.json",
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let entry = Active {
        pid,
        command: std::env::args().collect::<Vec<_>>().join(" "),
        worktree: worktree.to_path_buf(),
        started: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    };
    std::fs::write(&path, serde_json::to_string(&entry)?)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(Guard { path })
}

/// Whether process `pid` exists.
fn alive(pid: u32) -> bool {
    // Signal 0 checks existence and permission only; EPERM still means the process exists.
    let r = unsafe { libc::kill(pid as i32, 0) };
    r == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// The live jobs registered in `repo`. Stale entries (dead process, unreadable file) are removed.
pub fn list(repo: &Path) -> Result<Vec<Active>> {
    let d = dir(repo)?;
    let Ok(entries) = std::fs::read_dir(&d) else {
        return Ok(Vec::new());
    };
    let mut live = Vec::new();
    for e in entries.flatten() {
        let path = e.path();
        if path.extension().map_or(true, |x| x != "json") {
            continue;
        }
        let entry = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<Active>(&t).ok());
        match entry {
            Some(a) if alive(a.pid) => live.push(a),
            _ => {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    live.sort_by_key(|a| a.started);
    Ok(live)
}

/// The live jobs that make destructive work on `repo` unsafe now. A job whose work tree is `own`
/// (the caller is that job's own build, which receives it as `BKT_WORKTREE`) is left out.
pub fn blocking(repo: &Path, own: Option<&Path>) -> Result<Vec<Active>> {
    let canon = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let own = own.map(canon);
    Ok(list(repo)?
        .into_iter()
        .filter(|a| own.as_deref() != Some(canon(&a.worktree).as_path()))
        .collect())
}

/// Git lock files left in `repo` (an interrupted git command leaves them; while one exists, git
/// commands that write the index or refs fail).
pub fn git_locks(repo: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    let Ok(common) = git::common_dir(repo) else {
        return v;
    };
    for f in ["index.lock", "HEAD.lock", "config.lock", "packed-refs.lock"] {
        let p = common.join(f);
        if p.exists() {
            v.push(p);
        }
    }
    if let Ok(wts) = std::fs::read_dir(common.join("worktrees")) {
        for w in wts.flatten() {
            let p = w.path().join("index.lock");
            if p.exists() {
                v.push(p);
            }
        }
    }
    v
}
