// `toboggan reset`: clear the tool's state in a repository, so the next start is a first start.
//
// The state lives in three places: the directory `<git-common-dir>/benos-kernel-tool/` (runs,
// worker state, survey cache, marks), the refs the tool writes (`toboggan/*` branches,
// `toboggan-secure`, `refs/toboggan/*`), and git's registry of linked work trees. A running
// secure worker rewrites the directory within seconds, so it is stopped first. Nothing is
// deleted outright: the directory is moved aside, and deleted refs are listed in it.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use crate::git;

/// What `reset` should do.
pub struct Options {
    pub repo: PathBuf,
    /// Print the plan only.
    pub dry_run: bool,
    /// Answer yes to every question (for scripts).
    pub yes: bool,
}

/// Ask `q` on the terminal; true only for an answer starting with y.
fn confirm(o: &Options, q: &str) -> bool {
    use std::io::{BufRead, Write};
    if o.yes {
        println!("{q} [y/N] y");
        return true;
    }
    print!("{q} [y/N] ");
    let _ = std::io::stdout().flush();
    let mut ans = String::new();
    // Answers come from the terminal, so a piped stdin cannot say yes by accident; stdin is
    // read when there is no terminal.
    let read = match std::fs::File::open("/dev/tty") {
        Ok(t) => std::io::BufReader::new(t).read_line(&mut ans).is_ok(),
        Err(_) => std::io::stdin().lock().read_line(&mut ans).is_ok(),
    };
    read && ans.trim_start().to_ascii_lowercase().starts_with('y')
}

/// Disk the tool holds that no current job needs: the work trees and build output of sweep runs
/// and of squish / integrate runs other than the shared ones (left by versions that checked out
/// and built per run, `spine::shared_dir`, `squish::shared_build_dir`), and state directories
/// moved aside by an earlier reset. Each entry with its size in bytes. The runs' verdicts,
/// reports and logs are not listed: they are small and the browser reads them.
pub fn reclaimable(repo: &Path) -> Vec<(PathBuf, u64)> {
    let Ok(common) = git::common_dir(repo) else {
        return Vec::new();
    };
    let mut v = Vec::new();
    for kind in ["runs", "squish"] {
        let Ok(entries) = std::fs::read_dir(common.join("benos-kernel-tool").join(kind)) else {
            continue;
        };
        for e in entries.flatten() {
            if e.file_name() == "shared" {
                continue;
            }
            for sub in ["worktree", "out"] {
                let p = e.path().join(sub);
                if p.is_dir() {
                    v.push((p.clone(), du(&p)));
                }
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir(&common) {
        for e in entries.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with("benos-kernel-tool.old-") || n.starts_with("benos-kernel-tool.refs-") {
                v.push((e.path(), du(&e.path())));
            }
        }
    }
    v.sort();
    v
}

/// Bytes allocated under `path` (blocks, as `du`), symlinks not followed.
pub fn du(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(p) = stack.pop() {
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        total += meta.blocks() * 512;
        if meta.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) {
                stack.extend(rd.flatten().map(|e| e.path()));
            }
        }
    }
    total
}

/// The tool's refs in `repo`, as (sha, full ref name).
pub fn tool_refs(repo: &Path) -> Result<Vec<(String, String)>> {
    let pats = crate::gate::ns::patterns();
    let pats: Vec<&str> = pats.iter().map(String::as_str).collect();
    Ok(git::for_each_ref(repo, "%(objectname) %(refname)", &pats)
        .context("listing toboggan refs")?
        .iter()
        .filter_map(|l| l.split_once(' '))
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect())
}

/// The tool's refs by kind, for one question per kind.
fn ref_groups(refs: &[(String, String)]) -> Vec<(&'static str, Vec<(String, String)>)> {
    let kinds: [(&str, fn(&str) -> bool); 3] = [
        (
            "toboggan/* branches (exports, integrate stacks, the integrated chain, squish)",
            |n| n.starts_with(crate::gate::ns::HEADS_PREFIX),
        ),
        ("secure worker branch (toboggan-secure)", |n| {
            n == format!("refs/heads/{}", crate::gate::ns::SECURE_BRANCH)
        }),
        ("secure stacks kept per base (refs/toboggan/*)", |n| {
            n.starts_with(crate::gate::ns::PRIVATE_PREFIX)
        }),
    ];
    kinds
        .iter()
        .map(|(label, f)| {
            (
                *label,
                refs.iter()
                    .filter(|(_, n)| f(n))
                    .cloned()
                    .collect::<Vec<_>>(),
            )
        })
        .filter(|(_, g)| !g.is_empty())
        .collect()
}

pub fn run(o: &Options) -> Result<()> {
    let repo = o.repo.as_path();
    let dir = git::common_dir(repo)?.join("benos-kernel-tool");
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let aside = dir.with_file_name(format!("benos-kernel-tool.old-{stamp}"));
    let worker = crate::secure::running(repo);
    let others: Vec<_> = crate::active::list(repo)?
        .into_iter()
        .filter(|a| worker.as_ref().is_none_or(|(p, _)| a.pid as i32 != *p))
        .collect();
    let refs = tool_refs(repo)?;
    let head = git::head_ref(repo)?.unwrap_or_default();

    if o.dry_run {
        if let Some((pid, _)) = &worker {
            println!("would ask: stop the secure worker (pid {pid})");
        }
        for a in &others {
            println!("running job: pid {} holds {}", a.pid, a.worktree.display());
        }
        if dir.exists() {
            println!("would ask: move {} -> {}", dir.display(), aside.display());
        }
        let rec = reclaimable(repo);
        if !rec.is_empty() {
            let total: u64 = rec.iter().map(|(_, b)| b).sum();
            println!(
                "would ask: delete {} old build trees / moved-aside state ({})",
                rec.len(),
                crate::text::bytes(total)
            );
            for (p, b) in &rec {
                println!("  {:>6} {}", crate::text::bytes(*b), p.display());
            }
        }
        println!("would ask: git worktree prune");
        for (sha, name) in &refs {
            let note = if *name == head {
                " (checked out: kept)"
            } else {
                ""
            };
            println!("would ask: delete {name} {}{note}", crate::git::short(sha));
        }
        return Ok(());
    }
    for a in &others {
        println!(
            "running job: pid {} holds {} ({})",
            a.pid,
            a.worktree.display(),
            a.command
        );
    }
    if !others.is_empty() && !confirm(o, "other toboggan jobs are running; go on anyway?") {
        bail!("stopped: jobs hold work trees");
    }

    if let Some((pid, base)) = worker {
        let q = format!(
            "stop the secure worker (pid {pid}, base {})?",
            crate::git::short(&base)
        );
        if confirm(o, &q) {
            unsafe {
                libc::kill(pid, libc::SIGUSR2);
                libc::kill(pid, libc::SIGINT);
            }
            let start = Instant::now();
            while unsafe { libc::kill(pid, 0) } == 0 {
                if start.elapsed() > Duration::from_secs(60) {
                    bail!("the secure worker (pid {pid}) did not stop within 60 s");
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            println!("  stopped");
        } else {
            println!("  left running (it writes the state directory again)");
        }
    }
    let rec = reclaimable(repo);
    if !rec.is_empty() {
        let total: u64 = rec.iter().map(|(_, b)| b).sum();
        for (p, b) in &rec {
            println!("  {:>6} {}", crate::text::bytes(*b), p.display());
        }
        let q = format!(
            "delete these old build trees / moved-aside state ({}; verdicts and logs of the runs \
             are kept)?",
            crate::text::bytes(total)
        );
        if confirm(o, &q) {
            for (p, _) in &rec {
                std::fs::remove_dir_all(p).with_context(|| format!("removing {}", p.display()))?;
            }
            let _ = crate::gate::prune_worktrees(repo);
            println!("  freed {}", crate::text::bytes(total));
        }
    }
    let mut moved = false;
    if dir.exists() {
        let q = format!(
            "move the state directory {} aside to {}?",
            dir.display(),
            aside.display()
        );
        if confirm(o, &q) {
            std::fs::rename(&dir, &aside)
                .with_context(|| format!("moving {} aside", dir.display()))?;
            moved = true;
            println!("  moved");
        }
    } else {
        println!("no state directory at {}", dir.display());
    }
    if confirm(
        o,
        "drop git's records of work trees whose folders are gone (git worktree prune)?",
    ) {
        crate::gate::prune_worktrees(repo)?;
        println!("  pruned");
    }
    let mut deleted = String::new();
    for (label, group) in ref_groups(&refs) {
        let (kept, del): (Vec<_>, Vec<_>) = group.into_iter().partition(|(_, n)| *n == head);
        for (_, n) in &kept {
            println!("{n} is checked out: kept");
        }
        if del.is_empty() {
            continue;
        }
        for (sha, n) in &del {
            println!("  {} {n}", crate::git::short(sha));
        }
        if confirm(o, &format!("delete these {} {label}?", del.len())) {
            for (sha, n) in del {
                crate::gate::delete_tool_ref(repo, &n, &sha)?.ok()?;
                deleted.push_str(&format!("{sha} {n}\n"));
            }
        }
    }
    if !deleted.is_empty() {
        let keep = if moved {
            aside.clone()
        } else {
            dir.with_file_name(format!("benos-kernel-tool.refs-{stamp}"))
        };
        std::fs::create_dir_all(&keep)?;
        std::fs::write(keep.join("refs.txt"), &deleted)?;
        println!(
            "deleted refs listed in {}; restore one with: git update-ref <ref> <sha>",
            keep.join("refs.txt").display()
        );
    }
    println!("reset done");
    Ok(())
}
