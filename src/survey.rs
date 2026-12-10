// The survey: what can be learned about the tree and the upstream range without applying or
// building anything, run in the background when the browser opens.
//
// Two facts are gathered:
//
//   1. Upstream commits the tree already carries under another sha, matched by patch id
//      (`git log --cherry-mark` over `base...upstream`). The sweep finds these by an empty
//      cherry-pick, one build-less step per commit; the patch-id match covers the whole range in
//      one pass. Neither catches a commit that was changed while being carried over.
//   2. CVE introducers and fixes anywhere in the base's history, not only in the part the
//      browser has read so far: commits whose own sha the CVE index names, and commits whose
//      message records an upstream sha it names (`[ Upstream commit X ]`, `(cherry picked from
//      commit X)`, `commit X upstream`). The changed paths of each hit are read as well, so its
//      relevance is known without loading it as a row.
//
// Both parts keep what they compute in `.git/benos-kernel-tool/survey/`, which is valid for
// every base: a commit's changed paths and patch id never change, and the provenance lines of a
// history once scanned are kept with the tips scanned. A later survey (another base, the worker
// after the browser) computes only commits not seen before. A lock serialises surveys of one
// repository, so a second one waits and then reads the first one's results.
//
// The patch-id match first compares each commit's set of changed files: only commits whose file
// set occurs on both sides get a patch id, computed over several `git diff-tree | git patch-id`
// pipelines at once.
//
// From (1) the catalog derives the tree's high-water mark: the newest upstream commit the tree
// carries. Upstream commits older than the mark and not carried are the ones the tree passed
// over: the backlog that a first sweep covers.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use anyhow::{Context, Result};

use crate::annotate::{from_message, CveIndex};

/// A CVE hit in the base's history.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TreeHit {
    pub fixes: Vec<String>,
    pub introduces: Vec<String>,
    /// The files the commit changes.
    pub paths: Vec<String>,
}

/// What the survey found.
#[derive(Debug, Clone, Default)]
pub struct Survey {
    /// Upstream commits (full shas) whose patch the base already carries under another sha.
    pub equivalent: HashSet<String>,
    /// CVE introducers and fixes in the base's history, by sha.
    pub tree: HashMap<String, TreeHit>,
    /// Whether the history scan for CVEs ran (a CVE index was given).
    pub tree_scanned: bool,
    /// Upstream commits the base carries as another copy of the same mainline commit: upstream sha
    /// to (the base's commit, the mainline sha both name). A stable copy (`commit X upstream`) and
    /// an Android `UPSTREAM:` pick (`cherry picked from commit X`) of one fix differ in context and
    /// patch id, and the Android pick sits in history the base shares with upstream, where no
    /// trailer scan of the base's own commits looks.
    pub carried_as: HashMap<String, (String, String)>,
    /// Notes on parts that could not be done (no common history, git failures).
    pub notes: Vec<String>,
}

/// Run the survey for `base` against `upstream` with `default_jobs()` git processes at once.
/// Parts that fail are left empty and noted.
pub fn run(repo: &Path, base: &str, upstream: &str, index: Option<&CveIndex>) -> Survey {
    run_with(repo, base, upstream, index, default_jobs())
}

/// Git processes a survey runs at once: the cores of this process's role (`config::jobs()`).
pub fn default_jobs() -> usize {
    crate::config::jobs()
}

/// `run` with at most `jobs` git processes at once.
pub fn run_with(
    repo: &Path,
    base: &str,
    upstream: &str,
    index: Option<&CveIndex>,
    jobs: usize,
) -> Survey {
    let mut s = Survey::default();
    let mut cache = match Cache::open(repo) {
        Ok(c) => c,
        Err(e) => {
            s.notes.push(format!("survey cache: {e:#}"));
            return s;
        }
    };
    let jobs = jobs.max(1);
    // The provenance scan is one git process; it runs beside the patch-id match.
    let tips = cache.tips.clone();
    let (equiv, prov) = std::thread::scope(|sc| {
        let prov = sc.spawn(|| scan_provenance(repo, base, &tips, jobs));
        let equiv = equivalent_cached(repo, base, upstream, &mut cache, jobs);
        (equiv, prov.join().expect("provenance thread"))
    });
    match equiv {
        Ok(set) => s.equivalent = set,
        Err(e) => s.notes.push(format!("patch-id match: {e:#}")),
    }
    match prov {
        Ok(found) => cache.add_provenance(base, found),
        Err(e) => s.notes.push(format!("provenance scan: {e:#}")),
    }
    match same_origin(repo, base, upstream, &cache, jobs) {
        Ok(m) => s.carried_as = m,
        Err(e) => s.notes.push(format!("same-origin match: {e:#}")),
    }
    if let Some(index) = index {
        match tree_cves(repo, base, index, &mut cache, jobs) {
            Ok(hits) => {
                s.tree = hits;
                s.tree_scanned = true;
            }
            Err(e) => s.notes.push(format!("history CVE scan: {e:#}")),
        }
    }
    s
}

/// What earlier surveys of the repository computed, held under an exclusive lock.
pub struct Cache {
    dir: PathBuf,
    /// Changed paths per commit.
    paths: HashMap<String, Vec<String>>,
    /// Patch id per commit; empty for a commit with no diff.
    pids: HashMap<String, String>,
    /// Upstream shas named by provenance lines, per commit of a scanned history.
    prov: HashMap<String, Vec<String>>,
    /// Tips whose whole history has been scanned for provenance lines.
    tips: Vec<String>,
    _lock: std::fs::File,
}

impl Cache {
    fn open(repo: &Path) -> Result<Cache> {
        let dir = crate::git::common_dir(repo)?
            .join("benos-kernel-tool")
            .join("survey");
        std::fs::create_dir_all(&dir)?;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("lock"))?;
        {
            use std::os::unix::io::AsRawFd;
            // Blocks while another survey of this repository runs.
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
                anyhow::bail!("locking {}", dir.join("lock").display());
            }
        }
        let mut c = Cache {
            paths: HashMap::new(),
            pids: HashMap::new(),
            prov: HashMap::new(),
            tips: Vec::new(),
            dir,
            _lock: lock,
        };
        for line in read_lines(&c.dir.join("paths")) {
            let mut f = line.split('\u{1f}');
            if let Some(sha) = f.next().filter(|s| s.len() == 40) {
                c.paths.insert(
                    sha.to_string(),
                    f.filter(|p| !p.is_empty()).map(String::from).collect(),
                );
            }
        }
        for line in read_lines(&c.dir.join("patch-ids")) {
            let mut f = line.split(' ');
            if let (Some(sha), pid) = (f.next().filter(|s| s.len() == 40), f.next()) {
                c.pids
                    .insert(sha.to_string(), pid.unwrap_or("").to_string());
            }
        }
        for line in read_lines(&c.dir.join(PROV_FILE)) {
            let mut f = line.split(' ');
            if let Some(sha) = f.next().filter(|s| s.len() == 40) {
                c.prov
                    .insert(sha.to_string(), f.map(String::from).collect());
            }
        }
        c.tips = read_lines(&c.dir.join(PROV_TIPS_FILE))
            .into_iter()
            .filter(|l| l.len() == 40)
            .collect();
        Ok(c)
    }

    fn append(&self, file: &str, text: &str) {
        if text.is_empty() {
            return;
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join(file))
        {
            let _ = f.write_all(text.as_bytes());
        }
    }

    fn add_paths(&mut self, found: HashMap<String, Vec<String>>) {
        let mut text = String::new();
        for (sha, paths) in found {
            text.push_str(&sha);
            for p in &paths {
                text.push('\u{1f}');
                text.push_str(p);
            }
            text.push('\n');
            self.paths.insert(sha, paths);
        }
        self.append("paths", &text);
    }

    fn add_pids(&mut self, found: HashMap<String, String>) {
        let mut text = String::new();
        for (sha, pid) in found {
            text.push_str(&format!("{sha} {pid}\n"));
            self.pids.insert(sha, pid);
        }
        self.append("patch-ids", &text);
    }

    fn add_provenance(&mut self, tip: &str, found: HashMap<String, Vec<String>>) {
        let mut text = String::new();
        for (sha, ups) in found {
            text.push_str(&sha);
            for u in &ups {
                text.push(' ');
                text.push_str(u);
            }
            text.push('\n');
            self.prov.insert(sha, ups);
        }
        self.append(PROV_FILE, &text);
        if !self.tips.iter().any(|t| t == tip) {
            self.append(PROV_TIPS_FILE, &format!("{tip}\n"));
            self.tips.push(tip.to_string());
        }
    }

    /// Changed paths for `shas`, computing the ones not cached.
    fn paths_for(&mut self, repo: &Path, shas: &[String], jobs: usize) -> Result<()> {
        let missing: Vec<String> = shas
            .iter()
            .filter(|s| !self.paths.contains_key(*s))
            .cloned()
            .collect();
        let found = parallel(&missing, jobs, |chunk| {
            let mut m = crate::git::changed_paths_many(repo, chunk)?;
            // A commit git printed nothing for (none should be) is recorded with no paths.
            for s in chunk {
                m.entry(s.clone()).or_default();
            }
            Ok(m)
        })?;
        self.add_paths(found);
        Ok(())
    }
}

fn read_lines(path: &Path) -> Vec<String> {
    // Lossy decode: one non-UTF-8 line (a commit subject in the provenance cache) would otherwise
    // fail the whole read and discard the cache file.
    std::fs::read(path)
        .map(|b| {
            String::from_utf8_lossy(&b)
                .lines()
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// Changed paths of `shas`, read by `default_jobs()` git processes at once (no cache, no lock:
/// for the browser's relevance read, which must not wait for a survey).
pub fn changed_paths_parallel(
    repo: &Path,
    shas: &[String],
) -> Result<HashMap<String, Vec<String>>> {
    parallel(shas, default_jobs(), |c| {
        crate::git::changed_paths_many(repo, c)
    })
}

/// Run `f` over `items` in chunks on at most `jobs` threads and merge the maps it returns.
fn parallel<T, F>(items: &[String], jobs: usize, f: F) -> Result<HashMap<String, T>>
where
    T: Send,
    F: Fn(&[String]) -> Result<HashMap<String, T>> + Sync,
{
    if items.is_empty() {
        return Ok(HashMap::new());
    }
    let chunk = items.len().div_ceil(jobs * 4).clamp(1, 2000);
    let chunks: Vec<&[String]> = items.chunks(chunk).collect();
    let next = AtomicUsize::new(0);
    let out: Mutex<Result<HashMap<String, T>>> = Mutex::new(Ok(HashMap::new()));
    std::thread::scope(|sc| {
        for _ in 0..jobs.min(chunks.len()) {
            sc.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(c) = chunks.get(i) else { break };
                let r = f(c);
                let mut o = out.lock().unwrap();
                match (r, o.as_mut()) {
                    (Ok(m), Ok(acc)) => acc.extend(m),
                    (Err(e), Ok(_)) => *o = Err(e),
                    _ => {}
                }
            });
        }
    });
    out.into_inner().unwrap()
}

/// Patch ids of `shas` (`git diff-tree -p | git patch-id --stable`); a commit with no diff maps to
/// an empty id.
fn patch_ids(repo: &Path, shas: &[String]) -> Result<HashMap<String, String>> {
    let mut diff = crate::git::cmd(repo)
        .args(["diff-tree", "--stdin", "-p", "--no-renames", "--root"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("spawning git diff-tree")?;
    let pid_proc = crate::git::cmd(repo)
        .args(["patch-id", "--stable"])
        .stdin(diff.stdout.take().context("diff-tree pipe")?)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("spawning git patch-id")?;
    let mut stdin = diff.stdin.take().context("diff-tree stdin")?;
    let input: String = shas.iter().map(|s| format!("{s}\n")).collect();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(input.as_bytes());
    });
    let out = pid_proc.wait_with_output().context("reading patch ids")?;
    let _ = writer.join();
    let _ = diff.wait();
    let mut m: HashMap<String, String> = shas.iter().map(|s| (s.clone(), String::new())).collect();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut f = line.split_whitespace();
        if let (Some(pid), Some(sha)) = (f.next(), f.next()) {
            m.insert(sha.to_string(), pid.to_string());
        }
    }
    Ok(m)
}

fn rev_list(repo: &Path, range: &[&str]) -> Result<Vec<String>> {
    let out = crate::git::cmd(repo)
        .args(["rev-list", "--no-merges"])
        .args(range)
        .output()
        .context("spawning git rev-list")?;
    if !out.status.success() {
        anyhow::bail!(
            "git rev-list {range:?} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .collect())
}

/// Upstream commits in `base..upstream` whose patch matches a commit on the base side of the
/// merge base (`upstream..base`), as `git log --cherry-mark` would mark them. Unrelated
/// histories give an error: there is no base side to compare against.
pub fn equivalent(repo: &Path, base: &str, upstream: &str) -> Result<HashSet<String>> {
    let jobs = default_jobs();
    let mut cache = Cache::open(repo)?;
    equivalent_cached(repo, base, upstream, &mut cache, jobs)
}

fn equivalent_cached(
    repo: &Path,
    base: &str,
    upstream: &str,
    cache: &mut Cache,
    jobs: usize,
) -> Result<HashSet<String>> {
    crate::git::merge_base(repo, base, upstream)?;
    let left = rev_list(repo, &[base, &format!("^{upstream}")])?;
    let right = rev_list(repo, &[upstream, &format!("^{base}")])?;
    match_sides(repo, &left, &right, cache, jobs)
}

/// The commits of `right` whose patch id equals that of a commit of `left`. Only commits whose
/// set of changed files occurs on the other side get a patch id.
fn match_sides(
    repo: &Path,
    left: &[String],
    right: &[String],
    cache: &mut Cache,
    jobs: usize,
) -> Result<HashSet<String>> {
    let both: Vec<String> = left.iter().chain(right.iter()).cloned().collect();
    cache.paths_for(repo, &both, jobs)?;
    let key = |sha: &String| -> Option<String> {
        let p = cache.paths.get(sha)?;
        if p.is_empty() {
            return None;
        }
        let mut v = p.clone();
        v.sort();
        Some(v.join("\u{1f}"))
    };
    let left_keys: HashSet<String> = left.iter().filter_map(key).collect();
    let right_keys: HashSet<String> = right.iter().filter_map(key).collect();
    let left_c: Vec<String> = left
        .iter()
        .filter(|s| key(s).is_some_and(|k| right_keys.contains(&k)))
        .cloned()
        .collect();
    let right_c: Vec<String> = right
        .iter()
        .filter(|s| key(s).is_some_and(|k| left_keys.contains(&k)))
        .cloned()
        .collect();
    let missing: Vec<String> = left_c
        .iter()
        .chain(right_c.iter())
        .filter(|s| !cache.pids.contains_key(*s))
        .cloned()
        .collect();
    let found = parallel(&missing, jobs, |c| patch_ids(repo, c))?;
    cache.add_pids(found);
    let left_pids: HashSet<&str> = left_c
        .iter()
        .filter_map(|s| cache.pids.get(s).map(String::as_str))
        .filter(|p| !p.is_empty())
        .collect();
    Ok(right_c
        .iter()
        .filter(|s| {
            cache
                .pids
                .get(*s)
                .is_some_and(|p| !p.is_empty() && left_pids.contains(p.as_str()))
        })
        .cloned()
        .collect())
}

/// Commits of `right` not in `left` and with no equal patch there, newest first, merges
/// excluded: what `git log --cherry-pick --right-only left...right` lists, computed with the
/// survey's cache over `default_jobs()` processes.
pub fn unmatched_right(repo: &Path, left: &str, right: &str) -> Result<Vec<String>> {
    let r = rev_list(repo, &[right, &format!("^{left}")])?;
    if r.is_empty() {
        return Ok(r);
    }
    let l = rev_list(repo, &[left, &format!("^{right}")])?;
    let mut cache = Cache::open(repo)?;
    let same = match_sides(repo, &l, &r, &mut cache, default_jobs())?;
    Ok(r.into_iter().filter(|s| !same.contains(s)).collect())
}

/// Cache files for provenance lines. The name carries the format: a change to what counts as a
/// provenance line (v2: `bkt-stack <12 hex>` subjects, the stack commits integrate made before
/// they carried a trailer) gives new files, so every history is scanned once more under the new
/// rules. Files of an older format are left in place, unread.
const PROV_FILE: &str = "provenance-v2";
const PROV_TIPS_FILE: &str = "provenance-tips-v2";

/// Provenance lines in the history of `base` not under a tip scanned before: commit sha to the
/// upstream shas its message names. The commits are split into chunks read by up to `jobs`
/// `git log --no-walk` processes at once.
fn scan_provenance(
    repo: &Path,
    base: &str,
    tips: &[String],
    jobs: usize,
) -> Result<HashMap<String, Vec<String>>> {
    if tips.iter().any(|t| t == base) {
        return Ok(HashMap::new());
    }
    let mut range = vec![base.to_string()];
    for t in tips {
        if crate::git::resolve(repo, t).is_ok() {
            range.push(format!("^{t}"));
        }
    }
    let range: Vec<&str> = range.iter().map(String::as_str).collect();
    let shas = rev_list(repo, &range)?;
    parallel(&shas, jobs, |chunk| provenance_of(repo, chunk))
}

/// The provenance lines of `shas` that name a full upstream sha.
fn provenance_of(repo: &Path, shas: &[String]) -> Result<HashMap<String, Vec<String>>> {
    // git filters the messages, so only commits carrying a 40-hex provenance line are printed.
    let mut child = crate::git::cmd(repo)
        .args([
            "log",
            "--no-walk=unsorted",
            "--stdin",
            "-i",
            "-E",
            "--grep=upstream commit [0-9a-f]{40}",
            "--grep=cherry picked from commit [0-9a-f]{40}",
            "--grep=commit [0-9a-f]{40} upstream",
            "--grep=^bkt-stack [0-9a-f]{12}$",
            "--format=%H%x1f%B%x1e",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning git log for provenance lines")?;
    let mut stdin = child.stdin.take().context("provenance stdin")?;
    let input: String = shas.iter().map(|s| format!("{s}\n")).collect();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(input.as_bytes());
    });
    let out = child
        .wait_with_output()
        .context("reading provenance lines")?;
    let _ = writer.join();
    if !out.status.success() {
        anyhow::bail!(
            "git log failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let mut found = HashMap::new();
    // Old integrate stack commits (`bkt-stack <short sha>`): commit to the short sha it names.
    let mut stacked: Vec<(String, String)> = Vec::new();
    for rec in String::from_utf8_lossy(&out.stdout).split('\u{1e}') {
        let rec = rec.trim_start_matches('\n');
        let Some((sha, body)) = rec.split_once('\u{1f}') else {
            continue;
        };
        let sha = sha.trim().to_ascii_lowercase();
        let ann = from_message(body);
        if !ann.upstream_shas.is_empty() {
            found.insert(sha, ann.upstream_shas);
        } else if let Some(short) = crate::annotate::bkt_stack_short(body) {
            stacked.push((sha, short.to_string()));
        }
    }
    if !stacked.is_empty() {
        let shorts: Vec<String> = stacked.iter().map(|(_, s)| s.clone()).collect();
        let full = crate::git::resolve_shorts(repo, &shorts)?;
        for (sha, short) in stacked {
            if let Some(f) = full.get(&short) {
                found.insert(sha, vec![f.clone()]);
            }
        }
    }
    Ok(found)
}

/// The commit reachable from `head` that carries another copy of `sha`'s mainline commit, with
/// that mainline sha: `sha`'s provenance lines (and its own sha) looked up in the provenance cache
/// of earlier surveys. `None` without a cache, or when no copy is reachable from `head`. Read
/// without the survey lock: the cache files are only appended to.
pub fn carried_in(repo: &Path, head: &str, sha: &str) -> Option<(String, String)> {
    let file = crate::git::common_dir(repo)
        .ok()?
        .join("benos-kernel-tool")
        .join("survey")
        .join(PROV_FILE);
    let message = crate::git::message(repo, sha).ok()?;
    let own = crate::git::resolve(repo, sha).ok()?;
    let keys: Vec<String> = from_message(&message)
        .upstream_shas
        .into_iter()
        .chain(std::iter::once(own.clone()))
        .collect();
    let index = by_mainline(&file)?;
    for k in &keys {
        for t in index.get(k).into_iter().flatten() {
            if *t != own && crate::git::is_ancestor(repo, t, head).unwrap_or(false) {
                return Some((t.clone(), k.clone()));
            }
        }
    }
    None
}

/// The commit reachable from `head` that carries `sha`'s change under another sha: the copy the
/// provenance cache names (`carried_in`), else a commit outside `sha`'s own history whose message
/// holds `(cherry picked from commit <sha>)` or the tool's `bkt-stack <short sha>` trailer.
/// `None` when the tree carries no copy that says where it came from.
pub fn tree_copy(repo: &Path, head: &str, sha: &str) -> Option<String> {
    if let Some((t, _)) = carried_in(repo, head, sha) {
        return Some(t);
    }
    let full = crate::git::resolve(repo, sha).ok()?;
    let out = crate::git::git_out(
        repo,
        &[
            "log",
            "-1",
            "--format=%H",
            "--fixed-strings",
            &format!("--grep=(cherry picked from commit {full})"),
            &format!("--grep=bkt-stack {}", &full[..12]),
            head,
            &format!("^{full}"),
        ],
    )
    .ok()?;
    let t = out.trim();
    (t.len() == 40).then(|| t.to_string())
}

/// The provenance cache file read as mainline sha to the commits naming it. Kept in memory per
/// file and re-read when the file has grown, so a sweep asking per candidate reads it once.
fn by_mainline(file: &Path) -> Option<std::sync::Arc<HashMap<String, Vec<String>>>> {
    type Index = (PathBuf, u64, std::sync::Arc<HashMap<String, Vec<String>>>);
    static CACHE: Mutex<Option<Index>> = Mutex::new(None);
    let len = std::fs::metadata(file).ok()?.len();
    let mut guard = CACHE.lock().ok()?;
    if let Some((p, l, idx)) = guard.as_ref() {
        if p == file && *l == len {
            return Some(idx.clone());
        }
    }
    let mut idx: HashMap<String, Vec<String>> = HashMap::new();
    for line in read_lines(file) {
        let mut f = line.split(' ');
        let Some(t) = f.next().filter(|s| s.len() == 40) else {
            continue;
        };
        for u in f {
            idx.entry(u.to_string()).or_default().push(t.to_string());
        }
    }
    let idx = std::sync::Arc::new(idx);
    *guard = Some((file.to_path_buf(), len, idx.clone()));
    Some(idx)
}

/// Upstream commits (`base..upstream`) that name a mainline commit through a provenance line when
/// the base's history holds another commit naming the same one (from the provenance cache, kept to
/// commits reachable from `base`). Upstream sha to (base commit, mainline sha). A commit whose own
/// sha is named counts too: an upstream row may be the mainline commit itself.
pub fn same_origin(
    repo: &Path,
    base: &str,
    upstream: &str,
    cache: &Cache,
    jobs: usize,
) -> Result<HashMap<String, (String, String)>> {
    // Mainline sha to the scanned commits naming it.
    let mut by_mainline: HashMap<&str, Vec<&str>> = HashMap::new();
    for (sha, ups) in &cache.prov {
        for u in ups {
            by_mainline
                .entry(u.as_str())
                .or_default()
                .push(sha.as_str());
        }
    }
    let rows = rev_list(repo, &[upstream, &format!("^{base}")])?;
    let row_prov = parallel(&rows, jobs, |chunk| provenance_of(repo, chunk))?;
    // Each upstream row's keys: the mainline shas it names, and its own sha.
    let mut wanted: Vec<(String, String, String)> = Vec::new();
    for row in &rows {
        let named = row_prov.get(row).cloned().unwrap_or_default();
        for key in named.iter().chain(std::iter::once(row)) {
            for t in by_mainline.get(key.as_str()).into_iter().flatten() {
                if *t != row {
                    wanted.push((row.clone(), t.to_string(), key.clone()));
                }
            }
        }
    }
    let candidates: HashSet<String> = wanted.iter().map(|(_, t, _)| t.clone()).collect();
    let in_base = crate::git::ancestors_among(repo, base, &candidates)?;
    let mut out = HashMap::new();
    for (row, t, key) in wanted {
        if in_base.contains(&t) {
            out.entry(row).or_insert((t, key));
        }
    }
    Ok(out)
}

/// CVE introducers and fixes in the whole history of `base`: commits the index names by their
/// own sha, and commits whose provenance lines name a sha it names.
fn tree_cves(
    repo: &Path,
    base: &str,
    index: &CveIndex,
    cache: &mut Cache,
    jobs: usize,
) -> Result<HashMap<String, TreeHit>> {
    let mut hits: HashMap<String, TreeHit> = HashMap::new();
    let mut child = crate::git::cmd(repo)
        .args(["rev-list", "--no-merges", base])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("spawning git rev-list for the base history")?;
    let stdout = child.stdout.take().context("rev-list pipe")?;
    for line in BufReader::new(stdout).lines() {
        let sha = line?.trim().to_ascii_lowercase();
        let key = [sha.clone()];
        let (mut fixes, mut introduces) = (index.fixes(&key), index.introduces(&key));
        // Provenance entries count only for commits in this base's history.
        if let Some(ups) = cache.prov.get(&sha) {
            for c in index.fixes(ups) {
                if !fixes.contains(&c) {
                    fixes.push(c);
                }
            }
            for c in index.introduces(ups) {
                if !introduces.contains(&c) {
                    introduces.push(c);
                }
            }
        }
        if !fixes.is_empty() || !introduces.is_empty() {
            hits.insert(
                sha,
                TreeHit {
                    fixes,
                    introduces,
                    paths: Vec::new(),
                },
            );
        }
    }
    let _ = child.wait();
    let shas: Vec<String> = hits.keys().cloned().collect();
    cache.paths_for(repo, &shas, jobs)?;
    for (sha, hit) in hits.iter_mut() {
        if let Some(p) = cache.paths.get(sha) {
            hit.paths = p.clone();
        }
    }
    Ok(hits)
}
