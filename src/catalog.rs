// The commit catalog the browser reads: every commit around the current base, joined with a sweep's
// results.
//
// The catalog is ordered newest first, as a log is read. Its upper part is the upstream range
// `base..upstream` (the commits not yet in the tree, the candidate set); its lower part is the history
// of the base itself. The boundary between the two is the base, which is where the browser centres.
//
// The two parts are read differently. The upstream range is bounded by the distance between the base and
// the upstream tip, and one `rev-list` of tens of thousands of commits (sha, time, subject) is a few
// megabytes read in well under a second, so it is read whole. The history below the base runs back to
// the start of the kernel, so it is streamed from a `git log` pipe in chunks of `HISTORY_CHUNK` as the
// reader asks for more, after the lazy reader of gitomic's file-history browser.
//
// Upstream rows carry the sweep record for their sha when the results file has one. A row without a
// record has not been swept yet. History rows carry no record: they are already in the tree.

use anyhow::{bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Stdio};

use crate::git;
use crate::results::{self, Record, Status};

/// Commits read from the history pipe per request.
pub const HISTORY_CHUNK: usize = 500;

/// Which side of the base a row lies on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// In `base..upstream`: a candidate not yet in the tree.
    Upstream,
    /// Reachable from the base: already in the tree.
    History,
}

/// One commit in the catalog.
#[derive(Debug, Clone)]
pub struct Row {
    pub sha: String,
    pub when: i64,
    pub subject: String,
    pub side: Side,
    /// The sweep record for this commit, when the results hold one.
    pub record: Option<Record>,
    /// Whether the commit touches a file the build compiles: `None` until known (no compiled set, or
    /// the changed paths not read yet).
    pub relevant: Option<bool>,
    /// CVEs the commit fixes: from its record, or from the catalog's CVE index for rows without one.
    pub cve_fixes: Vec<String>,
    /// CVEs the commit introduces, from the same sources.
    pub cve_introduces: Vec<String>,
    /// Whether a commit in the base says where the change stands, overriding side and record:
    /// `Some(true)` when a `(cherry picked from commit <sha>)` trailer carries it in under another sha,
    /// `Some(false)` when a `This reverts commit <sha>.` body takes it out. `None` when nothing says.
    pub in_tree: Option<bool>,
}

/// What a row means for the tree, in one word: the browser's colour and the list's state column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum State {
    /// Introduces a CVE, is in the tree, and nothing in range fixes it: revert it.
    CveToRevert,
    /// Introduces a CVE and is in the tree; an upstream commit not yet in the tree fixes it.
    CveOnTree,
    /// Fixes a CVE and is not in the tree yet.
    CveFix,
    /// A CVE fix in the tree, or a CVE introducer whose fix is in the tree.
    CvePatched,
    /// Swept: applies and builds on the base.
    Green,
    /// Checked: applies cleanly on the base, not built. A build candidate for the next batch.
    Applies,
    /// Swept: does not apply.
    Conflict,
    /// Swept: applies but the build breaks or times out.
    Breaks,
    /// Not swept yet.
    Unprocessed,
    /// In the tree (history below the base, swept as already applied, or cherry-picked into it).
    OnTree,
    /// In the base's history, but a later commit in the base reverts it.
    Reverted,
    /// Touches nothing the build compiles, or swept as irrelevant.
    Irrelevant,
    /// The sweep recorded an error.
    Error,
}

impl State {
    /// Whether a row in this state asks for something: a CVE to deal with, a verdict to act on
    /// (builds, conflict, breaks), or a commit not swept yet. In-tree, patched, reverted, irrelevant
    /// and error rows do not.
    pub fn is_actionable(self) -> bool {
        matches!(
            self,
            State::CveToRevert
                | State::CveOnTree
                | State::CveFix
                | State::Green
                | State::Applies
                | State::Conflict
                | State::Breaks
                | State::Unprocessed
        )
    }

    /// Every state, in legend order.
    pub const ALL: [State; 13] = [
        State::CveToRevert,
        State::CveOnTree,
        State::CveFix,
        State::CvePatched,
        State::Green,
        State::Applies,
        State::Conflict,
        State::Breaks,
        State::Unprocessed,
        State::OnTree,
        State::Reverted,
        State::Irrelevant,
        State::Error,
    ];

    /// Short label for the list column (at most 8 characters).
    pub fn label(self) -> &'static str {
        match self {
            State::CveToRevert => "CVE-REV",
            State::CveOnTree => "CVE-OPEN",
            State::CveFix => "CVE-FIX",
            State::CvePatched => "CVE-OK",
            State::Green => "green",
            State::Applies => "applies",
            State::Conflict => "conflict",
            State::Breaks => "breaks",
            State::Unprocessed => "-",
            State::OnTree => "tree",
            State::Reverted => "reverted",
            State::Irrelevant => "irrel",
            State::Error => "error",
        }
    }

    /// The state with this list label or legend name (case-insensitive), for `--state`.
    pub fn parse(s: &str) -> Option<State> {
        let s = s.trim().to_ascii_lowercase();
        State::ALL.into_iter().find(|st| {
            st.label().to_ascii_lowercase() == s || st.describe().0.to_ascii_lowercase() == s
        })
    }

    /// Name and meaning, for the legend and help.
    pub fn describe(self) -> (&'static str, &'static str) {
        match self {
            State::CveToRevert => (
                "CVE to revert",
                "in the tree, introduces a CVE, no fix in range: revert it",
            ),
            State::CveOnTree => (
                "CVE on tree",
                "in the tree, introduces a CVE; a fix is upstream: pick the fix",
            ),
            State::CveFix => ("CVE fix", "fixes a CVE, not in the tree yet: pick it"),
            State::CvePatched => (
                "CVE patched",
                "a CVE fix in the tree, or an introducer whose fix is in the tree",
            ),
            State::Green => ("green", "applies and builds on the base"),
            State::Applies => (
                "applies",
                "build candidate: applies cleanly on the base, not built yet",
            ),
            State::Conflict => ("conflict", "does not apply on the base"),
            State::Breaks => ("breaks", "applies, but the build breaks or times out"),
            State::Unprocessed => ("unprocessed", "not swept yet"),
            State::OnTree => ("on tree", "already in the tree"),
            State::Reverted => (
                "reverted",
                "in history, but a later commit in the tree reverts it",
            ),
            State::Irrelevant => (
                "irrelevant",
                "touches nothing this build compiles (no effect on the device)",
            ),
            State::Error => ("error", "the sweep hit an error on it"),
        }
    }
}

/// A commit related to a row (see `Catalog::related`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Related {
    /// How it relates (`upstream fix for CVE-…`, `introduced CVE-…`, …).
    pub why: String,
    pub sha: String,
    /// Its row, when loaded (history deeper than the rows read so far is not).
    pub idx: Option<usize>,
}

/// What the catalog knows about one CVE across its rows.
#[derive(Debug, Clone, Default)]
pub struct CveFacts {
    /// Rows introducing it that are in the tree.
    pub introduced_present: Vec<usize>,
    /// Rows fixing it that are in the tree.
    pub fixed_present: Vec<usize>,
    /// Upstream rows fixing it that are not in the tree.
    pub fix_available: Vec<usize>,
    /// Commits in the base's history, not read as rows yet, that introduce it (from the survey);
    /// those known to touch no compiled file are left out.
    pub introduced_deep: Vec<String>,
    /// Commits in the base's history, not read as rows yet, that fix it (from the survey).
    pub fixed_deep: Vec<String>,
    /// Whether the vulnerable code is in the base, judged from the CVE record's introducing commits
    /// (an ancestor of the base, or present since before git history). `None` when not worked out (no
    /// CVE index, or no fix available to judge).
    pub in_base: Option<bool>,
}

impl Row {
    /// The first twelve characters of the sha.
    pub fn short(&self) -> &str {
        crate::git::short(&self.sha)
    }

    /// The record's status, if swept.
    pub fn status(&self) -> Option<&Status> {
        self.record.as_ref().map(|r| &r.status)
    }

    /// Whether the commit fixes a CVE.
    pub fn fixes_cve(&self) -> bool {
        !self.cve_fixes.is_empty()
    }

    /// Whether the commit introduces a CVE.
    pub fn introduces_cve(&self) -> bool {
        !self.cve_introduces.is_empty()
    }

    /// Whether the change is in the tree: what a cherry-pick or revert in the base says, else history
    /// below the base, or swept as already applied (an upstream commit the tree carries under another
    /// sha).
    pub fn present(&self) -> bool {
        self.in_tree.unwrap_or_else(|| {
            self.side == Side::History || matches!(self.status(), Some(Status::AlreadyApplied))
        })
    }

    /// Whether the change cannot matter to this build.
    pub fn irrelevant(&self) -> bool {
        self.relevant == Some(false) || matches!(self.status(), Some(Status::Irrelevant))
    }

    /// Whether the subject is a revert (`Revert "…"`, with or without an ANDROID:/UPSTREAM: prefix).
    pub fn is_revert(&self) -> bool {
        self.subject.contains("Revert \"")
    }

    /// Whether the sweep settled the commit as needing nothing: already applied or irrelevant.
    pub fn is_settled(&self) -> bool {
        matches!(
            self.status(),
            Some(Status::AlreadyApplied) | Some(Status::Irrelevant)
        )
    }

    /// Whether the sweep reached the commit but it could not be taken as is.
    pub fn is_blocked(&self) -> bool {
        matches!(
            self.status(),
            Some(Status::Conflict) | Some(Status::BuildBreaks) | Some(Status::BuildTimeout)
        )
    }
}

/// The streaming reader for history below the base.
struct HistoryReader {
    child: Child,
    lines: BufReader<ChildStdout>,
}

impl Drop for HistoryReader {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The catalog: upstream rows (newest first), then the history rows read so far (newest first).
pub struct Catalog {
    pub repo: PathBuf,
    pub base: String,
    pub upstream: String,
    /// The upstream ref as given (a branch name, for display), next to its resolved sha.
    pub upstream_name: String,
    pub rows: Vec<Row>,
    /// Index of the first history row, i.e. the base commit itself; equal to the number of upstream rows.
    pub base_index: usize,
    history: Option<HistoryReader>,
    history_done: bool,
    /// The build's compiled file set, when loaded; drives `Row::relevant`.
    compiled: Option<std::collections::HashSet<String>>,
    /// Counts loads of a compiled set, so a reader of relevance can tell one set from the next.
    compiled_gen: u64,
    /// CVE index, when loaded; annotates rows without a record (unswept upstream, history).
    cves: Option<crate::annotate::CveIndex>,
    /// Per-CVE facts over the loaded rows; rebuilt whenever rows or annotations change.
    census: HashMap<String, CveFacts>,
    /// Cache of `CveFacts::in_base` per CVE; the base does not change within a catalog.
    in_base: HashMap<String, Option<bool>>,
    /// The results file joined, kept so the upstream side can be re-read for another ref.
    results: Option<PathBuf>,
    /// What the base's own commits say about other commits (see `Row::in_tree`), by sha.
    tree_marks: HashMap<String, bool>,
    /// The last survey applied (see `crate::survey`), for the base and upstream loaded.
    survey: Option<crate::survey::Survey>,
    /// A high-water mark set by hand (an upstream sha), in place of the derived one.
    marker: Option<String>,
}

/// The `git log` / `rev-list` format the catalog parses: sha, committer time, subject.
const FORMAT: &str = "--format=%H%x1f%ct%x1f%s";

fn parse_line(line: &str, side: Side) -> Option<Row> {
    let mut f = line.splitn(3, '\u{1f}');
    let sha = f.next()?.trim();
    if sha.len() < 40 {
        return None;
    }
    let when = f.next()?.parse().ok()?;
    let subject = f.next().unwrap_or("").to_string();
    Some(Row {
        sha: sha.to_string(),
        when,
        subject,
        side,
        record: None,
        relevant: None,
        cve_fixes: Vec::new(),
        cve_introduces: Vec::new(),
        in_tree: None,
    })
}

impl Catalog {
    /// Read the upstream range `base..upstream` (merges excluded), join it with the records of
    /// `results` when given, and prepare the history stream below the base. No history is read until
    /// `load_history` is called.
    pub fn open(
        repo: &Path,
        base: &str,
        upstream: &str,
        results: Option<&Path>,
    ) -> Result<Catalog> {
        let base_sha =
            git::resolve(repo, base).with_context(|| format!("resolving base {base}"))?;
        let up_sha = git::resolve(repo, upstream)
            .with_context(|| format!("resolving upstream {upstream}"))?;
        let mut rows = upstream_rows(repo, &base_sha, &up_sha, results)?;
        let tree_marks = tree_marks(repo, &base_sha, &up_sha)?;
        for r in &mut rows {
            r.in_tree = tree_marks.get(&r.sha).copied();
        }
        let base_index = rows.len();
        Ok(Catalog {
            repo: repo.to_path_buf(),
            base: base_sha,
            upstream: up_sha,
            upstream_name: upstream.to_string(),
            rows,
            base_index,
            history: None,
            history_done: false,
            compiled: None,
            compiled_gen: 0,
            cves: None,
            census: HashMap::new(),
            in_base: HashMap::new(),
            results: results.map(Path::to_path_buf),
            tree_marks,
            survey: None,
            marker: None,
        }
        .with_census())
    }

    /// Move the base to `base` and join `results` (the run for the new base, which need not exist yet).
    /// The upstream side and the base's history are read again for the new base; the upstream ref, the
    /// compiled set, and the CVE index carry over.
    pub fn set_base(&mut self, base: &str, results: Option<&Path>) -> Result<()> {
        let mut next = Catalog::open(&self.repo, base, &self.upstream_name, results)?;
        if let Some(set) = self.compiled.take() {
            next.set_compiled(set);
        }
        if let Some(idx) = self.cves.take() {
            next.set_cve_index(idx)?;
        }
        *self = next;
        Ok(())
    }

    /// The results file joined, if any.
    pub fn results_path(&self) -> Option<&Path> {
        self.results.as_deref()
    }

    /// Re-read the records from `path` (and join it from now on): upstream rows take the new records,
    /// their CVE lists, and relevance from the compiled set; the census is rebuilt.
    pub fn reload_records(&mut self, path: &Path) -> Result<()> {
        let records: HashMap<String, Record> = if path.exists() {
            results::load(path)?
        } else {
            HashMap::new()
        };
        self.results = Some(path.to_path_buf());
        for row in self.rows[..self.base_index].iter_mut() {
            if let Some(rec) = records.get(&row.sha) {
                row.cve_fixes = rec.cve_fixes.clone();
                row.cve_introduces = rec.cve_introduces.clone();
                if let Some(set) = &self.compiled {
                    if !rec.changed_paths.is_empty() {
                        row.relevant = Some(rec.changed_paths.iter().any(|p| set.contains(p)));
                    }
                }
                row.record = Some(rec.clone());
            }
        }
        // The record lists just replaced the index's; the loaded index is applied to them again.
        if self.cves.is_some() {
            let todo: Vec<usize> = (0..self.base_index)
                .filter(|&i| self.rows[i].record.is_some())
                .collect();
            self.annotate(&todo)?;
        }
        self.rebuild_census();
        Ok(())
    }

    /// Re-read the upstream side for another upstream ref (the loaded history, the compiled set, and the
    /// CVE index are kept). Records are re-joined from the same results file.
    pub fn set_upstream(&mut self, upstream: &str) -> Result<()> {
        let up_sha = git::resolve(&self.repo, upstream)
            .with_context(|| format!("resolving upstream {upstream}"))?;
        let mut rows = upstream_rows(&self.repo, &self.base, &up_sha, self.results.as_deref())?;
        self.tree_marks = tree_marks(&self.repo, &self.base, &up_sha)?;
        for r in &mut rows {
            r.in_tree = self.tree_marks.get(&r.sha).copied();
        }
        let history = self.rows.split_off(self.base_index);
        self.base_index = rows.len();
        self.rows = rows;
        self.rows.extend(history);
        self.upstream = up_sha;
        self.upstream_name = upstream.to_string();
        // The survey and a hand-set mark were for the old range.
        self.survey = None;
        self.marker = None;
        if let Some(set) = self.compiled.take() {
            self.set_compiled(set);
        }
        if self.cves.is_some() {
            let todo: Vec<usize> = (0..self.base_index).collect();
            self.annotate(&todo)?;
        }
        self.in_base.clear();
        self.rebuild_census();
        Ok(())
    }
}

/// What the base's own commits since its merge base with `upstream` say about other commits: a
/// `(cherry picked from commit X)` trailer (or an old `bkt-stack <short X>` subject) marks X as in the tree, a `This reverts commit X.` body marks
/// X as out of it. Commits are taken oldest first so the latest word stands. A revert of a cherry-pick
/// also takes out the upstream commit it carried, and a revert of a revert puts the reverted commit
/// back. No merge base (unrelated histories) gives an empty map.
fn tree_marks(repo: &Path, base_sha: &str, up_sha: &str) -> Result<HashMap<String, bool>> {
    let mut marks = HashMap::new();
    let Ok(mb) = git::merge_base(repo, base_sha, up_sha) else {
        return Ok(marks);
    };
    let out = crate::git::cmd(repo)
        .args([
            "log",
            "--reverse",
            "--no-merges",
            "--format=%x1e%H%x1f%B",
            "-E",
            "--grep=^\\(cherry picked from commit [0-9a-f]{40}\\)",
            "--grep=^This reverts commit [0-9a-f]{40}",
            "--grep=^bkt-stack [0-9a-f]{12}$",
        ])
        .arg(format!("{mb}..{base_sha}"))
        .output()
        .context("spawning git log for cherry-pick and revert trailers")?;
    if !out.status.success() {
        bail!(
            "git log {mb}..{base_sha} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let text = String::from_utf8_lossy(&out.stdout);
    // Stack commits integrate made before it kept a trailer name their source by short sha only
    // (`bkt-stack <12 hex>`); resolve those once, up front, so they count as cherry-picks below.
    let shorts: Vec<String> = text
        .split('\u{1e}')
        .filter_map(|e| e.split_once('\u{1f}'))
        .filter_map(|(_, body)| crate::annotate::bkt_stack_short(body))
        .map(str::to_string)
        .collect();
    let stack_src = if shorts.is_empty() {
        HashMap::new()
    } else {
        git::resolve_shorts(repo, &shorts)?
    };
    // A commit in the base and the upstream commit it carries (a cherry-pick), or the commit it
    // reverts (a revert).
    let mut carries: HashMap<String, String> = HashMap::new();
    let mut reverts: HashMap<String, String> = HashMap::new();
    for entry in text.split('\u{1e}').filter(|e| !e.trim().is_empty()) {
        let Some((sha, body)) = entry.split_once('\u{1f}') else {
            continue;
        };
        let sha = sha.trim().to_string();
        if let Some(x) = crate::annotate::bkt_stack_short(body).and_then(|s| stack_src.get(s)) {
            marks.insert(x.clone(), true);
            carries.insert(sha.clone(), x.clone());
            continue;
        }
        for line in body.lines() {
            let line = line.trim();
            if let Some(x) = sha_after(line, "(cherry picked from commit ") {
                marks.insert(x.clone(), true);
                carries.insert(sha.clone(), x);
            } else if let Some(x) = sha_after(line, "This reverts commit ") {
                marks.insert(x.clone(), false);
                if let Some(up) = carries.get(&x) {
                    marks.insert(up.clone(), false);
                }
                if let Some(back) = reverts.get(&x).cloned() {
                    marks.insert(back.clone(), true);
                    if let Some(up) = carries.get(&back) {
                        marks.insert(up.clone(), true);
                    }
                }
                reverts.insert(sha.clone(), x);
            }
        }
    }
    Ok(marks)
}

/// The 40-hex sha right after `prefix` at the start of `line`.
pub fn sha_after(line: &str, prefix: &str) -> Option<String> {
    let rest = line.strip_prefix(prefix)?;
    let sha = rest.get(..40)?;
    sha.chars()
        .all(|c| c.is_ascii_hexdigit())
        .then(|| sha.to_ascii_lowercase())
}

/// The upstream rows `base..upstream`, newest first, merges excluded, joined with `results`.
fn upstream_rows(
    repo: &Path,
    base_sha: &str,
    up_sha: &str,
    results: Option<&Path>,
) -> Result<Vec<Row>> {
    let out = crate::git::cmd(repo)
        .args(["log", "--no-merges", FORMAT])
        .arg(format!("{base_sha}..{up_sha}"))
        .output()
        .context("spawning git log for the upstream range")?;
    if !out.status.success() {
        bail!(
            "git log {base_sha}..{up_sha} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let records: HashMap<String, Record> = match results {
        Some(p) if p.exists() => results::load(p)?,
        _ => HashMap::new(),
    };
    let mut rows: Vec<Row> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| parse_line(l, Side::Upstream))
        .collect();
    for row in &mut rows {
        row.record = records.get(&row.sha).cloned();
        if let Some(rec) = &row.record {
            row.cve_fixes = rec.cve_fixes.clone();
            row.cve_introduces = rec.cve_introduces.clone();
        }
    }
    Ok(rows)
}

impl Catalog {
    /// Load the build's compiled file set and mark every row whose changed paths are already known (from
    /// its record) as relevant or not. Other rows are resolved on demand by `resolve_relevance`.
    pub fn set_compiled(&mut self, set: std::collections::HashSet<String>) {
        for r in &mut self.rows {
            r.relevant = r
                .record
                .as_ref()
                .filter(|rec| !rec.changed_paths.is_empty())
                .map(|rec| rec.changed_paths.iter().any(|p| set.contains(p)));
        }
        self.compiled = Some(set);
        self.compiled_gen += 1;
    }

    /// Which compiled set is loaded: changes with every `set_compiled`, `clear_compiled` and base
    /// or upstream change (those rebuild the rows).
    pub fn relevance_key(&self) -> (String, String, u64, bool) {
        (
            self.base.clone(),
            self.upstream.clone(),
            self.compiled_gen,
            self.compiled.is_some(),
        )
    }

    /// Drop the compiled set (it no longer matches the build configuration): every row's relevance
    /// is unknown again until a new set is loaded.
    pub fn clear_compiled(&mut self) {
        for r in &mut self.rows {
            r.relevant = None;
        }
        self.compiled = None;
        self.compiled_gen += 1;
    }

    /// Load a CVE index and annotate every loaded row, swept or not. A record's CVE lists are what the
    /// sweep saw with the index it had (none, when it ran without `--vulns-dir`); the loaded index adds
    /// to them, so a vulns checkout added after the sweep applies to the swept rows without building
    /// anything again. History rows read later are annotated as they arrive.
    pub fn set_cve_index(&mut self, idx: crate::annotate::CveIndex) -> Result<()> {
        self.cves = Some(idx);
        let todo: Vec<usize> = (0..self.rows.len()).collect();
        self.annotate(&todo)?;
        self.rebuild_census();
        Ok(())
    }

    /// Whether a CVE index is loaded.
    pub fn has_cves(&self) -> bool {
        self.cves.is_some()
    }

    /// Annotate rows `idxs` from their commit messages in one `git log --no-walk --stdin` pass.
    fn annotate(&mut self, idxs: &[usize]) -> Result<()> {
        let Some(index) = &self.cves else {
            return Ok(());
        };
        if idxs.is_empty() {
            return Ok(());
        }
        let mut child = crate::git::cmd(&self.repo)
            .args([
                "log",
                "--no-walk=unsorted",
                "--stdin",
                "--format=%H%x1f%B%x1e",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("spawning git log for CVE annotation")?;
        let mut stdin = child.stdin.take().context("annotation stdin")?;
        let shas: String = idxs
            .iter()
            .map(|&i| format!("{}\n", self.rows[i].sha))
            .collect();
        let writer = std::thread::spawn(move || {
            use std::io::Write;
            let _ = stdin.write_all(shas.as_bytes());
        });
        let out = child.wait_with_output().context("reading CVE annotation")?;
        let _ = writer.join();
        let by_sha: HashMap<&str, usize> = idxs
            .iter()
            .map(|&i| (self.rows[i].sha.as_str(), i))
            .collect();
        let mut found: Vec<(usize, Vec<String>, Vec<String>)> = Vec::new();
        for rec in String::from_utf8_lossy(&out.stdout).split('\u{1e}') {
            let rec = rec.trim_start_matches('\n');
            let Some((sha, body)) = rec.split_once('\u{1f}') else {
                continue;
            };
            let Some(&i) = by_sha.get(sha.trim()) else {
                continue;
            };
            let ann = crate::annotate::from_message(body);
            let mut lookup = Vec::with_capacity(ann.upstream_shas.len() + 1);
            lookup.push(sha.trim().to_ascii_lowercase());
            lookup.extend(ann.upstream_shas);
            found.push((i, index.fixes(&lookup), index.introduces(&lookup)));
        }
        // The index adds to what the row already carries (its record's lists); it removes nothing.
        for (i, fixes, intro) in found {
            let row = &mut self.rows[i];
            for c in fixes {
                if !row.cve_fixes.contains(&c) {
                    row.cve_fixes.push(c);
                }
            }
            for c in intro {
                if !row.cve_introduces.contains(&c) {
                    row.cve_introduces.push(c);
                }
            }
        }
        Ok(())
    }

    fn with_census(mut self) -> Self {
        self.rebuild_census();
        self
    }

    /// Recompute the per-CVE facts from the loaded rows.
    pub fn rebuild_census(&mut self) {
        let mut census: HashMap<String, CveFacts> = HashMap::new();
        for (i, r) in self.rows.iter().enumerate() {
            let present = r.present();
            for c in &r.cve_introduces {
                if present {
                    census
                        .entry(c.clone())
                        .or_default()
                        .introduced_present
                        .push(i);
                } else {
                    census.entry(c.clone()).or_default();
                }
            }
            for c in &r.cve_fixes {
                let f = census.entry(c.clone()).or_default();
                if present {
                    f.fixed_present.push(i);
                } else if r.side == Side::Upstream {
                    f.fix_available.push(i);
                }
            }
        }
        // Survey hits in history rows not read yet count as in the tree, without a row index.
        if let Some(sv) = &self.survey {
            let loaded: HashSet<&str> = self.rows.iter().map(|r| r.sha.as_str()).collect();
            for (sha, hit) in &sv.tree {
                if loaded.contains(sha.as_str()) {
                    continue;
                }
                let compiled = match (&self.compiled, hit.paths.is_empty()) {
                    (Some(set), false) => hit.paths.iter().any(|p| set.contains(p)),
                    _ => true,
                };
                for c in &hit.introduces {
                    let f = census.entry(c.clone()).or_default();
                    if compiled {
                        f.introduced_deep.push(sha.clone());
                    }
                }
                for c in &hit.fixes {
                    census
                        .entry(c.clone())
                        .or_default()
                        .fixed_deep
                        .push(sha.clone());
                }
            }
        }
        // Whether the vulnerable code is in the base matters only where a fix is on offer: it tells a fix
        // that closes a hole in this tree from one for code the tree never had. Each introducing commit
        // the CVE record names is judged as follows: a loaded row decides by whether its change is in
        // the tree (history, or swept as already applied); otherwise an ancestor of the base is in it.
        // Anything else is unknown rather than absent, since a vendor tree may carry the code under
        // another sha. A fix is declared moot only when every introducer is a pending upstream row.
        if let Some(index) = &self.cves {
            let by_sha: HashMap<&str, usize> = self
                .rows
                .iter()
                .enumerate()
                .map(|(i, r)| (r.sha.as_str(), i))
                .collect();
            // Introducers outside the loaded rows are tested for ancestry of the base all at once
            // (one history walk, cached per base on disk), not with one `git merge-base` each:
            // thousands of those, one after another, held up the browser's start.
            let mut unknown: HashSet<String> = HashSet::new();
            for (cve, f) in census.iter() {
                if f.fix_available.is_empty()
                    || !f.introduced_present.is_empty()
                    || !f.introduced_deep.is_empty()
                    || self.in_base.contains_key(cve)
                {
                    continue;
                }
                let (shas, forever) = index.introducers_of(cve);
                if !forever {
                    unknown.extend(
                        shas.iter()
                            .filter(|s| !by_sha.contains_key(s.as_str()))
                            .cloned(),
                    );
                }
            }
            let ancestors =
                git::ancestors_among(&self.repo, &self.base, &unknown).unwrap_or_default();
            for (cve, f) in census.iter_mut() {
                if f.fix_available.is_empty() {
                    continue;
                }
                if !f.introduced_present.is_empty() || !f.introduced_deep.is_empty() {
                    f.in_base = Some(true);
                    continue;
                }
                if let Some(&known) = self.in_base.get(cve) {
                    f.in_base = known;
                    continue;
                }
                let (shas, forever) = index.introducers_of(cve);
                let mut verdict = if forever || shas.is_empty() {
                    None
                } else {
                    Some(false)
                };
                if forever {
                    verdict = Some(true);
                } else {
                    for sha in shas {
                        match by_sha.get(sha.as_str()) {
                            Some(&i) if self.rows[i].present() => verdict = Some(true),
                            Some(_) => {}
                            None if ancestors.contains(sha) => verdict = Some(true),
                            None => {
                                if verdict == Some(false) {
                                    verdict = None;
                                }
                            }
                        }
                        if verdict == Some(true) {
                            break;
                        }
                    }
                }
                self.in_base.insert(cve.clone(), verdict);
                f.in_base = verdict;
            }
        }
        self.census = census;
    }

    /// What the catalog knows about `cve`.
    pub fn cve_facts(&self, cve: &str) -> Option<&CveFacts> {
        self.census.get(cve)
    }

    /// The upstream fixes in `f` that can matter to this build: those not known to touch only files
    /// the build does not compile. Without a compiled set every fix counts.
    pub fn compiled_fixes(&self, f: &CveFacts) -> Vec<usize> {
        f.fix_available
            .iter()
            .copied()
            .filter(|&j| !self.rows[j].irrelevant())
            .collect()
    }

    /// The CVE index, when loaded.
    pub fn cve_index(&self) -> Option<&crate::annotate::CveIndex> {
        self.cves.as_ref()
    }

    /// The `(base, upstream, CVE index loaded)` a survey is run for.
    pub fn survey_key(&self) -> (String, String, bool) {
        (
            self.base.clone(),
            self.upstream.clone(),
            self.cves.is_some(),
        )
    }

    /// Apply a survey: upstream rows the tree carries under another sha (patch-id match, or another
    /// copy of the same mainline commit) count as in the tree, unless a commit in the base says
    /// otherwise; CVE hits deeper in history join the census. Returns how many upstream rows were
    /// newly marked as in the tree.
    pub fn apply_survey(&mut self, survey: crate::survey::Survey) -> usize {
        let mut marked = 0;
        for row in self.rows[..self.base_index].iter_mut() {
            let carried =
                survey.equivalent.contains(&row.sha) || survey.carried_as.contains_key(&row.sha);
            if row.in_tree.is_none() && carried {
                row.in_tree = Some(true);
                marked += 1;
            }
        }
        for sha in survey.equivalent.iter().chain(survey.carried_as.keys()) {
            self.tree_marks.entry(sha.clone()).or_insert(true);
        }
        self.survey = Some(survey);
        self.in_base.clear();
        self.rebuild_census();
        marked
    }

    /// The subject of a loaded row, by sha.
    pub fn subject_of(&self, sha: &str) -> Option<String> {
        self.rows
            .iter()
            .find(|r| r.sha == sha)
            .map(|r| r.subject.clone())
    }

    /// The tree's copy of upstream commit `sha` found by mainline origin (`Survey::carried_as`):
    /// (tree commit, mainline sha).
    pub fn carried_as(&self, sha: &str) -> Option<&(String, String)> {
        self.survey.as_ref()?.carried_as.get(sha)
    }

    /// The survey applied, if any.
    pub fn survey(&self) -> Option<&crate::survey::Survey> {
        self.survey.as_ref()
    }

    /// CVEs introduced by commits in the tree (rows read or survey hits) and fixed by none there,
    /// that this build compiles: `(cve, introducing sha, CVE on tree | CVE to revert)`, sorted by
    /// CVE. A CVE whose upstream fixes all touch no compiled file is left out.
    pub fn tree_cves_open(&self) -> Vec<(String, String, State)> {
        let mut out = Vec::new();
        for (cve, f) in self.cves() {
            if !f.fixed_present.is_empty() || !f.fixed_deep.is_empty() {
                continue;
            }
            let state = if f.fix_available.is_empty() {
                State::CveToRevert
            } else if self.compiled_fixes(f).is_empty() {
                continue;
            } else {
                State::CveOnTree
            };
            let intro = f
                .introduced_present
                .iter()
                .filter(|&&i| !self.rows[i].irrelevant())
                .map(|&i| self.rows[i].sha.clone())
                .chain(f.introduced_deep.iter().cloned())
                .next();
            if let Some(sha) = intro {
                out.push((cve.clone(), sha, state));
            }
        }
        out
    }

    /// Set the high-water mark by hand to upstream row `idx`, or clear it (`None`) to use the
    /// derived one.
    pub fn set_marker(&mut self, idx: Option<usize>) {
        self.marker = idx
            .filter(|&i| i < self.base_index)
            .map(|i| self.rows[i].sha.clone());
    }

    /// Whether the high-water mark was set by hand.
    pub fn marker_is_manual(&self) -> bool {
        self.marker.is_some()
    }

    /// The tree's high-water mark: the newest upstream row the tree carries (in the tree by a
    /// cherry-pick trailer or patch-id match, or swept as already applied), unless one was set by
    /// hand. Upstream rows below it that the tree does not carry are the ones it passed over.
    pub fn high_water(&self) -> Option<usize> {
        if let Some(sha) = &self.marker {
            if let Some(i) = self.rows[..self.base_index]
                .iter()
                .position(|r| &r.sha == sha)
            {
                return Some(i);
            }
        }
        (0..self.base_index).find(|&i| self.rows[i].present())
    }

    /// The backlog: unprocessed upstream rows below the high-water mark, newest first. Empty with
    /// no mark.
    pub fn backlog(&self) -> Vec<usize> {
        let Some(hw) = self.high_water() else {
            return Vec::new();
        };
        (hw + 1..self.base_index)
            .filter(|&i| self.state(i) == State::Unprocessed)
            .collect()
    }

    /// Read history until the row for `sha` is loaded; its index, or `None` when the history ends
    /// without it.
    pub fn load_until(&mut self, sha: &str) -> Result<Option<usize>> {
        loop {
            if let Some(i) = self.rows.iter().position(|r| r.sha == sha) {
                return Ok(Some(i));
            }
            if self.load_history(HISTORY_CHUNK * 8)? == 0 {
                return Ok(None);
            }
        }
    }

    /// Every CVE the loaded rows mention, with its facts, sorted by id.
    pub fn cves(&self) -> Vec<(&String, &CveFacts)> {
        let mut v: Vec<_> = self.census.iter().collect();
        v.sort_by(|a, b| a.0.cmp(b.0));
        v
    }

    /// Whether every CVE row `idx` fixes is for code the base does not contain.
    pub fn fix_is_moot(&self, idx: usize) -> bool {
        let r = &self.rows[idx];
        r.fixes_cve()
            && !r.present()
            && r.cve_fixes
                .iter()
                .all(|c| self.census.get(c).is_some_and(|f| f.in_base == Some(false)))
    }

    /// Commits related to row `idx` through the CVEs it fixes or introduces, most useful first:
    /// upstream fixes not in the tree, then fixes in the tree, then the introducing commits, then
    /// other fixes of the same CVEs. Each commit appears once per reason.
    pub fn related(&self, idx: usize) -> Vec<Related> {
        let Some(r) = self.rows.get(idx) else {
            return Vec::new();
        };
        let mut groups: [Vec<(String, String)>; 4] = Default::default();
        let sha_of = |i: &usize| self.rows[*i].sha.clone();
        for c in &r.cve_introduces {
            let Some(f) = self.census.get(c) else {
                continue;
            };
            for s in f.fix_available.iter().map(sha_of) {
                groups[0].push((format!("upstream fix for {c}"), s));
            }
            let fixed = f
                .fixed_present
                .iter()
                .map(sha_of)
                .chain(f.fixed_deep.iter().cloned());
            for s in fixed {
                groups[1].push((format!("fixes {c} in the tree"), s));
            }
            let intro = f.introduced_present.iter().map(sha_of);
            for s in intro.chain(f.introduced_deep.iter().cloned()) {
                groups[2].push((format!("also introduces {c}"), s));
            }
        }
        for c in &r.cve_fixes {
            let Some(f) = self.census.get(c) else {
                continue;
            };
            let intro = f.introduced_present.iter().map(sha_of);
            for s in intro.chain(f.introduced_deep.iter().cloned()) {
                groups[2].push((format!("introduced {c}"), s));
            }
            let present = f
                .fixed_present
                .iter()
                .map(sha_of)
                .chain(f.fixed_deep.iter().cloned());
            for s in present {
                groups[1].push((format!("fixes {c} in the tree"), s));
            }
            for s in f.fix_available.iter().map(sha_of) {
                groups[3].push((format!("another upstream fix for {c}"), s));
            }
        }
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for (why, sha) in groups.into_iter().flatten() {
            if sha == r.sha || !seen.insert((why.clone(), sha.clone())) {
                continue;
            }
            let idx = self.rows.iter().position(|x| x.sha == sha);
            out.push(Related { why, sha, idx });
        }
        out
    }

    /// The state of row `idx` (see `State`).
    pub fn state(&self, idx: usize) -> State {
        let r = &self.rows[idx];
        if r.irrelevant() {
            return State::Irrelevant;
        }
        let present = r.present();
        if present && r.introduces_cve() {
            // A CVE whose every upstream fix touches no compiled file is in code this build does not
            // compile: it asks for nothing, as the fix itself (irrelevant) does. The row is irrelevant
            // when that holds for all its CVEs.
            let mut worst: Option<State> = None;
            for c in &r.cve_introduces {
                let st = match self.census.get(c) {
                    Some(f) if !f.fixed_present.is_empty() || !f.fixed_deep.is_empty() => {
                        Some(State::CvePatched)
                    }
                    Some(f) if !f.fix_available.is_empty() => {
                        if self.compiled_fixes(f).is_empty() {
                            None
                        } else {
                            Some(State::CveOnTree)
                        }
                    }
                    _ => Some(State::CveToRevert),
                };
                if let Some(st) = st {
                    worst = Some(worst.map_or(st, |w| w.min(st)));
                }
            }
            return worst.unwrap_or(State::Irrelevant);
        }
        if r.fixes_cve() {
            if present {
                return State::CvePatched;
            }
            // A fix for code the base never had changes nothing security-wise; it falls through to its
            // sweep state.
            let moot = r
                .cve_fixes
                .iter()
                .all(|c| self.census.get(c).is_some_and(|f| f.in_base == Some(false)));
            // Every CVE it fixes is already fixed in the tree by another commit (a backport under
            // another sha): nothing left for it to close.
            let closed = r.cve_fixes.iter().all(|c| {
                self.census
                    .get(c)
                    .is_some_and(|f| !f.fixed_present.is_empty() || !f.fixed_deep.is_empty())
            });
            if !moot && !closed {
                return State::CveFix;
            }
        }
        // An upstream commit carried in and reverted again is simply not in the tree: its sweep state
        // stands.
        match (r.in_tree, r.side) {
            (Some(true), _) => return State::OnTree,
            (Some(false), Side::History) => return State::Reverted,
            _ => {}
        }
        match (r.side, r.status()) {
            (Side::History, _) | (_, Some(Status::AlreadyApplied)) => State::OnTree,
            (_, Some(Status::Builds)) => State::Green,
            (_, Some(Status::Applies)) => State::Applies,
            (_, Some(Status::Conflict)) => State::Conflict,
            (_, Some(Status::BuildBreaks | Status::BuildTimeout)) => State::Breaks,
            (_, Some(Status::Error)) => State::Error,
            (_, Some(Status::Irrelevant)) => State::Irrelevant,
            (_, None) => State::Unprocessed,
        }
    }

    /// Whether a compiled set is loaded.
    pub fn has_compiled(&self) -> bool {
        self.compiled.is_some()
    }

    /// Settle `Row::relevant` for row `idx` by reading its changed paths from git, when a compiled set is
    /// loaded and the row is not settled yet. Returns the value.
    pub fn resolve_relevance(&mut self, idx: usize) -> Option<bool> {
        let set = self.compiled.as_ref()?;
        let row = self.rows.get(idx)?;
        if row.relevant.is_some() {
            return row.relevant;
        }
        let paths = crate::git::changed_paths(&self.repo, &row.sha).ok()?;
        let rel = paths.iter().any(|p| set.contains(p));
        self.rows[idx].relevant = Some(rel);
        Some(rel)
    }

    /// The shas of upstream rows whose relevance is not settled yet, when a compiled set is loaded:
    /// the rows `resolve_relevance` would otherwise settle one at a time as the cursor reaches them.
    pub fn unresolved_upstream(&self) -> Vec<String> {
        if self.compiled.is_none() {
            return Vec::new();
        }
        self.rows[..self.base_index]
            .iter()
            .filter(|r| r.relevant.is_none())
            .map(|r| r.sha.clone())
            .collect()
    }

    /// Settle relevance from changed paths read elsewhere (`git::changed_paths_many`), by sha. Rows
    /// already settled are left alone. Returns how many rows were found to touch no compiled file.
    pub fn apply_changed_paths(&mut self, paths: &HashMap<String, Vec<String>>) -> usize {
        let Some(set) = &self.compiled else {
            return 0;
        };
        let mut irrelevant = 0;
        for row in self.rows.iter_mut().filter(|r| r.relevant.is_none()) {
            if let Some(p) = paths.get(&row.sha) {
                let rel = p.iter().any(|p| set.contains(p));
                row.relevant = Some(rel);
                if !rel {
                    irrelevant += 1;
                }
            }
        }
        irrelevant
    }

    /// Settle relevance for rows `idxs` in one git pass (the rows on screen), so that a row's state
    /// does not change when the cursor first reaches it.
    pub fn resolve_relevance_many(&mut self, idxs: &[usize]) {
        if self.compiled.is_none() {
            return;
        }
        let shas: Vec<String> = idxs
            .iter()
            .filter_map(|&i| self.rows.get(i))
            .filter(|r| r.relevant.is_none())
            .map(|r| r.sha.clone())
            .collect();
        if shas.is_empty() {
            return;
        }
        if let Ok(map) = crate::survey::changed_paths_parallel(&self.repo, &shas) {
            self.apply_changed_paths(&map);
        }
    }

    /// Whether every history row has been read.
    pub fn history_done(&self) -> bool {
        self.history_done
    }

    /// Whether any history row not read yet could pass `filter`. History rows carry no sweep
    /// record, so a status filter admits none of them; their states are on-tree and reverted, plus
    /// the CVE states when a CVE index is loaded. When this is false the loaded list is already
    /// complete for the filter.
    pub fn history_can_match(&self, filter: &Filter) -> bool {
        if self.history_done || filter.status != StatusFilter::All {
            return false;
        }
        let cves = self.cves.is_some();
        if filter.cve_only && !cves {
            return false;
        }
        if let Some(states) = &filter.states {
            let reachable = [State::OnTree, State::Reverted].into_iter().chain(
                [State::CveToRevert, State::CveOnTree, State::CvePatched]
                    .into_iter()
                    .filter(|_| cves),
            );
            return reachable.into_iter().any(|st| states.contains(&st));
        }
        true
    }

    /// Read up to `want` more history rows. Returns the number added; zero once the history is exhausted.
    pub fn load_history(&mut self, want: usize) -> Result<usize> {
        if self.history_done {
            return Ok(0);
        }
        if self.history.is_none() {
            let mut child = crate::git::cmd(&self.repo)
                .args(["log", "--no-merges", FORMAT, &self.base])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .context("spawning git log for the base history")?;
            let stdout = child.stdout.take().context("history pipe")?;
            self.history = Some(HistoryReader {
                child,
                lines: BufReader::new(stdout),
            });
        }
        let reader = self.history.as_mut().expect("history reader set above");
        let mut added = 0;
        // Bytes, not `String`: commit subjects in old history may carry non-UTF-8 bytes (commits
        // recorded without an encoding header, e.g. Latin-1). `read_line` rejects the whole read
        // on such a line; a lossy decode keeps the row with U+FFFD in place of the bad bytes.
        let mut buf: Vec<u8> = Vec::new();
        while added < want {
            buf.clear();
            if reader.lines.read_until(b'\n', &mut buf)? == 0 {
                self.history_done = true;
                self.history = None;
                break;
            }
            let line = String::from_utf8_lossy(&buf);
            if let Some(mut row) = parse_line(line.trim_end_matches('\n'), Side::History) {
                row.in_tree = self.tree_marks.get(&row.sha).copied();
                self.rows.push(row);
                added += 1;
            }
        }
        if added > 0 && self.cves.is_some() {
            let new: Vec<usize> = (self.rows.len() - added..self.rows.len()).collect();
            self.annotate(&new)?;
            self.rebuild_census();
        }
        Ok(added)
    }

    /// The newest upstream row the sweep has a record for: where a sweep that stopped part-way, or
    /// that covered an older slice, left off. Unprocessed commits above it are still to sweep.
    pub fn last_processed(&self) -> Option<usize> {
        (0..self.base_index).find(|&i| self.rows[i].record.is_some())
    }

    /// The frontier: where the sweep left off, the oldest upstream row with no verdict (no record,
    /// and not already known to be in the tree or outside the compiled set). The sweep works
    /// oldest first, so every upstream row between the base and the frontier has been looked at;
    /// what it could not take there is listed by `skipped_notable`.
    pub fn frontier(&self) -> Option<usize> {
        (0..self.base_index).rev().find(|&i| {
            let r = &self.rows[i];
            r.record.is_none() && r.in_tree != Some(true) && r.relevant != Some(false)
        })
    }

    /// Upstream rows the sweep could not take (conflict, build break, timeout) that fix a CVE or
    /// are a revert: the patches left behind, newest first. Every upstream row counts: sweeps no
    /// longer climb from the base in one band (the backlog below the high-water mark, CVE fixes
    /// above it), so a cut at the frontier hid CVE fixes swept above it.
    pub fn skipped_notable(&self) -> Vec<usize> {
        (0..self.base_index)
            .filter(|&i| {
                let r = &self.rows[i];
                r.is_blocked() && (r.fixes_cve() || r.is_revert())
            })
            .collect()
    }

    /// The indices of the rows the filter admits, in catalog order.
    pub fn visible(&self, filter: &Filter) -> Vec<usize> {
        (0..self.rows.len())
            .filter(|&i| filter.admits(&self.rows[i]))
            .filter(|&i| {
                filter
                    .states
                    .as_ref()
                    .is_none_or(|set| set.contains(&self.state(i)))
            })
            .collect()
    }

    /// How many loaded rows are in each state.
    pub fn state_counts(&self) -> HashMap<State, usize> {
        let mut m = HashMap::new();
        for i in 0..self.rows.len() {
            *m.entry(self.state(i)).or_insert(0) += 1;
        }
        m
    }

    /// The index of the oldest loaded row dated on or after `ts` (a jump to a date in a newest-first
    /// list). Reads more history while every loaded row is still newer than `ts`. `None` when no row is
    /// that recent.
    pub fn index_at(&mut self, ts: i64) -> Result<Option<usize>> {
        loop {
            if let Some(i) = self.rows.iter().position(|r| r.when < ts) {
                return Ok(i.checked_sub(1));
            }
            if self.load_history(HISTORY_CHUNK)? == 0 {
                return Ok(self.rows.len().checked_sub(1));
            }
        }
    }
}

/// Which statuses a filter admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StatusFilter {
    /// Every row.
    #[default]
    All,
    /// Rows still needing a decision: builds, conflicts, build breaks and timeouts.
    Actionable,
    Builds,
    Conflict,
}

impl StatusFilter {
    /// The next filter in the cycle a single key steps through.
    pub fn next(self) -> StatusFilter {
        match self {
            StatusFilter::All => StatusFilter::Actionable,
            StatusFilter::Actionable => StatusFilter::Builds,
            StatusFilter::Builds => StatusFilter::Conflict,
            StatusFilter::Conflict => StatusFilter::All,
        }
    }
}

/// A combination of the browser's row filters. The default admits every row.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    pub status: StatusFilter,
    /// Only rows that fix or introduce a CVE.
    pub cve_only: bool,
    /// Hide rows the sweep settled (already applied, irrelevant).
    pub hide_settled: bool,
    /// Hide rows known not to touch the compiled set (rows not known yet stay).
    pub relevant_only: bool,
    /// When set, only rows in one of these states.
    pub states: Option<std::collections::BTreeSet<State>>,
    /// Case-insensitive substring over sha and subject.
    pub text: Option<String>,
    /// Inclusive lower bound on the commit time (unix seconds).
    pub since: Option<i64>,
    /// Exclusive upper bound on the commit time (unix seconds).
    pub until: Option<i64>,
    /// When set, only rows whose sha is in this set (the secure report's commits).
    pub only: Option<std::collections::BTreeSet<String>>,
}

impl Filter {
    pub fn admits(&self, r: &Row) -> bool {
        let status_ok = match self.status {
            StatusFilter::All => true,
            // A commit already in the tree is never a pick, whatever its sweep verdict was before
            // the tree came to carry it: it is left out of the pick-oriented filters.
            StatusFilter::Actionable => {
                !r.present() && (matches!(r.status(), Some(Status::Builds)) || r.is_blocked())
            }
            StatusFilter::Builds => !r.present() && matches!(r.status(), Some(Status::Builds)),
            StatusFilter::Conflict => matches!(r.status(), Some(Status::Conflict)),
        };
        if !status_ok {
            return false;
        }
        if self.cve_only && !(r.fixes_cve() || r.introduces_cve()) {
            return false;
        }
        if self.only.as_ref().is_some_and(|set| !set.contains(&r.sha)) {
            return false;
        }
        if self.hide_settled && r.is_settled() {
            return false;
        }
        if self.relevant_only && r.relevant == Some(false) {
            return false;
        }
        if let Some(t) = &self.text {
            let t = t.to_lowercase();
            if !r.sha.starts_with(&t) && !r.subject.to_lowercase().contains(&t) {
                return false;
            }
        }
        if self.since.is_some_and(|s| r.when < s) {
            return false;
        }
        if self.until.is_some_and(|u| r.when >= u) {
            return false;
        }
        true
    }
}

/// Parse `YYYY-MM-DD` to the unix time of its midnight UTC.
pub fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.trim().splitn(3, '-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: i64 = it.next()?.parse().ok()?;
    let d: i64 = it.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from the civil date (proleptic Gregorian), after Howard Hinnant's days_from_civil.
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400)
}

/// Format a unix time as `YYYY-MM-DD` (UTC); the inverse of `parse_date` at day resolution.
pub fn format_date(ts: i64) -> String {
    let z = ts.div_euclid(86_400) + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_round_trip() {
        assert_eq!(parse_date("1970-01-01"), Some(0));
        assert_eq!(parse_date("2000-03-01"), Some(951_868_800));
        assert_eq!(format_date(951_868_800), "2000-03-01");
        assert_eq!(format_date(parse_date("2026-12-02").unwrap()), "2026-12-02");
        assert_eq!(parse_date("2026-13-01"), None);
        assert_eq!(parse_date("nope"), None);
    }

    #[test]
    fn revert_detection_covers_prefixed_subjects() {
        let row = |s: &str| Row {
            sha: "0".repeat(40),
            when: 0,
            subject: s.to_string(),
            side: Side::Upstream,
            record: None,
            relevant: None,
            cve_fixes: Vec::new(),
            cve_introduces: Vec::new(),
            in_tree: None,
        };
        assert!(row("Revert \"bpf: x\"").is_revert());
        assert!(row("UPSTREAM: Revert \"bpf: x\"").is_revert());
        assert!(!row("bpf: revert a thing").is_revert());
    }
}
