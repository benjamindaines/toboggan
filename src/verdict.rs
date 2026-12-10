// The apply verdict: what a failed cherry-pick means, examined hunk by hunk.
//
// A cherry-pick reports only "applies" or "conflict". A conflict has three quite different causes,
// and only the last needs a hand merge:
//
//   1. The tree already carries the change. Vendor trees take upstream fixes inside squash
//      commits (MediaTek "patchback" commits touch thousands of files at once) or as a superset
//      written by a later commit, so neither the sha, nor a provenance line, nor the patch id
//      matches, and the pick conflicts against its own content.
//   2. The tree carries part of the change: some hunks are present, the rest apply or conflict.
//   3. The tree changed the same lines differently: a genuine conflict.
//
// Each hunk of the commit's diff is checked on its own against the work tree:
//
//   - present:  the hunk applies in reverse (`git apply --check --reverse`); the tree has it.
//   - moved:    the hunk's added lines are all in the file and its removed lines are not, but the
//               context differs; the tree has the content in another place or shape. Needs review.
//   - applies:  the hunk applies forward on its own.
//   - conflict: none of the above.
//
// For each conflicting or moved hunk the newest tree commit that added or removed its most
// distinctive line is looked up (`git log -G` on the exact line, limited to the hunk's file). When
// that commit is a fix (a `Fixes:` or `Cc: stable` trailer, or a CVE fix in the index), it is
// reported as the sibling that most likely supersedes the candidate. The finding is advisory: the
// verdict says "verify", it never drops a commit silently.

use std::collections::HashSet;
use std::io::Write as _;
use std::path::Path;
use std::process::Stdio;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::annotate::{self, CveIndex};
use crate::git;

/// How one hunk relates to the work tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HunkState {
    Present,
    Moved,
    Applies,
    Conflict,
}

/// One hunk of the examined diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hunk {
    pub file: String,
    /// The `@@ ... @@` line.
    pub header: String,
    pub state: HunkState,
    /// For a conflicting or moved hunk: the newest tree commit that changed its most distinctive
    /// line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sibling: Option<String>,
}

/// A tree commit named by a conflicting hunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sibling {
    pub sha: String,
    pub subject: String,
    /// Carries a `Fixes:` trailer.
    #[serde(default)]
    pub fix: bool,
    /// Carries a `Cc: stable` trailer.
    #[serde(default)]
    pub stable: bool,
    /// CVEs it fixes, from the index.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cve_fixes: Vec<String>,
    /// Files the commit changes; at `BULK_FILES` or more it is a bulk import (a vendor squash
    /// labelled `Merge ...`, a tree drop) and says little about where one change came from.
    #[serde(default)]
    pub files: usize,
}

/// The size at which a sibling counts as a bulk import (`Sibling::files`).
pub const BULK_FILES: usize = 500;

impl Sibling {
    /// Whether the sibling is itself a fix, so that it plausibly supersedes the candidate.
    pub fn is_fix(&self) -> bool {
        self.fix || self.stable || !self.cve_fixes.is_empty()
    }

    /// Whether the sibling is a bulk import (`BULK_FILES`).
    pub fn bulk(&self) -> bool {
        self.files >= BULK_FILES
    }

    /// `[FIX+STABLE]`, `[STABLE]`, `[FIX]`, plus the CVEs, plus `[BULK n files: weak evidence]`;
    /// empty for a plain commit.
    pub fn tags(&self) -> String {
        let kind = match (self.fix, self.stable) {
            (true, true) => "[FIX+STABLE]",
            (false, true) => "[STABLE]",
            (true, false) => "[FIX]",
            (false, false) => "",
        };
        let mut s = kind.to_string();
        for c in &self.cve_fixes {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(c);
        }
        if self.bulk() {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(&format!("[BULK {} files: weak evidence]", self.files));
        }
        s
    }
}

/// The overall verdict drawn from the hunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Every hunk applies and none is present: the pick did not fail on content (`toboggan
    /// verdict` on a commit that applies).
    Applies,
    /// Every hunk is present: the tree carries the change exactly.
    Included,
    /// The tree carries another copy of the same mainline commit (a stable copy against an
    /// Android `UPSTREAM:` pick, say): named by `Examination::origin` and the one sibling. Found
    /// before any pick (`survey::carried_in`), so there are no hunks.
    SameOrigin,
    /// Every hunk is present or moved: the tree carries the content, partly in another place.
    IncludedVerify,
    /// Some hunks are present or moved, every other hunk applies on its own: the missing hunks
    /// form a reduced patch.
    Partial,
    /// Every conflicting hunk names a sibling that is itself a fix: most likely superseded.
    Superseded,
    /// A genuine conflict.
    Conflict,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Applies => "applies",
            Verdict::Included => "included",
            Verdict::SameOrigin => "already carried",
            Verdict::IncludedVerify => "included (verify)",
            Verdict::Partial => "partly carried",
            Verdict::Superseded => "superseded? (verify)",
            Verdict::Conflict => "conflict",
        }
    }

    /// Whether the change counts as already present (nothing to apply).
    pub fn is_included(self) -> bool {
        matches!(
            self,
            Verdict::Included | Verdict::IncludedVerify | Verdict::SameOrigin
        )
    }
}

/// The result of examining one commit against a work tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Examination {
    pub verdict: Verdict,
    pub hunks: Vec<Hunk>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub siblings: Vec<Sibling>,
    /// What the reference trees did with the commit (`reference::lookup`), filled in by callers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<crate::reference::Hit>,
    /// For `Verdict::SameOrigin`: the mainline commit both copies name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

impl Examination {
    pub fn count(&self, state: HunkState) -> usize {
        self.hunks.iter().filter(|h| h.state == state).count()
    }

    /// One line: the verdict and the hunk counts, e.g. `partly carried: 3 of 5 hunks present, 2
    /// apply`.
    pub fn summary(&self) -> String {
        if let (Verdict::SameOrigin, Some(m), Some(s)) =
            (self.verdict, &self.origin, self.siblings.first())
        {
            return format!(
                "already carried as {} {} (same upstream commit {})",
                git::short(&s.sha),
                s.subject,
                git::short(m)
            );
        }
        let total = self.hunks.len();
        let mut parts = Vec::new();
        let have = self.count(HunkState::Present) + self.count(HunkState::Moved);
        parts.push(format!("{have} of {total} hunks present"));
        let moved = self.count(HunkState::Moved);
        if moved > 0 {
            parts.push(format!("{moved} of them moved"));
        }
        let applies = self.count(HunkState::Applies);
        if applies > 0 {
            parts.push(format!("{applies} apply"));
        }
        let conflict = self.count(HunkState::Conflict);
        if conflict > 0 {
            parts.push(format!("{conflict} conflict"));
        }
        format!("{}: {}", self.verdict.label(), parts.join(", "))
    }

    /// Lines for a report or a record pane: the summary, each sibling, then each hunk that is not
    /// plainly present.
    pub fn detail(&self) -> Vec<String> {
        let mut out = vec![self.summary()];
        let siblings = if self.verdict == Verdict::SameOrigin {
            &[][..]
        } else {
            &self.siblings[..]
        };
        for s in siblings {
            let short: String = s.sha.chars().take(12).collect();
            let tags = s.tags();
            let sep = if tags.is_empty() { "" } else { " " };
            out.push(format!("see {short} {}{sep}{tags}", s.subject));
        }
        for r in &self.references {
            out.push(r.line());
        }
        for h in self.hunks.iter().filter(|h| h.state != HunkState::Present) {
            let state = match h.state {
                HunkState::Present => "present",
                HunkState::Moved => "moved",
                HunkState::Applies => "applies",
                HunkState::Conflict => "conflict",
            };
            out.push(format!("{state:>8}  {} {}", h.file, h.header));
        }
        out
    }
}

/// One file section of a diff: its header lines and its hunks, each hunk as raw bytes.
struct FileDiff {
    path: String,
    header: Vec<u8>,
    hunks: Vec<Vec<u8>>,
}

/// Split a `git diff` output into file sections and hunks. A file section without hunks (a mode
/// change, a binary file) keeps an empty hunk list.
fn split(diff: &[u8]) -> Vec<FileDiff> {
    let mut files: Vec<FileDiff> = Vec::new();
    for line in diff.split_inclusive(|&b| b == b'\n') {
        if line.starts_with(b"diff --git ") {
            let text = String::from_utf8_lossy(line);
            // `diff --git a/<path> b/<path>`: the b side names the file in the result.
            let path = text
                .trim_end()
                .rsplit_once(" b/")
                .map(|(_, p)| p.to_string())
                .unwrap_or_default();
            files.push(FileDiff {
                path,
                header: line.to_vec(),
                hunks: Vec::new(),
            });
            continue;
        }
        let Some(f) = files.last_mut() else { continue };
        if line.starts_with(b"@@") {
            f.hunks.push(line.to_vec());
        } else if let Some(h) = f.hunks.last_mut() {
            h.extend_from_slice(line);
        } else {
            f.header.extend_from_slice(line);
        }
    }
    files
}

/// Whether `patch` applies to the work tree (`git apply --check`, `--reverse` when `reverse`).
fn applies(wt: &Path, patch: &[u8], reverse: bool) -> Result<bool> {
    let mut args = vec!["apply", "--check"];
    if reverse {
        args.push("--reverse");
    }
    let mut child = git::cmd(wt)
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("spawning git apply --check")?;
    {
        let mut stdin = child.stdin.take().context("git apply stdin")?;
        // A patch git rejects early closes stdin; the exit status carries the answer.
        let _ = stdin.write_all(patch);
    }
    Ok(child.wait().context("waiting for git apply")?.success())
}

/// The trimmed added and removed lines of a hunk, without blank or trivially short lines (braces,
/// `break;`), which occur everywhere and prove nothing.
fn changed_lines(hunk: &[u8]) -> (Vec<String>, Vec<String>) {
    let text = String::from_utf8_lossy(hunk);
    let (mut added, mut removed) = (Vec::new(), Vec::new());
    for line in text.lines().skip(1) {
        let (sign, rest) = match line.as_bytes().first() {
            Some(b'+') => ('+', &line[1..]),
            Some(b'-') => ('-', &line[1..]),
            _ => continue,
        };
        let t = rest.trim();
        if t.len() < 8 {
            continue;
        }
        if sign == '+' {
            added.push(t.to_string());
        } else {
            removed.push(t.to_string());
        }
    }
    (added, removed)
}

/// Whether the hunk's content is in the file even though its context is not: every distinctive
/// added line occurs in the file and no distinctive removed line (that is not re-added) does. A
/// hunk with no distinctive added line is not judged moved.
fn moved(wt: &Path, file: &str, hunk: &[u8]) -> bool {
    let (added, removed) = changed_lines(hunk);
    if added.is_empty() {
        return false;
    }
    let Ok(bytes) = std::fs::read(wt.join(file)) else {
        return false;
    };
    let text = String::from_utf8_lossy(&bytes);
    let lines: HashSet<&str> = text.lines().map(str::trim).collect();
    let added_set: HashSet<&str> = added.iter().map(String::as_str).collect();
    added.iter().all(|l| lines.contains(l.as_str()))
        && removed
            .iter()
            .filter(|l| !added_set.contains(l.as_str()))
            .all(|l| !lines.contains(l.as_str()))
}

/// The line of a hunk most likely to lead to the tree commit that touched the same change: the
/// longest added line the file already holds (the commit that brought it is a sibling carrying the
/// change), else the longest removed line (the commit that last changed it is where the tree went
/// its own way).
fn distinctive(wt: &Path, file: &str, hunk: &[u8]) -> Option<String> {
    let (added, removed) = changed_lines(hunk);
    let bytes = std::fs::read(wt.join(file)).unwrap_or_default();
    let text = String::from_utf8_lossy(&bytes);
    let lines: HashSet<&str> = text.lines().map(str::trim).collect();
    let longest = |v: Vec<String>| v.into_iter().max_by_key(|l| l.len());
    longest(
        added
            .into_iter()
            .filter(|l| lines.contains(l.as_str()))
            .collect(),
    )
    .or_else(|| longest(removed))
}

/// `line` as an extended regular expression matching exactly that line, surrounding whitespace
/// aside.
fn exact_line_regex(line: &str) -> String {
    let mut re = String::from("^[[:space:]]*");
    for c in line.chars() {
        if "\\^$.|?*+()[]{}".contains(c) {
            re.push('\\');
        }
        re.push(c);
    }
    re.push_str("[[:space:]]*$");
    re
}

/// The newest commit reachable from HEAD in `wt` whose diff of `file` adds or removes exactly
/// `line` (`git log -G`). `-S` is not used: it counts occurrences of a substring, so a commit that
/// extends the line (`x = 1;` to `x = 1; y = 2;`) is invisible to it.
fn last_changed(wt: &Path, file: &str, line: &str) -> Option<String> {
    last_changed_at(wt, "HEAD", file, line)
}

/// `last_changed` from `rev` instead of HEAD.
pub(crate) fn last_changed_at(wt: &Path, rev: &str, file: &str, line: &str) -> Option<String> {
    let needle = format!("-G{}", exact_line_regex(line));
    let out = git::run(
        wt,
        &[
            "log",
            "-n1",
            "--no-merges",
            "--format=%H",
            &needle,
            rev,
            "--",
            file,
        ],
    )
    .ok()?;
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || sha.is_empty() {
        return None;
    }
    // A root commit (the initial import of the tree) last touched every line nobody has changed
    // since; naming it says nothing about where a change came from.
    let parent = git::run(wt, &["rev-parse", "--verify", "-q", &format!("{sha}^")]).ok()?;
    parent.status.success().then_some(sha)
}

/// The raw diff of `sha` against its first parent, binary hunks included.
fn commit_diff(repo: &Path, sha: &str) -> Result<Vec<u8>> {
    let out = git::run(
        repo,
        &[
            "diff-tree",
            "-p",
            "--no-color",
            "--no-ext-diff",
            "--no-renames",
            "--binary",
            "--full-index",
            "--root",
            sha,
        ],
    )?;
    anyhow::ensure!(
        out.status.success(),
        "git diff-tree {sha} failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    // `diff-tree` on one commit prints the commit id first; the diff starts at `diff --git`.
    let start = out
        .stdout
        .windows(11)
        .position(|w| w == b"diff --git ")
        .unwrap_or(out.stdout.len());
    Ok(out.stdout[start..].to_vec())
}

/// Examine `sha` hunk by hunk against the work tree `wt`, which must be clean and at the point the
/// commit was to be applied on. Nothing in the work tree is changed.
pub fn examine(wt: &Path, sha: &str, index: Option<&CveIndex>) -> Result<Examination> {
    let diff = commit_diff(wt, sha)?;
    let mut hunks = Vec::new();
    let mut siblings: Vec<Sibling> = Vec::new();
    for f in split(&diff) {
        if f.hunks.is_empty() {
            // A mode change, a binary file, an empty new file: judged as one unit.
            let state = if applies(wt, &f.header, true)? {
                HunkState::Present
            } else if applies(wt, &f.header, false)? {
                HunkState::Applies
            } else {
                HunkState::Conflict
            };
            hunks.push(Hunk {
                file: f.path.clone(),
                header: "(whole file)".into(),
                state,
                sibling: None,
            });
            continue;
        }
        for h in &f.hunks {
            let mut patch = f.header.clone();
            patch.extend_from_slice(h);
            let header = String::from_utf8_lossy(h)
                .lines()
                .next()
                .unwrap_or_default()
                .to_string();
            let state = if applies(wt, &patch, true)? {
                HunkState::Present
            } else if applies(wt, &patch, false)? {
                HunkState::Applies
            } else if moved(wt, &f.path, h) {
                HunkState::Moved
            } else {
                HunkState::Conflict
            };
            let sibling = if matches!(state, HunkState::Conflict | HunkState::Moved) {
                distinctive(wt, &f.path, h).and_then(|l| last_changed(wt, &f.path, &l))
            } else {
                None
            };
            if let Some(s) = &sibling {
                if !siblings.iter().any(|x| &x.sha == s) {
                    siblings.push(describe(wt, s, index));
                }
            }
            hunks.push(Hunk {
                file: f.path.clone(),
                header,
                state,
                sibling,
            });
        }
    }
    let verdict = judge(&hunks, &siblings);
    Ok(Examination {
        verdict,
        hunks,
        siblings,
        references: Vec::new(),
        origin: None,
    })
}

/// The examination for a commit the tree carries as `tree`, another copy of mainline `origin`.
pub fn same_origin(wt: &Path, tree: &str, origin: &str) -> Examination {
    Examination {
        verdict: Verdict::SameOrigin,
        hunks: Vec::new(),
        siblings: vec![describe(wt, tree, None)],
        references: Vec::new(),
        origin: Some(origin.to_string()),
    }
}

/// A sibling commit's subject and fix markers.
fn describe(wt: &Path, sha: &str, index: Option<&CveIndex>) -> Sibling {
    let subject = git::git_out(wt, &["log", "-n1", "--format=%s", sha])
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let ann = annotate::annotate_commit(wt, sha, index).unwrap_or_default();
    let files = git::git_out(
        wt,
        &["diff-tree", "--no-commit-id", "--name-only", "-r", sha],
    )
    .map(|s| s.lines().filter(|l| !l.is_empty()).count())
    .unwrap_or(0);
    Sibling {
        files,
        sha: sha.to_string(),
        subject,
        fix: ann.fixes,
        stable: ann.cc_stable,
        cve_fixes: ann.cve_fixes,
    }
}

/// The verdict for a set of examined hunks.
fn judge(hunks: &[Hunk], siblings: &[Sibling]) -> Verdict {
    let n = |s: HunkState| hunks.iter().filter(|h| h.state == s).count();
    let (present, moved, conflict) = (
        n(HunkState::Present),
        n(HunkState::Moved),
        n(HunkState::Conflict),
    );
    if hunks.is_empty() {
        return Verdict::Conflict;
    }
    if present == hunks.len() {
        return Verdict::Included;
    }
    if present + moved == hunks.len() {
        return Verdict::IncludedVerify;
    }
    if conflict == 0 && present + moved > 0 {
        return Verdict::Partial;
    }
    if conflict == 0 {
        return Verdict::Applies;
    }
    let fix = |sha: &str| siblings.iter().any(|s| s.sha == sha && s.is_fix());
    let all_superseded = hunks
        .iter()
        .filter(|h| h.state == HunkState::Conflict)
        .all(|h| h.sibling.as_deref().is_some_and(fix));
    if conflict > 0 && all_superseded {
        return Verdict::Superseded;
    }
    Verdict::Conflict
}

/// The reduced patch of a `Partial` examination: the file headers and the hunks that apply, in diff
/// order. `None` when no hunk applies.
pub fn reduced_patch(wt: &Path, sha: &str) -> Result<Option<Vec<u8>>> {
    let diff = commit_diff(wt, sha)?;
    let mut out = Vec::new();
    for f in split(&diff) {
        let mut keep = Vec::new();
        for h in &f.hunks {
            let mut patch = f.header.clone();
            patch.extend_from_slice(h);
            if !applies(wt, &patch, true)? && applies(wt, &patch, false)? {
                keep.push(h);
            }
        }
        if !keep.is_empty() {
            out.extend_from_slice(&f.header);
            for h in keep {
                out.extend_from_slice(h);
            }
        }
    }
    Ok((!out.is_empty()).then_some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// A repository with `f` holding 40 numbered lines, committed as the base.
    fn repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        git(d, &["init", "-q", "-b", "main"]);
        git(d, &["config", "user.email", "t@e"]);
        git(d, &["config", "user.name", "t"]);
        let body: String = (1..=40).map(|i| format!("line number {i:02}\n")).collect();
        std::fs::write(d.join("f"), body).unwrap();
        git(d, &["add", "f"]);
        git(d, &["commit", "-qm", "base"]);
        dir
    }

    fn edit(d: &Path, from: &str, to: &str) {
        let s = std::fs::read_to_string(d.join("f")).unwrap();
        std::fs::write(d.join("f"), s.replacen(from, to, 1)).unwrap();
    }

    /// A candidate on a side branch changing lines 05 and 35 (two hunks).
    fn candidate(d: &Path) -> String {
        git(d, &["checkout", "-qb", "up"]);
        edit(d, "line number 05", "line number 05 fixed upstream");
        edit(d, "line number 35", "line number 35 fixed upstream");
        git(d, &["commit", "-qam", "fix: two places"]);
        let sha = git(d, &["rev-parse", "HEAD"]);
        git(d, &["checkout", "-q", "main"]);
        sha
    }

    #[test]
    fn a_change_carried_inside_a_squash_is_included() {
        let dir = repo();
        let d = dir.path();
        let cand = candidate(d);
        edit(d, "line number 05", "line number 05 fixed upstream");
        edit(d, "line number 35", "line number 35 fixed upstream");
        edit(d, "line number 20", "line number 20 vendor change");
        git(d, &["commit", "-qam", "vendor patchback"]);
        let ex = examine(d, &cand, None).unwrap();
        assert_eq!(ex.verdict, Verdict::Included, "{:?}", ex.hunks);
    }

    #[test]
    fn half_carried_change_is_partial_with_a_reduced_patch() {
        let dir = repo();
        let d = dir.path();
        let cand = candidate(d);
        edit(d, "line number 05", "line number 05 fixed upstream");
        git(d, &["commit", "-qam", "vendor took one half"]);
        let ex = examine(d, &cand, None).unwrap();
        assert_eq!(ex.verdict, Verdict::Partial, "{:?}", ex.hunks);
        assert_eq!(ex.count(HunkState::Present), 1);
        assert_eq!(ex.count(HunkState::Applies), 1);
        let reduced = String::from_utf8(reduced_patch(d, &cand).unwrap().unwrap()).unwrap();
        assert!(reduced.contains("35 fixed upstream"));
        assert!(!reduced.contains("05 fixed upstream"));
    }

    #[test]
    fn content_in_another_context_is_included_with_verify() {
        let dir = repo();
        let d = dir.path();
        let cand = candidate(d);
        // The vendor applied both changes and rewrote the neighbouring lines of each.
        for (a, b) in [
            (
                "line number 04\nline number 05",
                "vendor 04\nline number 05 fixed upstream",
            ),
            (
                "line number 35\nline number 36",
                "line number 35 fixed upstream\nvendor 36",
            ),
            ("line number 06", "vendor 06"),
            ("line number 34", "vendor 34"),
            ("line number 03", "vendor 03"),
            ("line number 37", "vendor 37"),
        ] {
            edit(d, a, b);
        }
        git(d, &["commit", "-qam", "vendor rework"]);
        let ex = examine(d, &cand, None).unwrap();
        assert_eq!(ex.verdict, Verdict::IncludedVerify, "{:?}", ex.hunks);
    }

    #[test]
    fn a_conflict_names_the_tree_fix_that_changed_the_same_lines() {
        let dir = repo();
        let d = dir.path();
        let cand = candidate(d);
        edit(d, "line number 05", "line number 05 fixed differently");
        edit(d, "line number 35", "line number 35 fixed differently");
        git(
            d,
            &[
                "commit",
                "-qa",
                "-m",
                "tree: own fix",
                "-m",
                "Fixes: 0123456789ab (\"x\")",
            ],
        );
        let fix = git(d, &["rev-parse", "HEAD"]);
        let ex = examine(d, &cand, None).unwrap();
        assert_eq!(ex.count(HunkState::Conflict), 2);
        assert_eq!(
            ex.verdict,
            Verdict::Superseded,
            "{:?} {:?}",
            ex.hunks,
            ex.siblings
        );
        assert_eq!(ex.siblings.len(), 1);
        assert_eq!(ex.siblings[0].sha, fix);
        assert!(ex.siblings[0].fix);
    }

    #[test]
    fn a_conflict_with_a_plain_tree_change_stays_a_conflict() {
        let dir = repo();
        let d = dir.path();
        let cand = candidate(d);
        edit(d, "line number 05", "line number 05 vendor reword");
        git(d, &["commit", "-qam", "vendor reword"]);
        let ex = examine(d, &cand, None).unwrap();
        assert_eq!(ex.verdict, Verdict::Conflict, "{:?}", ex.hunks);
        assert_eq!(ex.count(HunkState::Applies), 1);
        assert_eq!(ex.siblings.len(), 1);
        assert!(!ex.siblings[0].is_fix());
    }

    #[test]
    fn exact_line_regex_escapes_metacharacters() {
        assert_eq!(
            exact_line_regex("a[i] = (b + c);"),
            "^[[:space:]]*a\\[i\\] = \\(b \\+ c\\);[[:space:]]*$"
        );
    }

    #[test]
    fn judge_marks_superseded_when_every_conflict_names_a_fix() {
        let sib = Sibling {
            sha: "a".into(),
            subject: "s".into(),
            fix: true,
            stable: true,
            cve_fixes: vec![],
            files: 1,
        };
        let h = |state, sibling: Option<&str>| Hunk {
            file: "f".into(),
            header: "@@".into(),
            state,
            sibling: sibling.map(String::from),
        };
        let hunks = vec![
            h(HunkState::Present, None),
            h(HunkState::Conflict, Some("a")),
        ];
        assert_eq!(judge(&hunks, &[sib.clone()]), Verdict::Superseded);
        let hunks = vec![
            h(HunkState::Conflict, Some("a")),
            h(HunkState::Conflict, None),
        ];
        assert_eq!(judge(&hunks, &[sib]), Verdict::Conflict);
    }

    #[test]
    fn the_root_commit_is_never_named_as_the_last_change_of_a_line() {
        let dir = repo();
        let d = dir.path();
        // Line 05 is as the root commit left it: nothing is named.
        assert_eq!(last_changed(d, "f", "line number 05"), None);
        let body = std::fs::read_to_string(d.join("f"))
            .unwrap()
            .replace("line number 05", "line number 05 changed");
        std::fs::write(d.join("f"), body).unwrap();
        git(d, &["commit", "-qam", "change five"]);
        let head = git(d, &["rev-parse", "HEAD"]);
        assert_eq!(
            last_changed(d, "f", "line number 05 changed").as_deref(),
            Some(head.as_str())
        );
    }

    #[test]
    fn a_bulk_sibling_is_tagged_as_weak_evidence() {
        let mut sib = Sibling {
            sha: "a".into(),
            subject: "[ALPS0] Merge android12-5.10 into vendor".into(),
            fix: false,
            stable: false,
            cve_fixes: vec![],
            files: BULK_FILES - 1,
        };
        assert_eq!(sib.tags(), "");
        sib.files = 7494;
        assert_eq!(sib.tags(), "[BULK 7494 files: weak evidence]");
        sib.fix = true;
        assert_eq!(sib.tags(), "[FIX] [BULK 7494 files: weak evidence]");
    }
}
