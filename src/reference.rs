// Reference trees: how related kernels carry a commit that does not apply here.
//
// A conflict that one tree hits has often been resolved already by another tree built on the same
// vendor base: an earlier branch of the same device (lineage-23.2), another device on the same
// SoC family, an upstream or downstream fork. `BKT_REFERENCE` lists such trees
// (`config::Reference`): a branch of the kernel repository itself, or a branch of another
// repository that `toboggan refs --fetch` copies into the reference cache
// (`gate::reference_cache`), a bare repository that borrows the kernel's objects, so the kernel
// repository is never fetched into.
//
// For a commit, each tree is searched, cheapest and most certain first, in the history of the
// tree's tip limited to the files the commit changes:
//
//   1. the commit itself is an ancestor of the tip;
//   2. a commit whose provenance line (`cherry picked from`, `[ Upstream commit ]`, `commit X
//      upstream`) names the commit or the mainline commit it records;
//   3. a commit with the same subject;
//   4. a commit with the same stable patch id (the newest few hundred commits on those files);
//
// and a revert of it (`This reverts commit X`, or a `Revert "<subject>"` subject). A copy with the
// same patch id is reported verbatim, any other copy as changed: the tree resolved the change its
// own way. The newest of the copy and the revert decides what the tree did last.
//
// The stack flows try a changed copy's diff when the upstream commit conflicts (`stack::apply`);
// the result is built like any other commit and its message names the tree it came from.

use std::io::Write as _;
use std::path::Path;
use std::process::Stdio;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::annotate;
use crate::config::{self, Reference};
use crate::gate;
use crate::git;

/// Path-limited history read per tree for the message checks.
const HISTORY: &str = "3000";
/// Path-limited history read per tree for the patch-id check.
const PATCH_ID_HISTORY: &str = "300";

/// What a reference tree did with the commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Found {
    /// Carries the same change (same patch id, or the commit itself).
    Verbatim,
    /// Carries the change in its own form.
    Changed,
    /// Reverted it.
    Reverted,
}

/// How the tree's commit was matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Match {
    Sha,
    Provenance,
    Subject,
    PatchId,
}

/// A reference tree's commit for the examined commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hit {
    pub tree: String,
    pub sha: String,
    pub subject: String,
    pub found: Found,
    pub by: Match,
}

impl Hit {
    /// `lineage: changed in abc123def456 <subject> (by provenance)`.
    pub fn line(&self) -> String {
        let what = match self.found {
            Found::Verbatim => "carries it as",
            Found::Changed => "carries it changed, as",
            Found::Reverted => "reverted it in",
        };
        let by = match self.by {
            Match::Sha => "same commit",
            Match::Provenance => "provenance",
            Match::Subject => "subject",
            Match::PatchId => "patch id",
        };
        format!(
            "{}: {what} {} {} ({by})",
            self.tree,
            git::short(&self.sha),
            self.subject
        )
    }
}

/// A configured tree and its tip: `Ok(sha)`, or why it has none (not fetched, unknown ref).
pub fn tips(
    repo: &Path,
    refs: &[Reference],
) -> Vec<(Reference, std::result::Result<String, String>)> {
    let cache = gate::reference_cache(repo).ok();
    refs.iter()
        .map(|r| {
            let tip = match (&r.url, &cache) {
                (None, _) => git::resolve(repo, &r.branch)
                    .map_err(|_| format!("no ref {} in the repository", r.branch)),
                (Some(_), Some(c)) => git::resolve(c, &gate::ns::reference(&r.name))
                    .map_err(|_| "not fetched yet: toboggan refs --fetch".to_string()),
                (Some(_), None) => Err("the reference cache could not be created".to_string()),
            };
            (r.clone(), tip)
        })
        .collect()
}

/// Whether a tree's tip is already contained in `repo`'s HEAD. Such a tree carries nothing the
/// tree under work lacks: every copy or revert it holds is already applied, so a lookup in it can
/// only report changes the examination has already accounted for.
pub fn contained(repo: &Path, tip: &str) -> bool {
    git::is_ancestor(repo, tip, "HEAD").unwrap_or(false)
}

/// The 12-character prefix used to compare abbreviated and full shas.
fn key(sha: &str) -> String {
    sha.chars()
        .take(12)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// The commits on `paths` reachable from `tip` in `repo`: (sha, subject, body), newest first.
fn history(repo: &Path, tip: &str, paths: &[String]) -> Vec<(String, String, String)> {
    let mut args = vec![
        "log",
        "--no-merges",
        "-n",
        HISTORY,
        "--format=%H%x1f%s%x1f%b%x1e",
        tip,
        "--",
    ];
    args.extend(paths.iter().map(String::as_str));
    let Ok(out) = git::run(repo, &args) else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .split('\x1e')
        .filter_map(|rec| {
            let mut f = rec.trim_start_matches('\n').splitn(3, '\x1f');
            let sha = f.next()?.trim().to_string();
            (sha.len() == 40).then(|| {
                let subject = f.next().unwrap_or_default().to_string();
                let body = f.next().unwrap_or_default().to_string();
                (sha, subject, body)
            })
        })
        .collect()
}

/// The newest commit among the `PATCH_ID_HISTORY` newest on `paths` from `tip` whose stable patch
/// id (over its whole diff) is `pid`.
fn by_patch_id(repo: &Path, tip: &str, paths: &[String], pid: &str) -> Option<String> {
    let mut args = vec![
        "log",
        "--no-merges",
        "-p",
        "--full-diff",
        "--no-color",
        "--no-ext-diff",
        "-n",
        PATCH_ID_HISTORY,
        tip,
        "--",
    ];
    args.extend(paths.iter().map(String::as_str));
    let log = git::run(repo, &args).ok()?;
    let mut child = git::cmd(repo)
        .args(["patch-id", "--stable"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&log.stdout);
    });
    let out = child.wait_with_output().ok()?;
    let _ = writer.join();
    String::from_utf8_lossy(&out.stdout).lines().find_map(|l| {
        let (id, sha) = l.split_once(' ')?;
        (id == pid).then(|| sha.trim().to_string())
    })
}

/// The commit `This reverts commit X.` names in `body`.
fn reverts(body: &str) -> Option<String> {
    body.lines()
        .find_map(|l| crate::catalog::sha_after(l.trim(), "This reverts commit "))
}

/// What one tree, at `tip` and seen through `repo`, did with `cand`.
fn search(repo: &Path, tree: &str, tip: &str, cand: &Candidate) -> Option<Hit> {
    let hit = |sha: &str, subject: &str, found, by| Hit {
        tree: tree.to_string(),
        sha: sha.to_string(),
        subject: subject.to_string(),
        found,
        by,
    };
    if git::is_ancestor(repo, &cand.sha, tip).unwrap_or(false) {
        return Some(hit(&cand.sha, &cand.subject, Found::Verbatim, Match::Sha));
    }
    let keys: Vec<String> = std::iter::once(&cand.sha)
        .chain(&cand.upstream)
        .map(|s| key(s))
        .collect();
    let named = |s: &str| keys.contains(&key(s));
    let revert_subject = format!("Revert \"{}\"", cand.subject);
    for (sha, subject, body) in history(repo, tip, &cand.paths) {
        let message = format!("{subject}\n\n{body}");
        if reverts(&body).is_some_and(|r| named(&r)) || subject == revert_subject {
            return Some(hit(&sha, &subject, Found::Reverted, Match::Provenance));
        }
        let by = if annotate::from_message(&message)
            .upstream_shas
            .iter()
            .any(|u| named(u))
            || crate::pending::provenance(&message).is_some_and(|(s, _)| named(&s))
        {
            Some(Match::Provenance)
        } else if subject == cand.subject {
            Some(Match::Subject)
        } else {
            None
        };
        if let Some(by) = by {
            let same = cand.patch_id.is_some()
                && git::patch_id(repo, &sha).ok().flatten() == cand.patch_id;
            let found = if same {
                Found::Verbatim
            } else {
                Found::Changed
            };
            return Some(hit(&sha, &subject, found, by));
        }
    }
    let pid = cand.patch_id.as_deref()?;
    let sha = by_patch_id(repo, tip, &cand.paths, pid)?;
    let subject = git::git_out(repo, &["log", "-n1", "--format=%s", &sha]).ok()?;
    Some(hit(&sha, subject.trim(), Found::Verbatim, Match::PatchId))
}

/// What is compared about the examined commit.
struct Candidate {
    sha: String,
    subject: String,
    upstream: Vec<String>,
    patch_id: Option<String>,
    paths: Vec<String>,
}

/// Each configured reference tree's commit for `sha` (trees that do not carry it are left out).
/// `repo` is the kernel repository or one of its work trees. Empty when no tree is configured.
pub fn lookup(repo: &Path, sha: &str) -> Result<Vec<Hit>> {
    lookup_in(repo, sha, &config::references())
}

/// `lookup` over the given trees.
pub fn lookup_in(repo: &Path, sha: &str, refs: &[Reference]) -> Result<Vec<Hit>> {
    if refs.is_empty() {
        return Ok(Vec::new());
    }
    let cache = gate::reference_cache(repo)?;
    let message = git::message(repo, sha)?;
    let cand = Candidate {
        sha: git::resolve(repo, sha)?,
        subject: message
            .lines()
            .next()
            .unwrap_or_default()
            .trim()
            .to_string(),
        upstream: annotate::from_message(&message).upstream_shas,
        patch_id: git::patch_id(repo, sha)?,
        paths: git::changed_paths(repo, sha)?,
    };
    let mut hits = Vec::new();
    for (r, tip) in tips(repo, refs) {
        let Ok(tip) = tip else { continue };
        if contained(repo, &tip) {
            continue;
        }
        // The cache sees the kernel's objects, so local and fetched tips are searched alike.
        if let Some(h) = search(&cache, &r.name, &tip, &cand) {
            hits.push(h);
        }
    }
    Ok(hits)
}

/// The diff of a reference tree's commit, for applying in place of the conflicting one.
pub fn patch(repo: &Path, sha: &str) -> Result<Vec<u8>> {
    let cache = gate::reference_cache(repo)?;
    let out = git::run(
        &cache,
        &[
            "diff-tree",
            "-p",
            "--no-color",
            "--no-ext-diff",
            "--binary",
            "--full-index",
            "--root",
            "--format=",
            sha,
        ],
    )
    .context("reading the reference commit's diff")?;
    anyhow::ensure!(
        out.status.success(),
        "git diff-tree {sha} failed in the reference cache"
    );
    Ok(out.stdout)
}

/// Fetch every configured tree that names a URL. One line per tree: its tip, or the error.
pub fn fetch_all(repo: &Path) -> Vec<String> {
    config::references()
        .into_iter()
        .filter_map(|r| {
            let url = r.url.clone()?;
            Some(
                match gate::fetch_reference(repo, &r.name, &url, &r.branch) {
                    Ok(tip) => format!(
                        "{}: fetched {url} {} at {}",
                        r.name,
                        r.branch,
                        git::short(&tip)
                    ),
                    Err(e) => format!("{}: fetch of {url} {} failed: {e}", r.name, r.branch),
                },
            )
        })
        .collect()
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

    fn local(name: &str, branch: &str) -> Reference {
        Reference {
            name: name.into(),
            url: None,
            branch: branch.into(),
        }
    }

    /// Base with `f` of 20 lines; upstream fix on `up` changing line 10; returns (dir, fix).
    fn setup() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        git(d, &["init", "-q", "-b", "main"]);
        git(d, &["config", "user.email", "t@e"]);
        git(d, &["config", "user.name", "t"]);
        let body: String = (1..=20).map(|i| format!("line {i:02}\n")).collect();
        std::fs::write(d.join("f"), body).unwrap();
        git(d, &["add", "."]);
        git(d, &["commit", "-qm", "base"]);
        git(d, &["checkout", "-qb", "up"]);
        sed(d, "line 10", "line 10 fixed");
        git(d, &["commit", "-qam", "fix: line ten"]);
        let fix = git(d, &["rev-parse", "HEAD"]);
        git(d, &["checkout", "-q", "main"]);
        (dir, fix)
    }

    fn sed(d: &Path, from: &str, to: &str) {
        let s = std::fs::read_to_string(d.join("f")).unwrap();
        std::fs::write(
            d.join("f"),
            s.replacen(&format!("{from}\n"), &format!("{to}\n"), 1),
        )
        .unwrap();
    }

    #[test]
    fn finds_a_changed_copy_by_provenance_and_a_revert() {
        let (dir, fix) = setup();
        let d = dir.path();
        // The reference tree carried the fix in its own form, recording the source.
        git(d, &["checkout", "-qb", "lineage", "main"]);
        sed(d, "line 09", "line 09 vendor");
        git(d, &["commit", "-qam", "vendor: line nine"]);
        sed(d, "line 10", "line 10 fixed, vendor style");
        let msg = format!("fix: line ten\n\n(cherry picked from commit {fix})");
        git(d, &["commit", "-qam", &msg]);
        let copy = git(d, &["rev-parse", "HEAD"]);
        // Another tree reverted the verbatim pick.
        git(d, &["checkout", "-qb", "other", "main"]);
        git(d, &["cherry-pick", "-x", &fix]);
        git(d, &["revert", "--no-edit", "HEAD"]);
        let revert = git(d, &["rev-parse", "HEAD"]);
        git(d, &["checkout", "-q", "main"]);
        let refs = [local("lineage", "lineage"), local("other", "other")];
        let hits = lookup_in(d, &fix, &refs).unwrap();
        assert_eq!(hits.len(), 2, "{hits:?}");
        assert_eq!(hits[0].sha, copy);
        assert_eq!(hits[0].found, Found::Changed);
        assert_eq!(hits[0].by, Match::Provenance);
        assert_eq!(hits[1].sha, revert);
        assert_eq!(hits[1].found, Found::Reverted);
    }

    #[test]
    fn a_conflicting_pick_is_applied_as_the_reference_tree_resolved_it() {
        let (dir, fix) = setup();
        let d = dir.path();
        // The tree to stack on changed line 09, so the upstream pick conflicts.
        sed(d, "line 09", "line 09 vendor");
        sed(d, "line 11", "line 11 vendor");
        git(d, &["commit", "-qam", "vendor: lines nine and eleven"]);
        let base = git(d, &["rev-parse", "HEAD"]);
        // The reference tree has the same vendor change and resolved the fix on top of it.
        git(d, &["checkout", "-qb", "lineage"]);
        sed(d, "line 10", "line 10 fixed");
        git(d, &["commit", "-qam", "fix: line ten"]);
        git(d, &["checkout", "-q", "--detach", &base]);
        std::env::set_var(crate::config::key::REFERENCE, "lineage=lineage");
        let mut stack = Vec::new();
        let step = crate::stack::apply(d, &mut stack, &fix, "fix: line ten").unwrap();
        std::env::remove_var(crate::config::key::REFERENCE);
        match step {
            crate::stack::Step::Resolved { hit, .. } => {
                assert_eq!(hit.tree, "lineage");
                assert_eq!(hit.by, Match::Subject);
            }
            other => panic!("expected a reference resolution, got {other:?}"),
        }
        assert_eq!(stack.len(), 1);
        let f = std::fs::read_to_string(d.join("f")).unwrap();
        assert!(f.contains("line 10 fixed\n") && f.contains("line 09 vendor\n"));
        let msg = git(d, &["log", "-n1", "--format=%B"]);
        assert!(msg.contains("applied as resolved in lineage"), "{msg}");
    }

    #[test]
    fn a_tree_contained_in_head_is_skipped() {
        let (dir, fix) = setup();
        let d = dir.path();
        // The reference tree carries the fix, then the tree under work merges the reference tree.
        git(d, &["checkout", "-qb", "lineage", "main"]);
        git(d, &["cherry-pick", "-x", &fix]);
        git(d, &["checkout", "-q", "main"]);
        git(d, &["merge", "-q", "--ff-only", "lineage"]);
        let refs = [local("lineage", "lineage")];
        assert!(contained(d, &git(d, &["rev-parse", "lineage"])));
        assert!(lookup_in(d, &fix, &refs).unwrap().is_empty());
    }

    #[test]
    fn a_url_tree_is_fetched_without_file_contents_and_read_on_demand() {
        let (dir, fix) = setup();
        let d = dir.path();
        // A separate repository carrying the fix in its own form, served with filters allowed.
        let far = tempfile::tempdir().unwrap();
        let f = far.path().join("lineage");
        let src = format!("file://{}", d.display());
        git(far.path(), &["clone", "-q", &src, "lineage"]);
        git(&f, &["config", "user.email", "t@e"]);
        git(&f, &["config", "user.name", "t"]);
        git(&f, &["config", "uploadpack.allowFilter", "true"]);
        sed(&f, "line 10", "line 10 fixed, far style");
        let msg = format!("fix: line ten\n\n(cherry picked from commit {fix})");
        git(&f, &["commit", "-qam", &msg]);
        let copy = git(&f, &["rev-parse", "HEAD"]);
        let url = format!("file://{}", f.display());
        let tip = gate::fetch_reference(d, "far", &url, "main").unwrap();
        assert_eq!(tip, copy);
        let cache = gate::reference_cache(d).unwrap();
        let missing = git(&cache, &["rev-list", "--objects", "--missing=print", &tip]);
        assert!(
            missing.lines().any(|l| l.starts_with('?')),
            "blobs were fetched"
        );
        let refs = [Reference {
            name: "far".into(),
            url: Some(url),
            branch: "main".into(),
        }];
        let hits = lookup_in(d, &fix, &refs).unwrap();
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].sha, copy);
        assert_eq!(hits[0].found, Found::Changed);
        let diff = String::from_utf8(patch(d, &copy).unwrap()).unwrap();
        assert!(diff.contains("+line 10 fixed, far style"), "{diff}");
    }

    #[test]
    fn parses_reference_settings() {
        let r = config::parse_references(
            "lineage=lineage-23.2, mt6768=https://example.org/k.git#android-12;bad= =x",
        );
        assert_eq!(r.len(), 2);
        assert_eq!(r[0], local("lineage", "lineage-23.2"));
        assert_eq!(r[1].url.as_deref(), Some("https://example.org/k.git"));
        assert_eq!(r[1].branch, "android-12");
    }
}
