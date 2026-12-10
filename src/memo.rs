// Remembered build breaks.
//
// A stack build that breaks is bisected for its breaker, which costs several full builds. When the
// same change is stacked again later (the next integrate, a squish replaying the same branch, a
// branch exported again under a new sha) on files that have not changed, the break is the same, and
// the builds only rediscover it. Each breaker is therefore recorded with:
//
//   - the stable patch id of the commit, so a copy of the same change under another sha matches;
//   - the blob id of every file the commit touches, taken just before it was applied.
//
// A later apply of a commit with that patch id onto files with those blob ids is the same break.
// The stack flows then drop it at once, saying when it broke and with what error, without
// building. Any change to one of those files (a prerequisite landed, a caller was fixed)
// invalidates the entry, and `BKT_RETRY_KNOWN` turns the lookup off altogether.
//
// A break is also keyed on the files its error names: the paths in the build error
// (`drivers/spi/spi.c:715:2: error: ...`) and the places the diagnosis found still using what the
// change removes. A break caused by another file (a caller elsewhere that a revert breaks) then
// stops matching once that file changes, for instance when the caller is reverted below. A break
// whose error names no file of the tree is not trusted to repeat: it is never recalled, and the
// commit is built (docs/verbs.md: a pick is blocked by memory only when the break is known to
// hold in the current state). Entries written before the error files were kept have none and are
// not recalled either.
//
// Entries are kept, one JSON object per line, in `<git-common-dir>/benos-kernel-tool/breaks.jsonl`.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::git;

/// One remembered break.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub patch_id: String,
    /// The commit that broke, as it was stacked then.
    pub sha: String,
    /// Each touched file and its blob id before the commit was applied (`-` for an absent file).
    pub files: Vec<(String, String)>,
    pub code: i32,
    pub excerpt: String,
    pub log: String,
    /// Seconds since the epoch.
    pub when: u64,
    /// The diagnosis made when it broke (`diagnose::diagnose`).
    #[serde(default)]
    pub why: Vec<String>,
    /// Each file the error and the diagnosis name, with its blob id before the commit was applied:
    /// the break repeats only while these are unchanged as well. Empty (an older entry, or an
    /// error naming no file of the tree): the entry is never recalled.
    #[serde(default)]
    pub context: Vec<(String, String)>,
}

impl Entry {
    /// `remembered break from <date>` for reports.
    pub fn since(&self) -> String {
        let t = self.when as i64;
        let secs = t.rem_euclid(86_400);
        format!(
            "remembered break from {} {:02}:{:02} UTC",
            crate::catalog::format_date(t),
            secs / 3600,
            secs / 60 % 60
        )
    }
}

fn store(repo: &Path) -> Result<PathBuf> {
    Ok(git::common_dir(repo)?
        .join("benos-kernel-tool")
        .join("breaks.jsonl"))
}

/// The blob id of each of `paths` at `rev`, `-` for a path that does not exist there.
fn blobs(repo: &Path, rev: &str, paths: &[String]) -> Result<Blobs> {
    let mut args = vec!["ls-tree", "-z", rev, "--"];
    args.extend(paths.iter().map(String::as_str));
    let out = git::git_out(repo, &args)?;
    let mut found = std::collections::HashMap::new();
    for rec in out.split('\0').filter(|r| !r.is_empty()) {
        // `<mode> <type> <id>\t<path>`
        if let Some((meta, path)) = rec.split_once('\t') {
            if let Some(id) = meta.split_whitespace().nth(2) {
                found.insert(path.to_string(), id.to_string());
            }
        }
    }
    let mut v: Blobs = paths
        .iter()
        .map(|p| {
            (
                p.clone(),
                found.get(p).cloned().unwrap_or_else(|| "-".into()),
            )
        })
        .collect();
    v.sort();
    Ok(v)
}

/// Each touched file with its blob id.
type Blobs = Vec<(String, String)>;

/// The key of `sha` applied on top of `before`: its patch id and its files' blobs at `before`.
/// `None` for a commit without a diff.
fn key(repo: &Path, sha: &str, before: &str) -> Result<Option<(String, Blobs)>> {
    let Some(pid) = git::patch_id(repo, sha)? else {
        return Ok(None);
    };
    let paths = git::changed_paths(repo, sha)?;
    Ok(Some((pid, blobs(repo, before, &paths)?)))
}

/// Record that `sha`, applied on top of `before`, broke the build.
pub fn remember(
    repo: &Path,
    sha: &str,
    before: &str,
    code: i32,
    excerpt: &str,
    log: &Path,
    why: &[String],
) -> Result<()> {
    let Some((patch_id, files)) = key(repo, sha, before)? else {
        return Ok(());
    };
    let named = error_files(excerpt, why);
    let context: Blobs = blobs(repo, before, &named)?
        .into_iter()
        .filter(|(_, id)| id != "-")
        .collect();
    let entry = Entry {
        patch_id,
        sha: sha.to_string(),
        files,
        code,
        excerpt: excerpt.to_string(),
        log: log.to_string_lossy().into_owned(),
        when: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        why: why.to_vec(),
        context,
    };
    let path = store(repo)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    writeln!(f, "{}", serde_json::to_string(&entry)?)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// The newest remembered break of `sha` applied on top of `head` with the same files, unless
/// `BKT_RETRY_KNOWN` is set. Any failure to read the store counts as no entry.
pub fn recall(repo: &Path, sha: &str, head: &str) -> Option<Entry> {
    if crate::config::retry_known() {
        return None;
    }
    let text = std::fs::read_to_string(store(repo).ok()?).ok()?;
    let (pid, files) = key(repo, sha, head).ok()??;
    text.lines()
        .rev()
        .filter_map(|l| serde_json::from_str::<Entry>(l).ok())
        .filter(|e| e.patch_id == pid && e.files == files && !e.context.is_empty())
        .find(|e| {
            let paths: Vec<String> = e.context.iter().map(|(p, _)| p.clone()).collect();
            blobs(repo, head, &paths).is_ok_and(|now| now == e.context)
        })
}

/// The tree paths a build error and its diagnosis name: every `path:line` in `excerpt` and in the
/// diagnosis lines, made relative to the tree (a leading `./` or `../`, or everything up to a
/// `worktree/` directory, removed), each once, sorted.
pub fn error_files(excerpt: &str, why: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in excerpt.lines().chain(why.iter().map(String::as_str)) {
        for word in line.split_whitespace() {
            let mut parts = word.split(':');
            let (Some(path), Some(num)) = (parts.next(), parts.next()) else {
                continue;
            };
            if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) || path.is_empty() {
                continue;
            }
            let path = match path.rfind("worktree/") {
                Some(i) => &path[i + "worktree/".len()..],
                None => path,
            };
            let mut path = path;
            while let Some(rest) = path.strip_prefix("./").or_else(|| path.strip_prefix("../")) {
                path = rest;
            }
            if path.is_empty() || path.starts_with('/') {
                continue;
            }
            if !out.iter().any(|p| p == path) {
                out.push(path.to_string());
            }
        }
    }
    out.sort();
    out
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
        assert!(out.status.success(), "git {args:?}");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn a_copy_of_a_breaker_on_unchanged_files_is_recalled_until_a_file_changes() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        git(d, &["init", "-q", "-b", "main"]);
        git(d, &["config", "user.email", "t@e"]);
        git(d, &["config", "user.name", "t"]);
        std::fs::write(d.join("a.c"), "int a;\n").unwrap();
        std::fs::write(d.join("b.c"), "int b;\n").unwrap();
        git(d, &["add", "."]);
        git(d, &["commit", "-qm", "base"]);
        let base = git(d, &["rev-parse", "HEAD"]);
        git(d, &["checkout", "-qb", "one"]);
        std::fs::write(d.join("a.c"), "int a;\nbroken\n").unwrap();
        git(d, &["commit", "-qam", "breaker"]);
        let first = git(d, &["rev-parse", "HEAD"]);
        remember(
            d,
            &first,
            &base,
            2,
            "a.c:2:1: error",
            Path::new("x.log"),
            &[],
        )
        .unwrap();

        // The same change under another sha (another message) on the same base.
        git(d, &["checkout", "-qb", "two", &base]);
        std::fs::write(d.join("a.c"), "int a;\nbroken\n").unwrap();
        git(d, &["commit", "-qam", "breaker, exported again"]);
        let copy = git(d, &["rev-parse", "HEAD"]);
        let hit = recall(d, &copy, &base).expect("recalled");
        assert_eq!(hit.sha, first);
        assert_eq!(hit.code, 2);

        // A change to an unrelated file keeps the entry; a change to a.c drops it.
        git(d, &["checkout", "-q", "main"]);
        std::fs::write(d.join("b.c"), "int b2;\n").unwrap();
        git(d, &["commit", "-qam", "unrelated"]);
        let unrelated = git(d, &["rev-parse", "HEAD"]);
        assert!(recall(d, &copy, &unrelated).is_some());
        std::fs::write(d.join("a.c"), "int a;\nint prerequisite;\n").unwrap();
        git(d, &["commit", "-qam", "prerequisite"]);
        let moved = git(d, &["rev-parse", "HEAD"]);
        assert!(recall(d, &copy, &moved).is_none());
    }

    /// A revert that breaks a caller in another file: the entry holds while that file is
    /// unchanged and stops matching once the caller is reverted below; a break whose error names
    /// no file of the tree is never recalled.
    #[test]
    fn a_break_is_recalled_only_while_the_files_its_error_names_are_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        git(d, &["init", "-q", "-b", "main"]);
        git(d, &["config", "user.email", "t@e"]);
        git(d, &["config", "user.name", "t"]);
        std::fs::write(d.join("lib.c"), "int helper(void);\n").unwrap();
        std::fs::write(d.join("user.c"), "int x = helper();\n").unwrap();
        git(d, &["add", "."]);
        git(d, &["commit", "-qm", "base"]);
        let base = git(d, &["rev-parse", "HEAD"]);
        git(d, &["checkout", "-qb", "rev"]);
        std::fs::write(d.join("lib.c"), "").unwrap();
        git(d, &["commit", "-qam", "Revert helper"]);
        let revert = git(d, &["rev-parse", "HEAD"]);
        let err = "../user.c:1:9: error: implicit declaration of function 'helper'";
        remember(d, &revert, &base, 2, err, Path::new("x.log"), &[]).unwrap();
        assert!(recall(d, &revert, &base).is_some());

        // The caller reverted below: user.c differs, the break is not assumed.
        git(d, &["checkout", "-q", "main"]);
        std::fs::write(d.join("user.c"), "int x = 0;\n").unwrap();
        git(d, &["commit", "-qam", "Revert caller"]);
        let fixed = git(d, &["rev-parse", "HEAD"]);
        assert!(recall(d, &revert, &fixed).is_none());

        // An error naming no file of the tree is not trusted.
        let other = tempfile::tempdir().unwrap();
        let store = store(d).unwrap();
        std::fs::remove_file(&store).unwrap();
        remember(
            d,
            &revert,
            &base,
            2,
            "ld: undefined reference",
            other.path(),
            &[],
        )
        .unwrap();
        assert!(recall(d, &revert, &base).is_none());
    }

    #[test]
    fn error_files_are_made_relative_to_the_tree() {
        let why = vec!["  drivers/spi/spi.c:715  (from fa0da75bf4b0 spi: ...)".to_string()];
        let ex = "/x/.git/benos-kernel-tool/squish/shared/worktree/include/a.h:3:1: note\n\
                  ../drivers/spi/spi.c:715:2: error: implicit declaration";
        assert_eq!(
            error_files(ex, &why),
            vec!["drivers/spi/spi.c".to_string(), "include/a.h".to_string()]
        );
    }
}
