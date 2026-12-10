// Resolve once: a conflict settled by hand is recorded and replayed in every later run.
//
// Every pick and revert in a tool work tree runs with rerere on (`git::RERERE`); rerere keys a
// conflict by the text of its conflicting hunks, and its cache lives in the common git directory,
// shared by every work tree. Resolving a conflict therefore means producing it once in a work tree
// of its own, letting a person edit the conflicted files, and having rerere record the result. From
// then on the sweep, integrate and squish apply the commit wherever the same conflict appears
// (`stack::Step::Recorded`).
//
// `toboggan resolve <commit>` (and `X` in the browser) does that: a work tree at the base, where
// the commit is first applied the way a sweep applies it (`stack::apply`: recorded resolutions, the
// already-carried check, the whitespace-tolerant pick, the reference trees). Only when none of that
// takes it is the pick redone with conflict markers that carry the common ancestor (`zdiff3`) and
// the resolve screen (`resolve_ui`, issue #36) opened on the first conflict; files it cannot decide
// go to `$VISUAL` / `$EDITOR` (else `vi`) from there. The result is checked for leftover markers
// and recorded with `git rerere`. `--forget` drops the recorded resolution again.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::git;
use crate::worktree::Worktree;

/// How a resolution session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finish {
    /// The commit applies without a conflict onto the base (perhaps with a recorded resolution).
    Clean,
    /// The resolution of `files` was recorded.
    Recorded { files: Vec<String> },
    /// Conflict markers remain in `files`; nothing was recorded.
    Unresolved { files: Vec<String> },
    /// The recorded resolution of `files` was forgotten.
    Forgotten { files: Vec<String> },
    /// No hand resolution is needed: the way a sweep applies the commit takes it (`how`).
    Auto { how: String },
    /// The resolve screen was left without recording; nothing was written.
    Abandoned,
}

impl Finish {
    pub fn message(&self, short: &str) -> String {
        match self {
            Finish::Clean => format!("{short} applies onto the base without a conflict"),
            Finish::Recorded { files } => format!(
                "{short}: resolution of {} file(s) recorded; later runs apply it",
                files.len()
            ),
            Finish::Unresolved { files } => format!(
                "{short}: conflict markers remain in {}; nothing recorded",
                files.join(", ")
            ),
            Finish::Forgotten { files } => format!(
                "{short}: recorded resolution of {} file(s) forgotten",
                files.len()
            ),
            Finish::Auto { how } => format!("{short}: nothing to resolve by hand; {how}"),
            Finish::Abandoned => format!("{short}: left the resolve screen; nothing recorded"),
        }
    }
}

/// A work tree with `sha` picked onto `onto`, conflicts left in place.
pub struct Session {
    tree: Worktree,
    pub files: Vec<String>,
    /// Set when the commit applies without a hand resolution, saying how; `files` is then empty.
    pub auto: Option<String>,
}

/// How a step that took the commit without a hand resolution did it, or None for a step that
/// leaves a conflict (or a remembered break, which says nothing about the conflict).
fn taken(step: &crate::stack::Step) -> Option<String> {
    use crate::stack::Step;
    Some(match step {
        Step::Committed => "it applies cleanly".to_string(),
        Step::Empty => "the pick is empty: the change is already present".to_string(),
        Step::Recorded => "a recorded resolution applies it".to_string(),
        Step::Included(_) => "the tree already carries the change".to_string(),
        Step::Fuzzy { .. } => "it applies ignoring whitespace changes".to_string(),
        Step::Resolved { hit, .. } => format!(
            "reference tree {} resolved it in {}",
            hit.tree,
            git::short(&hit.sha)
        ),
        Step::Conflict { .. } | Step::Known(_) => return None,
    })
}

impl Session {
    pub fn path(&self) -> &Path {
        self.tree.path()
    }
}

fn tree_path(repo: &Path) -> Result<PathBuf> {
    Ok(git::common_dir(repo)?
        .join("benos-kernel-tool")
        .join("resolve")
        .join("worktree"))
}

/// Apply `sha` onto `onto` in the resolve work tree as a sweep would; when that takes it, report
/// how (`auto`). Otherwise pick it again with rerere on and leave the conflict for a person.
/// `files` is empty when the pick applies.
pub fn start(repo: &Path, sha: &str, onto: &str) -> Result<Session> {
    let tree = Worktree::create(repo, &tree_path(repo)?, onto)?;
    let mut stack = Vec::new();
    let step = crate::stack::apply(tree.path(), &mut stack, sha, "toboggan resolve: check")?;
    if let Some(how) = taken(&step) {
        return Ok(Session {
            tree,
            files: Vec::new(),
            auto: Some(how),
        });
    }
    git::reset_to(tree.path(), onto)?;
    let mut args: Vec<&str> = git::RERERE.to_vec();
    args.extend(["cherry-pick", "--no-commit", sha]);
    git::run(tree.path(), &args)?;
    let files = git::unmerged_files(tree.path())?;
    Ok(Session {
        tree,
        files,
        auto: None,
    })
}

/// Files among `files` in the session that still hold a conflict marker line.
fn marked(s: &Session, files: &[String]) -> Vec<String> {
    files
        .iter()
        .filter(|f| {
            std::fs::read(s.path().join(f)).is_ok_and(|b| {
                String::from_utf8_lossy(&b).lines().any(|l| {
                    l.starts_with("<<<<<<< ") || l.starts_with(">>>>>>> ") || l == "======="
                })
            })
        })
        .cloned()
        .collect()
}

/// Record the session's resolution: refuses while a marker remains, else stages the files and runs
/// `git rerere`, which stores the postimage of every conflict it recorded at `start`.
pub fn finish(s: &Session) -> Result<Finish> {
    if s.files.is_empty() {
        return Ok(Finish::Clean);
    }
    let left = marked(s, &s.files);
    if !left.is_empty() {
        return Ok(Finish::Unresolved { files: left });
    }
    let mut add = vec!["add", "--"];
    add.extend(s.files.iter().map(String::as_str));
    git::git_out(s.path(), &add)?;
    let mut rerere: Vec<&str> = git::RERERE.to_vec();
    rerere.push("rerere");
    git::git_out(s.path(), &rerere)?;
    Ok(Finish::Recorded {
        files: s.files.clone(),
    })
}

/// Forget the recorded resolutions of `sha`'s conflicts onto `onto`.
pub fn forget(repo: &Path, sha: &str, onto: &str) -> Result<Finish> {
    // With a recorded resolution the pick applies cleanly (rerere.autoUpdate), so the conflict is
    // reproduced with autoupdate off to find the paths, then forgotten.
    let tree = Worktree::create(repo, &tree_path(repo)?, onto)?;
    git::run(
        tree.path(),
        &[
            "-c",
            "rerere.enabled=true",
            "-c",
            "rerere.autoUpdate=false",
            "cherry-pick",
            "--no-commit",
            sha,
        ],
    )?;
    let files = git::unmerged_files(tree.path())?;
    if files.is_empty() {
        return Ok(Finish::Clean);
    }
    let mut args = vec!["-c", "rerere.enabled=true", "rerere", "forget", "--"];
    args.extend(files.iter().map(String::as_str));
    git::git_out(tree.path(), &args)?;
    Ok(Finish::Forgotten { files })
}

/// Run the whole session on the terminal: start, decide the conflicts on the resolve screen,
/// write the files, finish. Used by `toboggan resolve` and by the browser with its screen
/// released.
pub fn interactive(repo: &Path, sha: &str, onto: &str) -> Result<Finish> {
    let s = start(repo, sha, onto)?;
    if let Some(how) = s.auto.clone() {
        return Ok(Finish::Auto { how });
    }
    if s.files.is_empty() {
        return Ok(Finish::Clean);
    }
    let files = s
        .files
        .iter()
        .map(|f| {
            let content = std::fs::read(s.path().join(f)).unwrap_or_default();
            crate::resolve_ui::File::new(f.clone(), &content)
        })
        .collect();
    let subject = git::git_out(repo, &["log", "-1", "--format=%s", sha]).unwrap_or_default();
    let app = crate::resolve_ui::App::new(
        files,
        format!("tree {}", git::short(onto)),
        format!("{} {}", git::short(sha), subject.trim()),
    );
    let root = s.path().to_path_buf();
    let mut edit = |path: &str, content: &[u8]| -> Result<Vec<u8>> {
        std::fs::write(root.join(path), content).with_context(|| format!("writing {path}"))?;
        // The editor command may carry arguments (`code -w`); it runs through the shell with the
        // file as a positional parameter.
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("{} \"$@\"", crate::config::editor()))
            .arg("toboggan-resolve")
            .arg(path)
            .current_dir(&root)
            .status()
            .context("running the editor")?;
        if !status.success() {
            bail!("the editor exited with {status}");
        }
        Ok(std::fs::read(root.join(path))?)
    };
    let Some(resolved) = crate::resolve_ui::run(app, &mut edit)? else {
        return Ok(Finish::Abandoned);
    };
    for (path, bytes) in resolved {
        std::fs::write(s.path().join(&path), bytes).with_context(|| format!("writing {path}"))?;
    }
    finish(&s)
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

    #[test]
    fn a_hand_resolution_is_replayed_by_later_stacks_and_can_be_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        git(d, &["init", "-q", "-b", "main"]);
        git(d, &["config", "user.email", "t@e"]);
        git(d, &["config", "user.name", "t"]);
        std::fs::write(d.join("f"), "a\nshared line\nz\n").unwrap();
        git(d, &["add", "."]);
        git(d, &["commit", "-qm", "base"]);
        git(d, &["checkout", "-qb", "up"]);
        std::fs::write(d.join("f"), "a\nshared line, upstream fix\nz\n").unwrap();
        git(d, &["commit", "-qam", "upstream fix"]);
        let fix = git(d, &["rev-parse", "HEAD"]);
        git(d, &["checkout", "-q", "main"]);
        std::fs::write(d.join("f"), "a\nshared line, vendor form\nz\n").unwrap();
        git(d, &["commit", "-qam", "vendor"]);
        let base = git(d, &["rev-parse", "HEAD"]);

        let s = start(d, &fix, &base).unwrap();
        assert_eq!(s.files, vec!["f".to_string()]);
        assert!(s.auto.is_none());
        // The markers carry the common ancestor, so the resolve screen can decide the file.
        let marked = std::fs::read(s.path().join("f")).unwrap();
        let screen = crate::resolve_ui::File::new("f".into(), &marked);
        assert!(screen.editor.is_none(), "{:?}", screen.editor);
        assert_eq!(screen.units(), 1);
        // Markers left: refused.
        assert!(matches!(finish(&s).unwrap(), Finish::Unresolved { .. }));
        std::fs::write(
            s.path().join("f"),
            "a\nshared line, vendor form, upstream fix\nz\n",
        )
        .unwrap();
        assert!(matches!(finish(&s).unwrap(), Finish::Recorded { .. }));
        drop(s);

        // Resolving again finds nothing to do by hand: the recorded resolution takes it.
        let again = start(d, &fix, &base).unwrap();
        assert!(again.files.is_empty());
        assert!(
            again
                .auto
                .as_deref()
                .is_some_and(|h| h.contains("recorded")),
            "{:?}",
            again.auto
        );
        drop(again);

        // A later stack on the same base applies the commit with the recorded resolution.
        git(d, &["checkout", "-q", "--detach", &base]);
        let mut stack = Vec::new();
        let step = crate::stack::apply(d, &mut stack, &fix, "upstream fix").unwrap();
        assert_eq!(step, crate::stack::Step::Recorded);
        let f = std::fs::read_to_string(d.join("f")).unwrap();
        assert_eq!(f, "a\nshared line, vendor form, upstream fix\nz\n");

        // Forgotten: the pick conflicts again.
        assert!(matches!(
            forget(d, &fix, &base).unwrap(),
            Finish::Forgotten { .. }
        ));
        git::reset_to(d, &base).unwrap();
        let mut stack = Vec::new();
        let step = crate::stack::apply(d, &mut stack, &fix, "upstream fix").unwrap();
        assert!(
            matches!(step, crate::stack::Step::Conflict { .. }),
            "{step:?}"
        );
    }
}
