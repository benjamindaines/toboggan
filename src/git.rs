// Git invocations used by the spine. Every call shells out to the `git` binary rather than linking a
// library, so the behaviour matches what a shell session would observe and no object-database state is
// cached across calls. All commands run with `-C <repo>` against the configured repository root.

use anyhow::{anyhow, bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A commit reduced to the fields the spine records and displays.
#[derive(Debug, Clone)]
pub struct Commit {
    pub sha: String,
    pub short: String,
    pub subject: String,
}

/// A `git -C <repo>` command, for callers that need pipes or a non-default stdio arrangement
/// (streaming `rev-list` into `diff-tree`, for instance). This is the only place outside this file
/// and `gate.rs` that a git process is built; `ci/git-gate-check.sh` enforces it.
///
/// Automatic maintenance is off for every command built here (`maintenance.auto=false`). A
/// commit, merge or fetch starts `git maintenance run --auto`, detached since Git 2.47, and since
/// Git 2.54 its default strategy (geometric) includes `rerere gc` whenever the rr-cache has an
/// entry. That background `rerere gc` holds the work tree's `MERGE_RR.lock` while the tool's next
/// command needs it (the `commit --amend` that follows every pick's `commit -C`), and that command
/// fails with "Unable to create .../MERGE_RR.lock: File exists". Maintenance of the repository is
/// left to the user's own git commands and schedule.
pub fn cmd(repo: &Path) -> Command {
    let mut c = Command::new("git");
    c.arg("-C").arg(repo).args(["-c", "maintenance.auto=false"]);
    c
}

/// Run `git -C <repo> <args...>` and return the raw output whatever the exit status, for callers
/// where a non-zero exit is an expected answer rather than a failure.
pub fn run(repo: &Path, args: &[&str]) -> Result<std::process::Output> {
    cmd(repo)
        .args(args)
        .output()
        .with_context(|| format!("spawning git {}", args.join(" ")))
}

/// Run `git -C <repo> <args...>` and capture stdout. Non-zero exit is an error carrying stderr.
pub fn git_out(repo: &Path, args: &[&str]) -> Result<String> {
    let out = run(repo, args)?;
    if !out.status.success() {
        bail!(
            "git {} failed ({}): {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Run `git -C <repo> <args...>` for effect, returning the exit status. Output is discarded. Used where
/// a non-zero exit is an expected outcome (cherry-pick of a conflicting or empty commit) rather than a
/// failure.
fn git_status(repo: &Path, args: &[&str]) -> Result<std::process::ExitStatus> {
    let status = cmd(repo)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .with_context(|| format!("spawning git {}", args.join(" ")))?;
    Ok(status)
}

/// Resolve a revision to its full 40-character object id. Fails if the revision does not name a commit.
/// Every commit lookup in the tool passes through here (`head`, catalog, integrate, squish, sweep,
/// secure), so a revision relative to an unborn HEAD fails with one explanatory message everywhere.
pub fn resolve(repo: &Path, rev: &str) -> Result<String> {
    match git_out(
        repo,
        &["rev-parse", "--verify", &format!("{rev}^{{commit}}")],
    ) {
        Ok(s) => Ok(s.trim().to_string()),
        Err(e) if rev.starts_with("HEAD") || rev.starts_with('@') => {
            // A tool branch deleted while checked out is recreated where it was, and the lookup
            // runs again; anything else is explained, not repaired.
            if crate::gate::restore_head(repo).ok().flatten().is_some() {
                return git_out(
                    repo,
                    &["rev-parse", "--verify", &format!("{rev}^{{commit}}")],
                )
                .map(|s| s.trim().to_string());
            }
            match unborn_head(repo) {
                Some(why) => Err(e.context(why)),
                None => Err(e),
            }
        }
        Err(e) => Err(e),
    }
}

/// The newest `refs/toboggan/attic/<leaf>-*` ref kept for branch `short` (`toboggan/<leaf>`).
pub fn newest_attic(repo: &Path, short: &str) -> Option<String> {
    let leaf = short.strip_prefix("toboggan/").unwrap_or(short);
    git_out(
        repo,
        &[
            "for-each-ref",
            "--sort=-refname",
            "--format=%(refname)",
            &format!("refs/toboggan/attic/{leaf}-*"),
        ],
    )
    .ok()
    .and_then(|s| s.lines().next().map(str::to_string))
}

/// The commit HEAD last stood on according to its reflog, if the reflog has one. Survives the
/// deletion of the checked-out branch, unlike `HEAD@{0}`, which needs HEAD to resolve.
pub fn last_head_reflog(repo: &Path) -> Option<String> {
    let p = git_out(repo, &["rev-parse", "--git-path", "logs/HEAD"]).ok()?;
    let p = PathBuf::from(p.trim());
    let p = if p.is_absolute() { p } else { repo.join(p) };
    let text = std::fs::read(&p).ok()?;
    // Deleting the checked-out branch appends an entry `<tip> <zero id>`; its old side is the tip.
    let zero = |s: &&str| s.bytes().all(|b| b == b'0');
    let sha = String::from_utf8_lossy(&text).lines().rev().find_map(|l| {
        let mut f = l.split_whitespace();
        let (old, new) = (f.next()?, f.next()?);
        [new, old]
            .into_iter()
            .find(|s| !zero(s))
            .map(str::to_string)
    })?;
    resolve_plain(repo, &sha)
}

/// `rev` as a commit id, `None` when it names no commit. No repair is attempted.
fn resolve_plain(repo: &Path, rev: &str) -> Option<String> {
    git_out(
        repo,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{rev}^{{commit}}"),
        ],
    )
    .ok()
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
}

/// When HEAD names a branch that does not exist (an unborn branch, for instance one deleted while
/// checked out), a description of that state and of where the branch's last tip is kept under
/// `refs/toboggan/attic/`, if anywhere; `None` otherwise.
fn unborn_head(repo: &Path) -> Option<String> {
    let full = head_ref(repo).ok()??;
    if ref_value(repo, &full).ok()?.is_some() {
        return None;
    }
    let short = full
        .strip_prefix("refs/heads/")
        .unwrap_or(&full)
        .to_string();
    let kept = newest_attic(repo, &short);
    let fix = match kept {
        Some(r) => {
            format!("restore it with `git checkout -B {short} {r}`, or check out another branch")
        }
        None => "check out an existing branch".to_string(),
    };
    Some(format!(
        "HEAD is on branch {short}, which does not exist (no commit to use as the base); {fix}"
    ))
}

/// Full ref names (`refs/heads/…`) of the branches checked out in any work tree of `repo`.
pub fn checked_out_branches(repo: &Path) -> Result<Vec<String>> {
    let s = git_out(repo, &["worktree", "list", "--porcelain"])?;
    Ok(s.lines()
        .filter_map(|l| l.strip_prefix("branch "))
        .map(str::to_string)
        .collect())
}

/// The common git directory shared by the main work tree and all linked work trees. Run directories
/// default beneath this so that a run is scoped to one clone and survives work-tree churn.
pub fn common_dir(repo: &Path) -> Result<PathBuf> {
    let s = git_out(repo, &["rev-parse", "--git-common-dir"])?;
    let p = PathBuf::from(s.trim());
    if p.is_absolute() {
        Ok(p)
    } else {
        Ok(repo.join(p))
    }
}

/// Candidate commits in `base..range_tip`, oldest first. Oldest-first is required so that a cherry-pick
/// sequence, were one ever applied cumulatively, would match upstream order; the spine applies each in
/// isolation but preserves the order for a stable, resumable worklist.
pub fn range(repo: &Path, base: &str, range_tip: &str) -> Result<Vec<Commit>> {
    range_spec(repo, &format!("{base}..{range_tip}"))
}

/// Candidate commits for a rev-list range specification, oldest first. The specification is passed to
/// `git rev-list` verbatim, so a two- or three-dot range (`A..B`, `A...B`) selects an arbitrary slice of
/// history independent of the apply base. A bare ref is rejected, since a lone ref would enumerate its
/// whole ancestry rather than a bounded candidate set.
pub fn range_spec(repo: &Path, spec: &str) -> Result<Vec<Commit>> {
    if !spec.contains("..") {
        bail!("range '{spec}' is not a range expression; use a bounded form such as A..B");
    }
    let fmt = "%H%x1f%h%x1f%s";
    let out = git_out(
        repo,
        &[
            "rev-list",
            "--reverse",
            &format!("--pretty=format:{fmt}"),
            "--no-commit-header",
            spec,
        ],
    )?;
    parse_commits(&out)
}

/// Parse `git rev-list --pretty` output where each line is `sha\x1fshort\x1fsubject`.
fn parse_commits(out: &str) -> Result<Vec<Commit>> {
    let mut v = Vec::new();
    for line in out.lines() {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, '\u{1f}');
        let sha = parts
            .next()
            .ok_or_else(|| anyhow!("malformed rev-list line"))?;
        let short = parts.next().unwrap_or("");
        let subject = parts.next().unwrap_or("");
        v.push(Commit {
            sha: sha.to_string(),
            short: short.to_string(),
            subject: subject.to_string(),
        });
    }
    Ok(v)
}

/// Look one commit up by revision for the one-line fields. Used when the worklist is a list of bare
/// shas rather than a range.
pub fn describe(repo: &Path, rev: &str) -> Result<Commit> {
    let out = git_out(repo, &["show", "-s", "--format=%H%x1f%h%x1f%s", rev])?;
    parse_commits(&out)?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no commit for {rev}"))
}

/// Paths a commit touched, via `git show --name-only`. Feeds relevance filtering and is recorded with
/// the result for later path-intersection analysis.
pub fn changed_paths(repo: &Path, rev: &str) -> Result<Vec<String>> {
    let out = git_out(
        repo,
        &["show", "--no-renames", "--name-only", "--format=", rev],
    )?;
    Ok(out
        .lines()
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect())
}

/// The paths changed by each of `shas`, read in one `git log --no-walk --stdin --name-only` pass
/// (renames as delete plus add, as in `changed_paths`). Commits git does not report are absent from
/// the map.
pub fn changed_paths_many(
    repo: &Path,
    shas: &[String],
) -> Result<std::collections::HashMap<String, Vec<String>>> {
    use std::io::Write;
    use std::process::Stdio;
    let mut map = std::collections::HashMap::new();
    if shas.is_empty() {
        return Ok(map);
    }
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args([
            "log",
            "--no-walk=unsorted",
            "--stdin",
            "--no-renames",
            "--name-only",
            "--format=%x1e%H",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("spawning git log for changed paths")?;
    let mut stdin = child.stdin.take().context("changed-paths stdin")?;
    let input: String = shas.iter().map(|s| format!("{s}\n")).collect();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(input.as_bytes());
    });
    let out = child.wait_with_output().context("reading changed paths")?;
    let _ = writer.join();
    for entry in String::from_utf8_lossy(&out.stdout).split('\u{1e}') {
        let mut lines = entry.lines();
        let Some(sha) = lines.next().map(str::trim).filter(|s| s.len() >= 40) else {
            continue;
        };
        let paths: Vec<String> = lines
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect();
        map.insert(sha.to_string(), paths);
    }
    Ok(map)
}

/// Add a detached work tree at `path`, checked out at `at`. A pre-existing tree at the same path is
/// force-removed and the work-tree list pruned first, so an interrupted prior run self-heals without a
/// stored cleanup record.
pub fn worktree_add(repo: &Path, path: &Path, at: &str) -> Result<()> {
    let _ = git_status(
        repo,
        &["worktree", "remove", "--force", &path.to_string_lossy()],
    );
    let _ = git_status(repo, &["worktree", "prune"]);
    if path.exists() {
        std::fs::remove_dir_all(path).ok();
    }
    git_out(
        repo,
        &[
            "worktree",
            "add",
            "--detach",
            "--force",
            &path.to_string_lossy(),
            at,
        ],
    )?;
    Ok(())
}

/// Remove a linked work tree and prune the administrative entry. Errors are swallowed because removal
/// runs on teardown where a partially created tree is acceptable.
pub fn worktree_remove(repo: &Path, path: &Path) {
    let _ = git_status(
        repo,
        &["worktree", "remove", "--force", &path.to_string_lossy()],
    );
    let _ = git_status(repo, &["worktree", "prune"]);
    if path.exists() {
        std::fs::remove_dir_all(path).ok();
    }
}

/// Return the work tree to a pristine checkout of `base`: abort any in-progress cherry-pick, hard-reset
/// to base, and drop untracked files. Build output is written out-of-tree (the build command's `O=`),
/// so the tree is clean after this and each candidate applies onto an identical starting point.
pub fn reset_to(worktree: &Path, base: &str) -> Result<()> {
    let _ = git_status(worktree, &["cherry-pick", "--abort"]);
    let _ = git_status(worktree, &["merge", "--abort"]);
    git_out(worktree, &["reset", "--hard", base])?;
    git_out(worktree, &["clean", "-fd"])?;
    Ok(())
}

/// Outcome of attempting to apply one candidate onto the reset work tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// Applied cleanly; the tree now contains the candidate's change.
    Clean,
    /// The change is already present on base; the cherry-pick produced an empty commit.
    AlreadyApplied,
    /// The change does not apply; `files` lists the unmerged paths.
    Conflict { files: Vec<String> },
}

/// Cherry-pick `rev` onto the current work-tree HEAD without committing (`-n`), recording provenance in
/// the would-be message is unnecessary because nothing is committed. The index is inspected to tell a
/// clean application from an already-applied no-op from a textual conflict.
pub fn cherry_pick(worktree: &Path, rev: &str) -> Result<ApplyOutcome> {
    // With rerere on, a conflict resolved once by hand (`toboggan resolve`) applies here.
    let mut args: Vec<&str> = RERERE.to_vec();
    args.extend(["cherry-pick", "--no-commit", rev]);
    let status = git_status(worktree, &args)?;
    let unmerged = unmerged_files(worktree)?;
    if !unmerged.is_empty() {
        return Ok(ApplyOutcome::Conflict { files: unmerged });
    }
    if status.success() {
        // A successful `-n` cherry-pick that staged nothing means the change is already present.
        if staged_is_empty(worktree)? {
            Ok(ApplyOutcome::AlreadyApplied)
        } else {
            Ok(ApplyOutcome::Clean)
        }
    } else {
        // Non-zero exit with no unmerged files is git reporting an empty pick (already applied).
        Ok(ApplyOutcome::AlreadyApplied)
    }
}

/// Revert a set of commits in the work tree without committing (`git revert --no-commit <revs...>`).
/// The commits are reverted in the order given, so the caller passes them newest-first. The outcome
/// mirrors `cherry_pick`: `Clean` when the whole set reverts and stages a change, `AlreadyApplied` when
/// the reverse is empty (the commits are not present to revert), `Conflict` when the reverse patch does
/// not apply, listing the unmerged paths. Run in a throwaway work tree: it mutates the index.
pub fn revert_set(worktree: &Path, revs: &[String]) -> Result<ApplyOutcome> {
    if revs.is_empty() {
        return Ok(ApplyOutcome::AlreadyApplied);
    }
    let mut args: Vec<&str> = vec!["revert", "--no-commit"];
    args.extend(revs.iter().map(String::as_str));
    let status = git_status(worktree, &args)?;
    let unmerged = unmerged_files(worktree)?;
    if !unmerged.is_empty() {
        return Ok(ApplyOutcome::Conflict { files: unmerged });
    }
    if status.success() {
        if staged_is_empty(worktree)? {
            Ok(ApplyOutcome::AlreadyApplied)
        } else {
            Ok(ApplyOutcome::Clean)
        }
    } else {
        Ok(ApplyOutcome::AlreadyApplied)
    }
}

/// The merge base of `a` and `b`.
pub fn merge_base(repo: &Path, a: &str, b: &str) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["merge-base", a, b])
        .output()
        .context("spawning git merge-base")?;
    if !out.status.success() {
        bail!("no merge base between {a} and {b}");
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The members of `shas` that are ancestors of `base` (or `base` itself), found with one walk of
/// the base's history instead of one `git merge-base --is-ancestor` per sha. Shas the repository
/// does not have are left out without walking. Answers are kept in
/// `<git-common-dir>/benos-kernel-tool/ancestry/<base>` (a base's ancestry never changes), so a
/// later call for the same base walks only for shas not asked about before.
pub fn ancestors_among(
    repo: &Path,
    base: &str,
    shas: &std::collections::HashSet<String>,
) -> Result<std::collections::HashSet<String>> {
    use std::collections::{HashMap, HashSet};
    use std::io::{BufRead, Write};
    use std::process::Stdio;
    let base = resolve(repo, base)?;
    let cache = common_dir(repo)
        .ok()
        .map(|d| d.join("benos-kernel-tool").join("ancestry").join(&base));
    let mut known: HashMap<String, bool> = HashMap::new();
    if let Some(text) = cache.as_ref().and_then(|p| std::fs::read_to_string(p).ok()) {
        for l in text.lines() {
            if let Some((sha, v)) = l.split_once(' ') {
                known.insert(sha.to_string(), v == "1");
            }
        }
    }
    let mut todo: Vec<String> = shas
        .iter()
        .filter(|s| !known.contains_key(*s))
        .cloned()
        .collect();
    let mut found: HashMap<String, bool> = HashMap::new();
    if !todo.is_empty() {
        // Which of them exist (one `cat-file --batch-check`); a missing one is no ancestor.
        let mut child = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["cat-file", "--batch-check=%(objectname) %(objecttype)"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("spawning git cat-file")?;
        let mut stdin = child.stdin.take().context("cat-file stdin")?;
        let input: String = todo.iter().map(|s| format!("{s}\n")).collect();
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(input.as_bytes());
        });
        let out = child.wait_with_output().context("reading cat-file")?;
        let _ = writer.join();
        let present: HashSet<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.strip_suffix(" commit"))
            .map(String::from)
            .collect();
        for s in &todo {
            if !present.contains(s) {
                found.insert(s.clone(), false);
            }
        }
        todo.retain(|s| present.contains(s));
    }
    if !todo.is_empty() {
        // One walk of the base's history; it stops once every sha asked about has been seen.
        let mut want: HashSet<String> = todo.iter().cloned().collect();
        let mut child = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["rev-list", &base])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("spawning git rev-list")?;
        let stdout = child.stdout.take().context("rev-list pipe")?;
        for line in std::io::BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if want.remove(line.trim()) {
                found.insert(line.trim().to_string(), true);
                if want.is_empty() {
                    break;
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        for s in want {
            found.insert(s, false);
        }
    }
    if let (Some(path), false) = (&cache, found.is_empty()) {
        if let Some(d) = path.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let text: String = found
                .iter()
                .map(|(s, v)| format!("{s} {}\n", if *v { 1 } else { 0 }))
                .collect();
            let _ = f.write_all(text.as_bytes());
        }
    }
    known.extend(found);
    Ok(shas
        .iter()
        .filter(|s| known.get(*s) == Some(&true))
        .cloned()
        .collect())
}

/// The tree object id of commit `rev`.
pub fn tree(repo: &Path, rev: &str) -> Result<String> {
    Ok(
        git_out(repo, &["rev-parse", "--verify", &format!("{rev}^{{tree}}")])?
            .trim()
            .to_string(),
    )
}

/// Whether `a` is an ancestor of `b` (`git merge-base --is-ancestor`). Used to order revert targets
/// oldest-first so the search range spans every target's descendants, and by the gate to tell a
/// fast-forward from a move that would drop commits.
pub fn is_ancestor(repo: &Path, a: &str, b: &str) -> Result<bool> {
    Ok(git_status(repo, &["merge-base", "--is-ancestor", a, b])?.success())
}

/// The given shas in topological order, oldest first, restricted to those not already reachable from
/// `base`. A commit of the set that is an ancestor of the base (already landed) is omitted. Used to stack
/// a chosen candidate set in upstream order regardless of the order it was supplied in.
pub fn order_oldest_first(repo: &Path, base: &str, shas: &[String]) -> Result<Vec<String>> {
    if shas.is_empty() {
        return Ok(Vec::new());
    }
    let want: std::collections::HashSet<&str> = shas.iter().map(String::as_str).collect();
    let mut args: Vec<&str> = vec!["rev-list", "--reverse", "--topo-order"];
    args.extend(shas.iter().map(String::as_str));
    args.push("--not");
    args.push(base);
    let out = git_out(repo, &args)?;
    Ok(out
        .lines()
        .map(str::trim)
        .filter(|l| want.contains(l))
        .map(String::from)
        .collect())
}

/// Outcome of stacking one commit onto the integration work tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StackStep {
    /// Applied and committed; the stack grew by one.
    Committed,
    /// The change is already present in the stack; nothing was committed.
    Empty,
    /// The change does not apply on top of the stack so far; `files` lists the unmerged paths.
    Conflict { files: Vec<String> },
}

/// Which way a commit is carried onto a stack: applied forward, or its reverse applied. Serialized
/// as `pick` / `revert` (the secure worker's saved progress stores it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Pick,
    Revert,
}

/// Configuration every pick and revert in a tool work tree runs with: rerere records each conflict
/// and replays a recorded resolution (`rerere.autoUpdate` stages it), and conflict markers carry
/// the common ancestor (`zdiff3`) for whoever resolves by hand. rerere's cache is in the common
/// git directory, so a resolution recorded once serves every work tree of the repository.
pub const RERERE: [&str; 6] = [
    "-c",
    "rerere.enabled=true",
    "-c",
    "rerere.autoUpdate=true",
    "-c",
    "merge.conflictStyle=zdiff3",
];

/// Apply `rev` (forward or reversed) onto the work tree's HEAD and commit it with `message`, keeping the
/// original author for a pick. A conflict is backed out, leaving the stack as it was, so the caller can
/// record it and carry on with the next commit; an empty result commits nothing.
pub fn stack_commit(
    worktree: &Path,
    rev: &str,
    direction: Direction,
    message: &str,
) -> Result<StackStep> {
    Ok(stack_commit_with(worktree, rev, direction, message, &[])?.0)
}

/// `stack_commit` with extra options for the pick or revert (`-X ignore-space-change`, for
/// instance). The flag is true when rerere replayed a recorded resolution to make it apply.
pub fn stack_commit_with(
    worktree: &Path,
    rev: &str,
    direction: Direction,
    message: &str,
    extra: &[&str],
) -> Result<(StackStep, bool)> {
    let verb = match direction {
        Direction::Pick => "cherry-pick",
        Direction::Revert => "revert",
    };
    let mut args: Vec<&str> = RERERE.to_vec();
    args.extend([verb, "--no-commit"]);
    args.extend_from_slice(extra);
    args.push(rev);
    let out = run(worktree, &args)?;
    let replayed = String::from_utf8_lossy(&out.stderr).contains("using previous resolution")
        || String::from_utf8_lossy(&out.stdout).contains("using previous resolution");
    let unmerged = unmerged_files(worktree)?;
    if !unmerged.is_empty() {
        let _ = git_status(worktree, &[verb, "--abort"]);
        git_out(worktree, &["reset", "-q", "--hard", "HEAD"])?;
        git_out(worktree, &["clean", "-fdq"])?;
        return Ok((StackStep::Conflict { files: unmerged }, false));
    }
    if staged_is_empty(worktree)? {
        let _ = git_status(worktree, &[verb, "--abort"]);
        git_out(worktree, &["reset", "-q", "--hard", "HEAD"])?;
        return Ok((StackStep::Empty, replayed));
    }
    match direction {
        // `-C` carries the original author and date; the message is then replaced (amend keeps the
        // author) to add the provenance trailer.
        Direction::Pick => {
            git_out(worktree, &["commit", "-q", "--no-verify", "-C", rev])?;
            git_out(
                worktree,
                &["commit", "-q", "--no-verify", "--amend", "-m", message],
            )?;
        }
        Direction::Revert => {
            git_out(worktree, &["commit", "-q", "--no-verify", "-m", message])?;
        }
    }
    let _ = git_status(worktree, &[verb, "--quit"]);
    Ok((StackStep::Committed, replayed))
}

/// Apply `patch` onto the work tree and commit it with the author of `author_of` and `message`
/// (`git apply --index`, then `commit -C`, then the message replaced). `false`, with the work tree
/// back at HEAD, when the patch does not apply or changes nothing.
pub fn stack_commit_patch(
    worktree: &Path,
    patch: &[u8],
    author_of: &str,
    message: &str,
) -> Result<bool> {
    use std::io::Write as _;
    let mut child = cmd(worktree)
        .args(["apply", "--index"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("spawning git apply")?;
    {
        let mut stdin = child.stdin.take().context("git apply stdin")?;
        let _ = stdin.write_all(patch);
    }
    let applied = child.wait().context("waiting for git apply")?.success();
    if !applied || staged_is_empty(worktree)? {
        git_out(worktree, &["reset", "-q", "--hard", "HEAD"])?;
        git_out(worktree, &["clean", "-fdq"])?;
        return Ok(false);
    }
    git_out(worktree, &["commit", "-q", "--no-verify", "-C", author_of])?;
    git_out(
        worktree,
        &["commit", "-q", "--no-verify", "--amend", "-m", message],
    )?;
    Ok(true)
}

/// Full commit shas for abbreviated ones, one `git cat-file --batch-check` for all; a short sha
/// that is missing or ambiguous is left out.
pub fn resolve_shorts(
    repo: &Path,
    shorts: &[String],
) -> Result<std::collections::HashMap<String, String>> {
    let mut child = cmd(repo)
        .args(["cat-file", "--batch-check=%(objectname) %(objecttype)"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("spawning git cat-file")?;
    let mut stdin = child.stdin.take().context("cat-file stdin")?;
    let input: String = shorts.iter().map(|s| format!("{s}\n")).collect();
    let writer = std::thread::spawn(move || {
        use std::io::Write as _;
        let _ = stdin.write_all(input.as_bytes());
    });
    let out = child.wait_with_output().context("reading git cat-file")?;
    let _ = writer.join();
    // One output line per input line, in order: `<full> commit`, or `<input> missing|ambiguous`.
    Ok(shorts
        .iter()
        .zip(String::from_utf8_lossy(&out.stdout).lines())
        .filter_map(|(s, l)| {
            let (full, kind) = l.split_once(' ')?;
            (kind == "commit" && full.len() == 40).then(|| (s.clone(), full.to_string()))
        })
        .collect())
}

/// The first twelve characters of a sha (the whole string when shorter): the one short form used in
/// every message, ref name and report.
pub fn short(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
}

/// The full commit message of `rev`.
pub fn message(repo: &Path, rev: &str) -> Result<String> {
    git_out(repo, &["log", "-1", "--format=%B", rev])
}

/// Write `base..HEAD` of a work tree as a numbered patch series into `out_dir`, numbering from
/// `start`, and return the patch paths in order (`git format-patch` prints each name it writes).
pub fn format_patch(
    worktree: &Path,
    base: &str,
    out_dir: &Path,
    start: usize,
) -> Result<Vec<PathBuf>> {
    let out = git_out(
        worktree,
        &[
            "format-patch",
            "--no-signature",
            "--start-number",
            &start.to_string(),
            "-o",
            &out_dir.to_string_lossy(),
            &format!("{base}..HEAD"),
        ],
    )?;
    Ok(out
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(PathBuf::from)
        .collect())
}

/// `base..HEAD` of a work tree as one mbox (`git format-patch --stdout`), for `git am`.
pub fn format_patch_stdout(worktree: &Path, base: &str) -> Result<String> {
    git_out(
        worktree,
        &[
            "format-patch",
            "--stdout",
            "--no-signature",
            &format!("{base}..HEAD"),
        ],
    )
}

/// The given shas newest first: each comes before every one of the others that is its ancestor, so
/// reverting them in this order never reverts a commit before a later one built on it. Pairwise
/// ancestry checks; meant for a hand-picked set, not a whole range.
pub fn order_newest_first(repo: &Path, shas: &[String]) -> Result<Vec<String>> {
    let mut left: Vec<String> = shas.to_vec();
    let mut out = Vec::with_capacity(left.len());
    while !left.is_empty() {
        let mut pick = 0;
        'next: for (i, a) in left.iter().enumerate() {
            for (j, b) in left.iter().enumerate() {
                if i != j && a != b && is_ancestor(repo, a, b)? {
                    continue 'next;
                }
            }
            pick = i;
            break;
        }
        out.push(left.remove(pick));
    }
    Ok(out)
}

/// The all-zero object id: as the expected old value of `update-ref`, it means "must not exist".
const ZERO_OID: &str = "0000000000000000000000000000000000000000";

/// Move the full ref `name` to `new` only if it currently holds `old` (`None`: only if it does not
/// exist), recording `reflog`. Returns false when the ref held something else. Plumbing for
/// `gate.rs`; nothing else calls it.
pub(crate) fn update_ref_cas(
    repo: &Path,
    name: &str,
    new: &str,
    old: Option<&str>,
    reflog: &str,
) -> Result<bool> {
    let out = run(
        repo,
        &[
            "update-ref",
            "-m",
            reflog,
            name,
            new,
            old.unwrap_or(ZERO_OID),
        ],
    )?;
    Ok(out.status.success())
}

/// Delete the full ref `name` only if it currently holds `old`. Plumbing for `gate.rs`.
pub(crate) fn delete_ref_cas(repo: &Path, name: &str, old: &str) -> Result<bool> {
    Ok(run(repo, &["update-ref", "-d", name, old])?
        .status
        .success())
}

/// The object a full ref name points at, `None` when the ref does not exist.
pub fn ref_value(repo: &Path, name: &str) -> Result<Option<String>> {
    let out = run(repo, &["rev-parse", "--verify", "--quiet", name])?;
    Ok(out
        .status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string()))
}

/// The checked-out branch's full ref name (`refs/heads/…`), `None` when HEAD is detached.
pub fn head_ref(repo: &Path) -> Result<Option<String>> {
    let out = run(repo, &["symbolic-ref", "-q", "HEAD"])?;
    Ok(out
        .status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string()))
}

/// The checked-out branch's short name, `None` when HEAD is detached.
pub fn current_branch(repo: &Path) -> Result<Option<String>> {
    Ok(head_ref(repo)?.map(|r| r.strip_prefix("refs/heads/").unwrap_or(&r).to_string()))
}

/// `git for-each-ref --format=<format> <patterns...>`, one line per ref.
pub fn for_each_ref(repo: &Path, format: &str, patterns: &[&str]) -> Result<Vec<String>> {
    let mut args = vec!["for-each-ref", "--format", format];
    args.extend_from_slice(patterns);
    Ok(git_out(repo, &args)?
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

/// The current HEAD of a work tree as a full sha.
pub fn worktree_head(worktree: &Path) -> Result<String> {
    Ok(git_out(worktree, &["rev-parse", "HEAD"])?
        .trim()
        .to_string())
}

/// The current HEAD commit, resolved to a full object id.
pub fn head(repo: &Path) -> Result<String> {
    resolve(repo, "HEAD")
}

/// A commit in a search range, carrying the fields and message body the revert-impact analysis needs.
#[derive(Debug, Clone)]
pub struct RangeCommit {
    pub commit: Commit,
    /// Full commit message body (everything after the subject), for trailer scanning.
    pub body: String,
}

/// Commits in `spec` (a range such as `A..HEAD`), newest-first, with the message body. A record
/// separator delimits commits so a multi-line body stays whole. Merge commits are excluded: a merge is
/// not a revert candidate, and its touch of a file is the merge carrying another commit's change, not a
/// dependency of its own.
pub fn log_range(repo: &Path, spec: &str) -> Result<Vec<RangeCommit>> {
    let out = git_out(
        repo,
        &["log", "--no-merges", &format!("--format={RANGE_FMT}"), spec],
    )?;
    Ok(parse_range_log(&out))
}

/// `git log` format read by `parse_range_log`: unit separators between fields, a record separator
/// after each commit.
const RANGE_FMT: &str = "%H%x1f%h%x1f%s%x1f%b%x1e";

/// The commits on `branch` that `into` holds neither as the same commit nor as a patch-identical
/// copy (`git log --cherry-pick --right-only into...branch`), newest first, merges excluded. A
/// commit carried into `into` under another sha (rebased, or picked again) is therefore not
/// reported as unmerged. The patch match is the survey's (`survey::unmatched_right`): cached patch
/// ids over several processes, instead of one single-threaded `git log --cherry-pick`.
pub fn log_unmerged(repo: &Path, into: &str, branch: &str) -> Result<Vec<RangeCommit>> {
    let shas = crate::survey::unmatched_right(repo, into, branch)?;
    if shas.is_empty() {
        return Ok(Vec::new());
    }
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["log", "--no-walk=unsorted", "--stdin"])
        .arg(format!("--format={RANGE_FMT}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning git log for unmerged commits")?;
    let mut stdin = child.stdin.take().context("git log stdin")?;
    let input: String = shas.iter().map(|s| format!("{s}\n")).collect();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(input.as_bytes());
    });
    let out = child
        .wait_with_output()
        .context("reading unmerged commits")?;
    let _ = writer.join();
    if !out.status.success() {
        anyhow::bail!(
            "git log failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(parse_range_log(&String::from_utf8_lossy(&out.stdout)))
}

/// Local branch names under `prefix` (for example `toboggan/`), sorted by name.
pub fn branches_under(repo: &Path, prefix: &str) -> Result<Vec<String>> {
    let pattern = format!("refs/heads/{}", prefix.trim_end_matches('/'));
    let out = git_out(
        repo,
        &[
            "for-each-ref",
            "--sort=refname",
            "--format=%(refname:short)",
            &pattern,
        ],
    )?;
    Ok(out
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect())
}

fn parse_range_log(out: &str) -> Vec<RangeCommit> {
    let mut v = Vec::new();
    for rec in out.split('\u{1e}') {
        let rec = rec.trim_start_matches('\n');
        if rec.trim().is_empty() {
            continue;
        }
        let mut f = rec.splitn(4, '\u{1f}');
        let sha = f.next().unwrap_or("").to_string();
        if sha.is_empty() {
            continue;
        }
        let short = f.next().unwrap_or("").to_string();
        let subject = f.next().unwrap_or("").to_string();
        let body = f.next().unwrap_or("").to_string();
        v.push(RangeCommit {
            commit: Commit {
                sha,
                short,
                subject,
            },
            body,
        });
    }
    v
}

/// The shas in `spec` whose commit touched any of `paths`, via a path-limited `git log`. Returns an empty
/// set when `paths` is empty (a path-less log would match the whole range). Merge commits are excluded so
/// a hot file (one every stable merge carries) does not drown the real changes in merge noise.
pub fn commits_touching(
    repo: &Path,
    spec: &str,
    paths: &[String],
) -> Result<std::collections::HashSet<String>> {
    if paths.is_empty() {
        return Ok(std::collections::HashSet::new());
    }
    let mut args: Vec<&str> = vec!["log", "--no-merges", "--format=%H", spec, "--"];
    args.extend(paths.iter().map(String::as_str));
    let out = git_out(repo, &args)?;
    Ok(out
        .lines()
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect())
}

/// Unmerged (conflicted) paths from `git diff --name-only --diff-filter=U`.
pub fn unmerged_files(worktree: &Path) -> Result<Vec<String>> {
    let out = git_out(worktree, &["diff", "--name-only", "--diff-filter=U"])?;
    Ok(out
        .lines()
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect())
}

/// True when nothing is staged relative to HEAD (`git diff --cached --quiet` exits 0).
fn staged_is_empty(worktree: &Path) -> Result<bool> {
    let status = git_status(worktree, &["diff", "--cached", "--quiet"])?;
    Ok(status.success())
}

/// The stable patch id of `rev` (`git show <rev> | git patch-id --stable`): equal for two commits
/// that make the same change, whatever their parents or messages. `None` for a commit with no diff.
pub fn patch_id(repo: &Path, rev: &str) -> Result<Option<String>> {
    let show = git_out(
        repo,
        &[
            "show",
            "--no-color",
            "--no-ext-diff",
            "--pretty=format:",
            rev,
        ],
    )?;
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["patch-id", "--stable"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .context("spawning git patch-id")?;
    {
        use std::io::Write as _;
        let mut stdin = child.stdin.take().context("git patch-id stdin")?;
        stdin
            .write_all(show.as_bytes())
            .context("writing to git patch-id")?;
    }
    let out = child
        .wait_with_output()
        .context("waiting for git patch-id")?;
    Ok(String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .map(String::from))
}

/// The number of non-merge commits in `spec` (`git rev-list --count --no-merges`).
pub fn count(repo: &Path, spec: &str) -> Result<usize> {
    let out = git_out(repo, &["rev-list", "--count", "--no-merges", spec])?;
    out.trim()
        .parse()
        .with_context(|| format!("counting {spec}: {}", out.trim()))
}

/// The tree of merging `theirs` into `ours`, written to the object store without touching any
/// index or work tree (`git merge-tree --write-tree`, git 2.38 or later). `Err` carries the paths
/// that conflict. Plumbing for `gate.rs`.
pub(crate) fn merge_tree(
    repo: &Path,
    ours: &str,
    theirs: &str,
) -> Result<std::result::Result<String, Vec<String>>> {
    let out = run(
        repo,
        &[
            "merge-tree",
            "--write-tree",
            "--name-only",
            "--no-messages",
            ours,
            theirs,
        ],
    )?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = text.lines();
    let tree = lines.next().unwrap_or("").trim().to_string();
    match out.status.code() {
        Some(0) if !tree.is_empty() => Ok(Ok(tree)),
        Some(1) => Ok(Err(lines
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect())),
        _ => bail!(
            "git merge-tree failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    }
}

/// A commit object for `tree` with `parents` and `message`, made without touching any ref, index
/// or work tree. Author and committer are the configured user. Plumbing for `gate.rs`.
pub(crate) fn commit_tree(
    repo: &Path,
    tree: &str,
    parents: &[&str],
    message: &str,
) -> Result<String> {
    let mut args = vec!["commit-tree", tree];
    for p in parents {
        args.extend_from_slice(&["-p", p]);
    }
    args.extend_from_slice(&["-m", message]);
    Ok(git_out(repo, &args)?.trim().to_string())
}

/// Move the index and work tree of `repo` from commit `from` to commit `to` as `git checkout`
/// does (`git read-tree -m -u`): files the two commits share unchanged keep any uncommitted edit.
/// Refused, with nothing changed, when an edited or untracked file is one the move would
/// overwrite; `Err` carries git's explanation. No ref moves. Plumbing for `gate.rs`.
pub(crate) fn move_checkout(
    repo: &Path,
    from: &str,
    to: &str,
) -> Result<std::result::Result<(), String>> {
    let out = run(repo, &["read-tree", "-m", "-u", from, to])?;
    if out.status.success() {
        Ok(Ok(()))
    } else {
        Ok(Err(String::from_utf8_lossy(&out.stderr).trim().to_string()))
    }
}

/// Tracked files with uncommitted changes (staged or not), as paths.
pub fn edited_paths(repo: &Path) -> Result<Vec<String>> {
    Ok(
        git_out(repo, &["status", "--porcelain", "--untracked-files=no"])?
            .lines()
            .map(|l| l.get(3..).unwrap_or(l).to_string())
            .collect(),
    )
}

/// Set uncommitted tracked changes aside (`git stash push`) under `message`. False when there was
/// nothing to set aside. Plumbing for `gate.rs`.
pub(crate) fn stash_push(repo: &Path, message: &str) -> Result<bool> {
    let before = run(repo, &["rev-parse", "-q", "--verify", "refs/stash"])?;
    git_out(repo, &["stash", "push", "-q", "-m", message])?;
    let after = run(repo, &["rev-parse", "-q", "--verify", "refs/stash"])?;
    Ok(after.stdout != before.stdout)
}

/// Re-apply the newest stash entry onto the checked-out commit and drop it. When the edits do not
/// apply cleanly the work tree and index are put back to `head` and the entry is kept; returns
/// whether it applied. Plumbing for `gate.rs`.
pub(crate) fn stash_restore(repo: &Path, head: &str) -> Result<bool> {
    if run(repo, &["stash", "apply", "-q"])?.status.success() {
        git_out(repo, &["stash", "drop", "-q"])?;
        return Ok(true);
    }
    git_out(repo, &["reset", "-q", "--hard", head])?;
    Ok(false)
}

/// Record `sha` as `ORIG_HEAD`, the commit `git reset --hard ORIG_HEAD` returns to.
pub(crate) fn set_orig_head(repo: &Path, sha: &str) -> Result<()> {
    git_out(repo, &["update-ref", "ORIG_HEAD", sha])?;
    Ok(())
}
