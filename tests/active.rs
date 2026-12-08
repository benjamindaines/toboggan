// The active-job registry and `toboggan build-safe`: a registered work tree makes the repository
// unsafe to reset, except for the job's own build; a dropped or dead job does not.

use std::path::Path;
use std::process::Command;

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}");
}

fn build_safe(repo: &Path, own: Option<&Path>) -> (bool, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_toboggan"));
    cmd.current_dir(repo)
        .env_remove("BKT_REPO")
        .env_remove("BKT_WORKTREE")
        .arg("build-safe");
    if let Some(p) = own {
        cmd.env("BKT_WORKTREE", p);
    }
    let out = cmd.output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn build_safe_follows_the_registered_work_trees() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    std::fs::write(repo.join("a.c"), "1\n").unwrap();
    git(&repo, &["add", "a.c"]);
    git(&repo, &["commit", "-q", "-m", "one"]);

    let (ok, text) = build_safe(&repo, None);
    assert!(ok, "{text}");

    let wt_path = tmp.path().join("wt");
    let wt = toboggan::worktree::Worktree::create(&repo, &wt_path, "HEAD").unwrap();
    let (ok, text) = build_safe(&repo, None);
    assert!(
        !ok && text.contains("NOT SAFE") && text.contains("wt"),
        "{text}"
    );
    // The job's own build is not blocked by its own job.
    let (ok, text) = build_safe(&repo, Some(wt.path()));
    assert!(ok, "{text}");
    drop(wt);
    let (ok, text) = build_safe(&repo, None);
    assert!(ok, "{text}");

    // An entry left by a process that is gone is stale and removed.
    let mut child = Command::new("true").spawn().unwrap();
    let pid = child.id();
    child.wait().unwrap();
    let dir = toboggan::active::dir(&repo).unwrap();
    let stale = dir.join(format!("{pid}-0.json"));
    std::fs::write(
        &stale,
        serde_json::json!({"pid": pid, "command": "x", "worktree": "/nowhere", "started": 0})
            .to_string(),
    )
    .unwrap();
    let (ok, text) = build_safe(&repo, None);
    assert!(ok, "{text}");
    assert!(!stale.exists());

    // A leftover git lock is reported but does not decide the answer.
    std::fs::write(repo.join(".git/index.lock"), "").unwrap();
    let (ok, text) = build_safe(&repo, None);
    assert!(ok && text.contains("index.lock"), "{text}");
}
