// The write gate refuses what would drop commits from a user branch or clobber state it did not
// expect, and moves the tool's own refs freely.

use std::path::Path;
use std::process::Command;

use toboggan::gate::{self, ns, Outcome};

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?}: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn commit(dir: &Path, file: &str, msg: &str) -> String {
    std::fs::write(dir.join(file), msg).unwrap();
    git(dir, &["add", file]);
    git(dir, &["commit", "-q", "-m", msg]);
    git(dir, &["rev-parse", "HEAD"])
}

fn repo(tmp: &Path) -> (std::path::PathBuf, String, String) {
    let repo = tmp.join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    let c1 = commit(&repo, "a", "one");
    let c2 = commit(&repo, "b", "two");
    (repo, c1, c2)
}

fn refused(o: &Outcome) -> bool {
    matches!(o, Outcome::Refused { .. })
}

#[test]
fn user_branches_only_grow_and_tool_refs_move_freely() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, c1, c2) = repo(tmp.path());

    // A user branch is not moved backwards (that would drop c2) …
    let o = gate::place_branch(&repo, "main", &c1, "test").unwrap();
    assert!(refused(&o), "{o:?}");
    assert_eq!(git(&repo, &["rev-parse", "main"]), c2);
    // … but is created, and fast-forwarded.
    gate::place_branch(&repo, "side", &c1, "test")
        .unwrap()
        .ok()
        .unwrap();
    gate::place_branch(&repo, "side", &c2, "test")
        .unwrap()
        .ok()
        .unwrap();
    assert_eq!(git(&repo, &["rev-parse", "side"]), c2);

    // A tool branch moves anywhere.
    let x = ns::branch("x");
    gate::place_branch(&repo, &x, &c2, "test")
        .unwrap()
        .ok()
        .unwrap();
    gate::place_branch(&repo, &x, &c1, "test")
        .unwrap()
        .ok()
        .unwrap();
    assert_eq!(git(&repo, &["rev-parse", &x]), c1);

    // create_branch refuses an existing branch.
    assert!(refused(
        &gate::create_branch(&repo, &x, &c2, "test").unwrap()
    ));

    // A rewind against a stale expectation is refused.
    let o = gate::move_tool_ref(&repo, &ns::full(&x), &c2, Some(&c2), "test").unwrap();
    assert!(refused(&o), "{o:?}");
    assert_eq!(git(&repo, &["rev-parse", &x]), c1);

    // Rewinding or deleting a user branch through the tool paths is refused.
    assert!(refused(
        &gate::move_tool_ref(&repo, "refs/heads/main", &c1, Some(&c2), "test").unwrap()
    ));
    assert!(refused(
        &gate::delete_tool_ref(&repo, "refs/heads/main", &c2).unwrap()
    ));
    gate::delete_tool_ref(&repo, &ns::full(&x), &c1)
        .unwrap()
        .ok()
        .unwrap();
    assert!(git(&repo, &["branch", "--list", &x]).is_empty());
}
