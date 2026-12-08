// End-to-end exercise of `integrate` against synthetic repositories: a clean stack that builds, an
// inter-pick conflict, and a build break that reports the breaker plus gap-closer suggestions.

use std::path::Path;
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_repo(dir: &Path) {
    git(dir, &["init", "-q", "-b", "main"]);
    git(dir, &["config", "user.email", "t@example.com"]);
    git(dir, &["config", "user.name", "test"]);
    git(dir, &["config", "commit.gpgsign", "false"]);
}

fn commit(dir: &Path, name: &str, body: &str, msg: &str) -> String {
    std::fs::write(dir.join(name), body).unwrap();
    git(dir, &["add", name]);
    // A fixed author and date distinct from the committer, so a test can tell a commit that kept
    // its source's identity from one the tool authored itself.
    git(
        dir,
        &[
            "commit",
            "-q",
            "--author=Up Stream <up@stream.example>",
            "--date=2001-02-03T04:05:06+00:00",
            "-m",
            msg,
        ],
    );
    git(dir, &["rev-parse", "HEAD"])
}

fn integrate(repo: &Path, base: &str, build_cmd: &str, run_dir: &Path, extra: &[&str]) -> String {
    let bin = env!("CARGO_BIN_EXE_benos-kt");
    let mut args = vec![
        "integrate",
        "--repo",
        repo.to_str().unwrap(),
        "--base",
        base,
        "--build-cmd",
        build_cmd,
        "--run-dir",
        run_dir.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    let out = Command::new(bin).args(&args).output().unwrap();
    assert!(
        out.status.success(),
        "integrate failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn clean_stack_builds_and_leaves_branch() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();
    init_repo(repo);
    let base = commit(repo, "seed.txt", "seed\n", "base");
    // Two independent, cleanly-applying commits.
    let c1 = commit(repo, "foo.c", "foo\n", "add foo");
    let c2 = commit(repo, "bar.c", "bar\n", "add bar");

    let run_dir = tmp.path().join("run");
    let out = integrate(
        repo,
        &base,
        "true",
        &run_dir,
        &[&c1, &c2, "--branch", "validated"],
    );

    assert!(out.contains("apply and build"), "expected success:\n{out}");
    assert!(out.contains("add foo") && out.contains("add bar"), "{out}");
    assert!(
        out.contains("git cherry-pick"),
        "validated order missing:\n{out}"
    );
    // The branch was left pointing at the built stack.
    assert_eq!(
        git(repo, &["rev-parse", "--verify", "validated"]).len(),
        40,
        "branch not created"
    );
}

#[test]
fn inter_pick_conflict_is_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();
    init_repo(repo);
    let base = commit(repo, "foo.c", "line1\n", "base");
    // Two commits that each apply on the base but edit the same region differently.
    let c1 = commit(repo, "foo.c", "line1\nfrom-c1\n", "edit c1");
    git(repo, &["checkout", "-q", &base]);
    let c2 = commit(repo, "foo.c", "line1\nfrom-c2\n", "edit c2");

    let run_dir = tmp.path().join("run");
    let out = integrate(repo, &base, "true", &run_dir, &[&c1, &c2]);

    // c2 is dropped; c1 alone is kept.
    assert!(
        out.contains("conflicts with the stack"),
        "expected a conflict:\n{out}"
    );
    assert!(out.contains("1 of 2 commit(s) build together"), "{out}");
    assert!(out.contains("foo.c"), "conflicted file missing:\n{out}");
}

#[test]
fn build_break_reports_breaker_and_gap_closers() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();
    init_repo(repo);
    let base = commit(repo, "foo.c", "l1\n", "base");
    // c1 builds; c2 edits foo.c and drops a BREAK marker (the fake build fails when present); c3 is an
    // upstream commit that also touches foo.c but is not in the selection.
    let c1 = commit(repo, "foo.c", "l1\na\n", "add a");
    std::fs::write(repo.join("foo.c"), "l1\na\nb\n").unwrap();
    std::fs::write(repo.join("BREAK"), "x\n").unwrap();
    git(repo, &["add", "foo.c", "BREAK"]);
    git(repo, &["commit", "-q", "-m", "add b and break"]);
    let c2 = git(repo, &["rev-parse", "HEAD"]);
    let c3 = commit(repo, "foo.c", "l1\na\nb\nc\n", "later foo work");

    let run_dir = tmp.path().join("run");
    // The fake build fails when BREAK exists.
    let out = integrate(
        repo,
        &base,
        "test ! -e BREAK",
        &run_dir,
        &[&c1, &c2, "--upstream", &c3],
    );

    assert!(
        out.contains("1 of 2 commit(s) build together"),
        "expected one commit kept:\n{out}"
    );
    assert!(out.contains("add b and break"), "breaker missing:\n{out}");
    assert!(out.contains("breaks the build"), "reason missing:\n{out}");
    // c3 touches foo.c and is outside the selection: a suggested gap-closer.
    assert!(
        out.contains("later foo work"),
        "gap-closer suggestion missing:\n{out}"
    );
}

#[test]
fn a_breaking_commit_is_dropped_and_the_commits_above_it_still_integrate() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();
    init_repo(repo);
    let base = commit(repo, "a.c", "a\n", "base");
    // c1 builds; c2 adds a BREAK marker; c3 and c4 touch other files and build without c2.
    let c1 = commit(repo, "b.c", "b\n", "first");
    let c2 = commit(repo, "BREAK", "x\n", "breaks");
    let c3 = commit(repo, "c.c", "c\n", "third");
    let c4 = commit(repo, "d.c", "d\n", "fourth");
    let run_dir = tmp.path().join("run");
    let out = integrate(
        repo,
        &base,
        "test ! -e BREAK",
        &run_dir,
        &[&c1, &c2, &c3, &c4, "--branch", "built"],
    );
    assert!(out.contains("3 of 4 commit(s) build together"), "{out}");
    // Overall position lines: from nothing settled while applying, to all four at the end.
    assert!(out.contains("[integrate 0/4] applying 1 of 4"), "{out}");
    assert!(out.contains("finding the breaker"), "{out}");
    assert!(out.contains("[integrate 4/4] done"), "{out}");
    // The branch holds c1, c3 and c4 on the base, without the breaker. Each stack commit keeps
    // its source's subject, author and author date, and records the source in its body.
    let log = git(repo, &["log", "--format=%s", &format!("{base}..built")]);
    assert_eq!(
        log.lines().collect::<Vec<_>>(),
        ["fourth", "third", "first"],
        "{log}"
    );
    let ident = |rev: &str| git(repo, &["show", "-s", "--format=%an <%ae> %aI", rev]);
    let stacked: Vec<String> = git(repo, &["rev-list", &format!("{base}..built")])
        .lines()
        .map(str::to_string)
        .collect();
    for (made, src) in stacked.iter().zip([&c4, &c3, &c1]) {
        assert_eq!(ident(made), ident(src));
        let body = git(repo, &["show", "-s", "--format=%B", made]);
        assert!(
            body.contains(&format!("(cherry picked from commit {src})")),
            "{body}"
        );
    }
    // Per-commit outcomes for the browser.
    use toboggan::integrate::Outcome;
    let recs = toboggan::integrate::load_records(&run_dir);
    let outcome = |sha: &str| recs.iter().find(|r| r.commit == sha).map(|r| r.outcome);
    assert_eq!(outcome(&c1), Some(Outcome::Built));
    assert_eq!(outcome(&c2), Some(Outcome::Breaks));
    assert_eq!(outcome(&c3), Some(Outcome::Built));
    assert_eq!(outcome(&c4), Some(Outcome::Built));
    let broken = recs.iter().find(|r| r.commit == c2).unwrap();
    assert!(broken.log_path.is_some());
}
