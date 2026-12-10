// Patch export over a synthetic repository: a revert and picks stacked into a series that `git am`
// applies to the base, conflicts recorded without stopping the export, and independent mode.

use std::path::Path;
use std::process::Command;

use toboggan::export::{self, Config, Item, Outcome};
use toboggan::git::Direction;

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

fn commit(dir: &Path, file: &str, body: &str, msg: &str) -> String {
    std::fs::write(dir.join(file), body).unwrap();
    git(dir, &["add", file]);
    git(dir, &["commit", "-q", "-m", msg]);
    git(dir, &["rev-parse", "HEAD"])
}

fn init(dir: &Path) {
    git(dir, &["init", "-q", "-b", "main"]);
    git(dir, &["config", "user.email", "t@example.com"]);
    git(dir, &["config", "user.name", "test"]);
    git(dir, &["config", "commit.gpgsign", "false"]);
}

struct Repo {
    _tmp: tempfile::TempDir,
    repo: std::path::PathBuf,
    out: std::path::PathBuf,
    base: String,
    bad: String,
    u1: String,
    u2: String,
    u3: String,
}

/// History: `bad` (a later revert target) under the base. Upstream past the base: u1 (independent),
/// u2 (adds a line to f.c), u3 (edits the line u2 added, so it needs u2).
fn fixture() -> Repo {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    init(&repo);
    commit(&repo, "f.c", "one\n", "start");
    let bad = commit(&repo, "bad.c", "bug\n", "drivers: add the buggy thing");
    let base = commit(&repo, "g.c", "g\n", "the base");
    let u1 = commit(&repo, "h.c", "h\n", "net: independent fix");
    let u2 = commit(&repo, "f.c", "one\ntwo\n", "f: add two");
    let u3 = commit(&repo, "f.c", "one\nTWO\n", "f: fix two");
    git(&repo, &["checkout", "-q", "--detach", &base]);
    let out = tmp.path().join("out");
    Repo {
        _tmp: tmp,
        repo,
        out,
        base,
        bad,
        u1,
        u2,
        u3,
    }
}

fn item(sha: &str, direction: Direction) -> Item {
    Item {
        sha: sha.to_string(),
        direction,
        note: None,
    }
}

#[test]
fn stacked_series_applies_with_git_am() {
    let r = fixture();
    let cfg = Config {
        repo: r.repo.clone(),
        base: r.base.clone(),
        // Supplied out of order: the export orders reverts first, then picks oldest first.
        items: vec![
            item(&r.u3, Direction::Pick),
            item(&r.u1, Direction::Pick),
            item(&r.bad, Direction::Revert),
            item(&r.u2, Direction::Pick),
        ],
        out_dir: r.out.clone(),
        independent: false,
        cves: None,
        branch: None,
    };
    let e = export::run(&cfg).unwrap();
    let order: Vec<(&str, Direction)> = e
        .steps
        .iter()
        .map(|s| (s.item.sha.as_str(), s.item.direction))
        .collect();
    assert_eq!(
        order,
        vec![
            (r.bad.as_str(), Direction::Revert),
            (r.u1.as_str(), Direction::Pick),
            (r.u2.as_str(), Direction::Pick),
            (r.u3.as_str(), Direction::Pick),
        ]
    );
    assert_eq!(e.written(), 4);
    assert!(e.series.is_some());
    assert!(r.out.join("SUMMARY.txt").exists());

    // The series applies to the base in a fresh clone and reproduces the stacked tree.
    let clone = r.out.parent().unwrap().join("clone");
    git(
        r.repo.parent().unwrap(),
        &[
            "clone",
            "-q",
            r.repo.to_str().unwrap(),
            clone.to_str().unwrap(),
        ],
    );
    init(&clone);
    git(&clone, &["checkout", "-q", "--detach", &r.base]);
    git(
        &clone,
        &["am", "-q", e.series.as_ref().unwrap().to_str().unwrap()],
    );
    assert!(!clone.join("bad.c").exists());
    assert_eq!(
        std::fs::read_to_string(clone.join("f.c")).unwrap(),
        "one\nTWO\n"
    );
    let log = git(
        &clone,
        &["log", "--format=%s%n%b", &format!("{}..HEAD", r.base)],
    );
    assert!(
        log.contains("Revert \"drivers: add the buggy thing\""),
        "{log}"
    );
    assert!(
        log.contains(&format!("(cherry picked from commit {})", r.u2)),
        "{log}"
    );
}

#[test]
fn conflicts_are_recorded_and_independent_mode_isolates() {
    let r = fixture();
    // u3 without u2: conflicts; u1 still exported.
    let cfg = Config {
        repo: r.repo.clone(),
        base: r.base.clone(),
        items: vec![item(&r.u3, Direction::Pick), item(&r.u1, Direction::Pick)],
        out_dir: r.out.clone(),
        independent: false,
        cves: None,
        branch: None,
    };
    let e = export::run(&cfg).unwrap();
    assert_eq!(e.written(), 1);
    assert_eq!(e.conflicts(), 1);
    assert!(matches!(&e.steps[1].outcome, Outcome::Conflict(f) if f == &vec!["f.c".to_string()]));

    // Independent: u2 and u3 each alone on the base; u3 conflicts because u2 is not under it.
    let cfg = Config {
        items: vec![item(&r.u2, Direction::Pick), item(&r.u3, Direction::Pick)],
        out_dir: r.out.join("indep"),
        independent: true,
        ..cfg
    };
    let e = export::run(&cfg).unwrap();
    assert_eq!(e.written(), 1);
    assert_eq!(e.conflicts(), 1);
    assert!(e.series.is_none());
    match &e.steps[0].outcome {
        Outcome::Written(p) => assert!(p.exists(), "{}", p.display()),
        other => panic!("{other:?}"),
    }
}

#[test]
fn revert_reaches_a_vendor_copy_of_an_upstream_commit() {
    // The base carries an upstream change under another sha (a vendor rebase); the upstream commit is
    // not an ancestor of the base, yet reverting it removes the copy.
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    init(&repo);
    commit(&repo, "k.c", "a\n", "start");
    git(&repo, &["checkout", "-q", "-b", "upstream"]);
    let up = commit(&repo, "k.c", "a\nhazard\n", "k: introduce the hazard");
    git(&repo, &["checkout", "-q", "main"]);
    let base = commit(
        &repo,
        "k.c",
        "a\nhazard\n",
        "vendor: k: introduce the hazard",
    );
    assert_ne!(up, base);

    let cfg = Config {
        repo: repo.clone(),
        base: base.clone(),
        items: vec![
            item(&up, Direction::Revert),
            // A pick of the same upstream commit is present already: empty.
            item(&base, Direction::Pick),
        ],
        out_dir: tmp.path().join("out"),
        independent: false,
        cves: None,
        branch: None,
    };
    let e = export::run(&cfg).unwrap();
    assert_eq!(e.written(), 1, "{}", export::summary_text(&e, false));
    assert!(matches!(e.steps[0].outcome, Outcome::Written(_)));
    assert_eq!(e.steps[1].outcome, Outcome::InBase);
    let mbox = std::fs::read_to_string(e.series.unwrap()).unwrap();
    assert!(mbox.contains("-hazard"), "{mbox}");
}

#[test]
fn branch_holds_the_stack_and_integrate_builds_it() {
    let r = fixture();
    let cfg = Config {
        repo: r.repo.clone(),
        base: r.base.clone(),
        items: vec![
            item(&r.bad, Direction::Revert),
            item(&r.u1, Direction::Pick),
            item(&r.u2, Direction::Pick),
        ],
        out_dir: r.out.clone(),
        independent: false,
        cves: None,
        branch: Some("toboggan/t".into()),
    };
    let e = export::run(&cfg).unwrap();
    assert_eq!(e.branch.as_deref(), Some("toboggan/t"));
    // One commit per patch, original messages kept.
    let subjects = git(
        &r.repo,
        &[
            "log",
            "--format=%s",
            "--reverse",
            &format!("{}..toboggan/t", r.base),
        ],
    );
    assert_eq!(
        subjects,
        "Revert \"drivers: add the buggy thing\"\nnet: independent fix\nf: add two"
    );

    let out = Command::new(env!("CARGO_BIN_EXE_toboggan"))
        .args(["integrate", "--repo"])
        .arg(&r.repo)
        .args([
            "--base",
            &r.base,
            "--stack",
            "toboggan/t",
            "--build-cmd",
            "true",
        ])
        .args(["--run-dir"])
        .arg(r.out.parent().unwrap().join("integrate"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("3 commit(s) apply and build"), "{text}");
}

/// An upstream commit the base carries as a cherry-picked copy, with a later tree commit built on
/// that copy: reverting both takes the later one out first, in the copy's place in the history,
/// whatever order they were given in.
#[test]
fn a_revert_of_a_carried_upstream_commit_waits_for_the_tree_commits_built_on_it() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    init(&repo);
    let start = commit(&repo, "f.c", "one\n", "start");
    let up = commit(&repo, "f.c", "one\ntwo\n", "f: add two");
    git(&repo, &["branch", "upstream"]);
    git(&repo, &["reset", "-q", "--hard", &start]);
    commit(
        &repo,
        "f.c",
        "one\ntwo\n",
        &format!("f: add two\n\n(cherry picked from commit {up})"),
    );
    let later = commit(
        &repo,
        "f.c",
        "one\ntwo\nthree uses two\n",
        "f: build on two",
    );
    let base = git(&repo, &["rev-parse", "HEAD"]);
    let cfg = Config {
        repo: repo.clone(),
        base,
        items: vec![
            item(&up, Direction::Revert),
            item(&later, Direction::Revert),
        ],
        out_dir: tmp.path().join("out"),
        independent: false,
        cves: None,
        branch: None,
    };
    let e = export::run(&cfg).unwrap();
    let order: Vec<&str> = e.steps.iter().map(|s| s.item.sha.as_str()).collect();
    assert_eq!(order, [later.as_str(), up.as_str()]);
    assert!(
        e.steps
            .iter()
            .all(|s| matches!(s.outcome, Outcome::Written(_))),
        "{:?}",
        e.steps.iter().map(|s| &s.outcome).collect::<Vec<_>>()
    );
}
