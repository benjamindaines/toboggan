// `toboggan squish` over a synthetic repository: exported side branches flattened into one new
// branch, duplicates folded, the later layer's version of a differing duplicate kept, divergent
// branches excluded, and a conflict or build failure halting with nothing written.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use toboggan::export::{self, Item};
use toboggan::git::Direction;
use toboggan::squish::{self, Config, Halt, Order, Step};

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

fn export_to(repo: &Path, base: &str, picks: &[&str], out: &Path, branch: &str) {
    let cfg = export::Config {
        repo: repo.to_path_buf(),
        base: base.to_string(),
        items: picks
            .iter()
            .map(|s| Item {
                sha: s.to_string(),
                direction: Direction::Pick,
                note: None,
            })
            .collect(),
        out_dir: out.to_path_buf(),
        independent: false,
        cves: None,
        branch: Some(branch.to_string()),
    };
    export::run(&cfg).unwrap();
}

struct Fx {
    tmp: tempfile::TempDir,
    repo: PathBuf,
    base: String,
    u: Vec<String>,
}

/// Upstream past the base: u0 (a.c), u1 (b.c), u2 (c.c), u3 (d.c). The checked-out `work` branch
/// sits on the base. toboggan/a = u0 u1, toboggan/b = u0 u2.
fn fixture() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "upstream"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    commit(&repo, "f.c", "one\n", "start");
    let base = commit(&repo, "g.c", "g\n", "the base");
    let u: Vec<String> = ["a.c", "b.c", "c.c", "d.c"]
        .iter()
        .enumerate()
        .map(|(i, f)| commit(&repo, f, &format!("{i}\n"), &format!("fix {i}")))
        .collect();
    git(&repo, &["checkout", "-q", "-b", "work", &base]);
    export_to(
        &repo,
        &base,
        &[&u[0], &u[1]],
        &tmp.path().join("a"),
        "toboggan/a",
    );
    export_to(
        &repo,
        &base,
        &[&u[0], &u[2]],
        &tmp.path().join("b"),
        "toboggan/b",
    );
    Fx { tmp, repo, base, u }
}

fn cfg(fx: &Fx, branches: &[&str], into: &str) -> Config {
    Config {
        repo: fx.repo.clone(),
        base: "HEAD".into(),
        branches: branches.iter().map(|s| s.to_string()).collect(),
        into: into.into(),
        order: Order::LeftToRight,
        max_unique: 1000,
        include_divergent: false,
        build_cmd: None,
        build_dir: None,
        timeout: Duration::from_secs(60),
        max_excerpt_lines: 10,
        keep_going: false,
        records_dir: None,
    }
}

fn source_line(repo: &Path, rev: &str) -> String {
    git(repo, &["log", "-1", "--format=%B", rev])
        .lines()
        .rev()
        .find(|l| l.starts_with("(cherry picked from commit "))
        .unwrap_or("")
        .to_string()
}

#[test]
fn default_set_folds_duplicates_and_writes_a_new_branch() {
    let fx = fixture();
    let a_before = git(&fx.repo, &["rev-parse", "toboggan/a"]);
    let mut c = cfg(&fx, &[], "squished");
    c.build_cmd = Some("test -f a.c && test -f b.c && test -f c.c".into());
    let out = squish::run(&c).unwrap();
    assert!(out.halt.is_none(), "{}", squish::render(&out));
    assert!(out.built);
    assert_eq!(out.plan.items.len(), 3);
    assert_eq!(out.plan.items[0].copies.len(), 1);
    assert!(out.plan.items[0].copies[0].identical);
    assert_eq!(out.branch.as_deref(), Some("squished"));
    let log = git(
        &fx.repo,
        &["log", "--format=%s", &format!("{}..squished", fx.base)],
    );
    assert_eq!(
        log.lines().collect::<Vec<_>>(),
        vec!["fix 2", "fix 1", "fix 0"]
    );
    // Messages and provenance are carried as they were on the side branch.
    assert!(source_line(&fx.repo, "squished").contains(&fx.u[2]));
    // Sources untouched; a second run into the same name is refused.
    assert_eq!(git(&fx.repo, &["rev-parse", "toboggan/a"]), a_before);
    assert!(squish::run(&cfg(&fx, &[], "squished")).is_err());
    assert!(out.report.exists());
}

#[test]
fn differing_duplicate_keeps_the_winning_layer() {
    let fx = fixture();
    // toboggan/c carries u1 resolved differently, with the same provenance trailer.
    git(&fx.repo, &["checkout", "-q", "-b", "toboggan/c", &fx.base]);
    std::fs::write(fx.repo.join("b.c"), "1 resolved\n").unwrap();
    git(&fx.repo, &["add", "b.c"]);
    let msg = format!("fix 1\n\n(cherry picked from commit {})", fx.u[1]);
    git(&fx.repo, &["commit", "-q", "-m", &msg]);
    let c_sha = git(&fx.repo, &["rev-parse", "HEAD"]);
    git(&fx.repo, &["checkout", "-q", "work"]);

    let p = squish::plan(&cfg(&fx, &["toboggan/a", "toboggan/c"], "x")).unwrap();
    let it = p.items.iter().find(|i| i.subject == "fix 1").unwrap();
    assert_eq!(it.sha, c_sha);
    assert_eq!(it.branch, "toboggan/c");
    assert!(!it.copies[0].identical);
    assert!(squish::render_plan(&p).contains("lost"));

    let mut c = cfg(&fx, &["toboggan/a", "toboggan/c"], "x");
    c.order = Order::RightToLeft;
    let p = squish::plan(&c).unwrap();
    let it = p.items.iter().find(|i| i.subject == "fix 1").unwrap();
    assert_eq!(it.branch, "toboggan/a");
    // Position stays where the change first appeared in application order.
    assert_eq!(p.items[0].subject, "fix 1");
}

#[test]
fn conflict_halts_and_names_the_earlier_commit() {
    let fx = fixture();
    // toboggan/d writes b.c differently with no shared provenance or patch id.
    git(&fx.repo, &["checkout", "-q", "-b", "toboggan/d", &fx.base]);
    commit(&fx.repo, "b.c", "other\n", "local b");
    git(&fx.repo, &["checkout", "-q", "work"]);
    let out = squish::run(&cfg(&fx, &["toboggan/a", "toboggan/d"], "y")).unwrap();
    match &out.halt {
        Some(Halt::Conflict {
            at,
            files,
            partners,
        }) => {
            assert_eq!(out.plan.items[*at].subject, "local b");
            assert_eq!(files, &vec!["b.c".to_string()]);
            assert_eq!(partners.len(), 1);
            assert_eq!(out.plan.items[partners[0]].subject, "fix 1");
        }
        other => panic!("expected conflict, got {other:?}"),
    }
    assert_eq!(out.steps[0], Step::Applied);
    assert!(out.branch.is_none());
    assert!(git(&fx.repo, &["branch", "--list", "y"]).is_empty());
    assert!(squish::render(&out).contains("HALTED"));
}

#[test]
fn build_failure_halts_without_writing() {
    let fx = fixture();
    let mut c = cfg(&fx, &[], "z");
    c.build_cmd = Some("echo 'error: boom' >&2; exit 2".into());
    let out = squish::run(&c).unwrap();
    assert!(matches!(out.halt, Some(Halt::Breaks { code: 2, .. })));
    assert!(git(&fx.repo, &["branch", "--list", "z"]).is_empty());
}

#[test]
fn divergent_branch_is_excluded_by_default() {
    let fx = fixture();
    let mut c = cfg(&fx, &["toboggan/a", "upstream"], "w");
    c.max_unique = 3;
    let p = squish::plan(&c).unwrap();
    assert!(p.layers[1].excluded.is_some());
    assert_eq!(p.items.len(), 2);
    c.include_divergent = true;
    let p = squish::plan(&c).unwrap();
    assert!(p.layers[1].excluded.is_none());
    let _ = &fx.tmp;
}

#[test]
fn continue_drops_the_conflict_and_the_breaker_and_writes_the_rest() {
    let fx = fixture();
    // toboggan/d: a commit that conflicts with fix 1 (b.c), then one that breaks the build, then
    // a good one on top of the breaker.
    git(&fx.repo, &["checkout", "-q", "-b", "toboggan/d", &fx.base]);
    commit(&fx.repo, "b.c", "other\n", "local b");
    git(&fx.repo, &["checkout", "-q", "-b", "toboggan/e", &fx.base]);
    commit(&fx.repo, "BREAK", "x\n", "breaker");
    commit(&fx.repo, "e.c", "e\n", "after the breaker");
    git(&fx.repo, &["checkout", "-q", "work"]);
    let mut c = cfg(&fx, &["toboggan/a", "toboggan/d", "toboggan/e"], "w");
    c.keep_going = true;
    c.build_cmd = Some("test ! -e BREAK".into());
    let out = squish::run(&c).unwrap();
    assert!(out.halt.is_none(), "{}", squish::render(&out));
    assert!(out.built);
    assert_eq!(out.branch.as_deref(), Some("w"));
    let dropped: Vec<&str> = out
        .dropped
        .iter()
        .map(|(i, _)| out.plan.items[*i].subject.as_str())
        .collect();
    assert_eq!(dropped, ["local b", "breaker"]);
    let log = git(
        &fx.repo,
        &["log", "--format=%s", &format!("{}..w", fx.base)],
    );
    assert!(log.contains("fix 0") && log.contains("fix 1"), "{log}");
    assert!(log.contains("after the breaker"), "{log}");
    assert!(
        !log.lines().any(|l| l == "breaker" || l == "local b"),
        "{log}"
    );
    assert!(!git(&fx.repo, &["ls-tree", "-r", "--name-only", "w"]).contains("BREAK"));
    let report = squish::render(&out);
    assert!(
        report.contains("2 dropped") && report.contains("breaks the build"),
        "{report}"
    );
    // The sources are retired to the attic (kept, not deleted); the result supersedes them.
    for b in ["toboggan/a", "toboggan/d", "toboggan/e"] {
        assert!(
            git(&fx.repo, &["branch", "--list", b]).is_empty(),
            "{b} still a branch"
        );
    }
    let attic = git(
        &fx.repo,
        &[
            "for-each-ref",
            "--format=%(refname)",
            "refs/toboggan/attic/",
        ],
    );
    assert_eq!(attic.lines().count(), 3, "{attic}");
    // A second run over what is pending now (the result) meets neither dropped commit again.
    let mut c2 = cfg(&fx, &["w"], "w2");
    c2.keep_going = true;
    c2.build_cmd = Some("test ! -e BREAK".into());
    let again = squish::run(&c2).unwrap();
    assert!(again.dropped.is_empty(), "{}", squish::render(&again));
    assert_eq!(again.branch.as_deref(), Some("w2"));
}
