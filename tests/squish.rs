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
        skip: Default::default(),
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
            exam,
        }) => {
            assert_eq!(out.plan.items[*at].subject, "local b");
            // The examination ran and found a genuine conflict.
            assert_eq!(
                exam.as_ref().map(|e| e.verdict),
                Some(toboggan::verdict::Verdict::Conflict)
            );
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
    // docs/verbs.md I6: the batches stay live branches; nothing goes to the attic.
    for b in ["toboggan/a", "toboggan/d", "toboggan/e"] {
        assert!(
            !git(&fx.repo, &["branch", "--list", b]).is_empty(),
            "{b} was retired"
        );
    }
    assert!(git(&fx.repo, &["for-each-ref", "refs/toboggan/attic/"]).is_empty());
    // A second run over what is pending now (the result) meets neither dropped commit again.
    let mut c2 = cfg(&fx, &["w"], "w2");
    c2.keep_going = true;
    c2.build_cmd = Some("test ! -e BREAK".into());
    let again = squish::run(&c2).unwrap();
    assert!(again.dropped.is_empty(), "{}", squish::render(&again));
    assert_eq!(again.branch.as_deref(), Some("w2"));
}

#[test]
fn continue_keeps_the_checked_out_tool_branch() {
    let fx = fixture();
    // The checked-out branch is itself a tool branch; it is the base, so it is not a layer and
    // is never retired (deleting it would leave HEAD on a branch that does not exist).
    git(&fx.repo, &["checkout", "-q", "toboggan/a"]);
    let mut c = cfg(&fx, &[], "toboggan/squish-x");
    c.keep_going = true;
    let out = squish::run(&c).unwrap();
    assert!(out.halt.is_none(), "{}", squish::render(&out));
    assert_eq!(
        git(&fx.repo, &["symbolic-ref", "HEAD"]),
        "refs/heads/toboggan/a"
    );
    git(&fx.repo, &["rev-parse", "--verify", "HEAD^{commit}"]);
    let base = out
        .plan
        .layers
        .iter()
        .find(|l| l.branch == "toboggan/a")
        .unwrap();
    assert!(
        base.excluded.is_some(),
        "the checked-out branch is excluded"
    );
    // A second run from the same HEAD resolves its base.
    let mut c2 = cfg(&fx, &[], "toboggan/squish-y");
    c2.keep_going = true;
    squish::plan(&c2).unwrap();
}

#[test]
fn deleted_checked_out_tool_branch_is_restored_from_the_attic() {
    let fx = fixture();
    // The state a retired checked-out branch left behind: HEAD on a deleted tool branch whose
    // tip is kept in the attic. The next lookup of HEAD recreates the branch there.
    let tip = git(&fx.repo, &["rev-parse", "toboggan/a"]);
    git(&fx.repo, &["checkout", "-q", "toboggan/a"]);
    git(
        &fx.repo,
        &["update-ref", "refs/toboggan/attic/a-20261208-1", &tip],
    );
    git(&fx.repo, &["update-ref", "-d", "refs/heads/toboggan/a"]);
    let plan = squish::plan(&cfg(&fx, &[], "w")).unwrap();
    assert_eq!(plan.base, tip);
    assert_eq!(git(&fx.repo, &["rev-parse", "toboggan/a"]), tip);
}

#[test]
fn deleted_checked_out_tool_branch_without_attic_uses_the_head_reflog() {
    let fx = fixture();
    let tip = git(&fx.repo, &["rev-parse", "toboggan/b"]);
    git(&fx.repo, &["checkout", "-q", "toboggan/b"]);
    git(&fx.repo, &["update-ref", "-d", "refs/heads/toboggan/b"]);
    let plan = squish::plan(&cfg(&fx, &[], "w")).unwrap();
    assert_eq!(plan.base, tip);
}

#[test]
fn unborn_user_branch_is_explained_not_repaired() {
    let fx = fixture();
    // An orphan checkout outside toboggan/ is left alone; the error names the branch.
    git(&fx.repo, &["checkout", "-q", "--orphan", "fresh"]);
    let err = format!("{:#}", squish::plan(&cfg(&fx, &[], "w")).unwrap_err());
    assert!(err.contains("HEAD is on branch fresh"), "{err}");
    assert!(err.contains("does not exist"), "{err}");
}

#[test]
fn continue_keeps_the_integrated_chain() {
    let fx = fixture();
    // toboggan/integrated is not a batch: by default only batches are layers (S1), and neither
    // the chain nor a batch is retired (I6).
    git(&fx.repo, &["branch", "toboggan/integrated", "toboggan/a"]);
    let mut c = cfg(&fx, &[], "toboggan/squish-x");
    c.keep_going = true;
    let out = squish::run(&c).unwrap();
    assert!(out.halt.is_none(), "{}", squish::render(&out));
    let layers: Vec<&str> = out.plan.layers.iter().map(|l| l.branch.as_str()).collect();
    assert_eq!(layers, ["toboggan/a", "toboggan/b"]);
    assert!(!git(&fx.repo, &["branch", "--list", "toboggan/integrated"]).is_empty());
    assert!(!git(&fx.repo, &["branch", "--list", "toboggan/a"]).is_empty());
}

/// docs/verbs.md I3, I4: integrate builds on the newest result, and retires the results it
/// supersedes (those the new one descends from); batches and unrelated results stay.
#[test]
fn integrate_builds_on_the_last_result_and_retires_what_it_supersedes() {
    let fx = fixture();
    let mut c = cfg(&fx, &["toboggan/a"], "toboggan/squish-1");
    c.keep_going = true;
    squish::run(&c).unwrap();
    // An unrelated result, not on the line the next integrate builds.
    git(&fx.repo, &["branch", "toboggan/squish-other", &fx.base]);
    commit_on(&fx.repo, "toboggan/squish-other", "z.c", "z\n", "elsewhere");
    let mut c = cfg(&fx, &[], "toboggan/squish-2");
    c.base = "toboggan/squish-1".into();
    c.keep_going = true;
    let out = squish::run(&c).unwrap();
    assert!(out.halt.is_none(), "{}", squish::render(&out));
    // Only toboggan/b's u2 is new: u0 and u1 are in the base already (as copies).
    assert_eq!(out.plan.items.len(), 1, "{}", squish::render(&out));
    assert!(git(&fx.repo, &["branch", "--list", "toboggan/squish-1"]).is_empty());
    assert!(!git(&fx.repo, &["branch", "--list", "toboggan/squish-other"]).is_empty());
    assert!(!git(&fx.repo, &["branch", "--list", "toboggan/a"]).is_empty());
    let attic = git(
        &fx.repo,
        &[
            "for-each-ref",
            "--format=%(refname)",
            "refs/toboggan/attic/",
        ],
    );
    assert!(attic.contains("refs/toboggan/attic/squish-1-"), "{attic}");
}

/// docs/verbs.md M2: the commits the newest integrate dropped are left out when asked, and the
/// report names them.
#[test]
fn skipped_commits_are_left_out_and_reported() {
    let fx = fixture();
    let mut c = cfg(&fx, &["toboggan/a"], "w");
    c.skip = [(fx.u[1].clone(), Direction::Pick)].into();
    let out = squish::run(&c).unwrap();
    assert!(out.halt.is_none(), "{}", squish::render(&out));
    assert_eq!(out.plan.items.len(), 1);
    let report = squish::render(&out);
    assert!(
        report.contains("left out (1)") && report.contains("fix 1"),
        "{report}"
    );
    let log = git(
        &fx.repo,
        &["log", "--format=%s", &format!("{}..w", fx.base)],
    );
    assert!(!log.contains("fix 1") && log.contains("fix 0"), "{log}");
}

/// docs/verbs.md S8: the preview is moved on every squish instead of refused as existing.
#[test]
fn the_preview_is_moved_on_every_squish() {
    let fx = fixture();
    let c = cfg(&fx, &["toboggan/a"], toboggan::gate::ns::PREVIEW);
    squish::run(&c).unwrap();
    let first = git(&fx.repo, &["rev-parse", toboggan::gate::ns::PREVIEW]);
    let c = cfg(
        &fx,
        &["toboggan/a", "toboggan/b"],
        toboggan::gate::ns::PREVIEW,
    );
    let out = squish::run(&c).unwrap();
    assert!(out.halt.is_none(), "{}", squish::render(&out));
    assert_ne!(
        git(&fx.repo, &["rev-parse", toboggan::gate::ns::PREVIEW]),
        first
    );
    // A result branch of the same kind is still refused when it exists.
    let c = cfg(&fx, &["toboggan/a"], "toboggan/squish-1");
    squish::run(&c).unwrap();
    assert!(squish::run(&c).is_err());
}

/// Commit `file` on `branch` without leaving the checked-out branch.
fn commit_on(repo: &Path, branch: &str, file: &str, body: &str, msg: &str) {
    let here = git(repo, &["symbolic-ref", "--short", "HEAD"]);
    git(repo, &["checkout", "-q", branch]);
    commit(repo, file, body, msg);
    git(repo, &["checkout", "-q", &here]);
}

/// A batch reverting a commit the newest result carries is replayed on that result: the result
/// carries the pick of the change, not its revert (docs/verbs.md S1, "carried" is per direction).
#[test]
fn a_revert_of_a_commit_the_result_carries_is_replayed() {
    let fx = fixture();
    let mut c = cfg(&fx, &["toboggan/a"], "toboggan/squish-1");
    c.keep_going = true;
    squish::run(&c).unwrap();
    // A batch on the result taking u0 out again.
    let cfg_r = export::Config {
        repo: fx.repo.clone(),
        base: "toboggan/squish-1".into(),
        items: vec![Item {
            sha: fx.u[0].clone(),
            direction: Direction::Revert,
            note: None,
        }],
        out_dir: fx.tmp.path().join("r"),
        independent: false,
        cves: None,
        branch: Some("toboggan/r".into()),
    };
    let e = export::run(&cfg_r).unwrap();
    assert_eq!(e.written(), 1);
    let first = git(&fx.repo, &["rev-parse", "toboggan/squish-1"]);
    let mut c = cfg(&fx, &["toboggan/r"], "toboggan/squish-2");
    c.base = "toboggan/squish-1".into();
    c.keep_going = true;
    let out = squish::run(&c).unwrap();
    assert_eq!(out.plan.items.len(), 1, "{}", squish::render(&out));
    let log = git(
        &fx.repo,
        &["log", "--format=%s", &format!("{first}..toboggan/squish-2")],
    );
    assert!(log.contains("Revert \"fix 0\""), "{log}");
}
