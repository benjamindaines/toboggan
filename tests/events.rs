// The event stream (BKT_EVENTS) and the worker's control socket: what a script or the browser reads
// instead of a command's human text.

use std::path::Path;
use std::process::Command;

use toboggan::events::{Event, Outcome};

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

fn repo(tmp: &Path) -> std::path::PathBuf {
    let repo = tmp.join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    repo
}

/// Run toboggan with `BKT_EVENTS=-`: the events from standard output, the human text from
/// standard error.
fn events(repo: &Path, args: &[&str]) -> (Vec<Event>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_toboggan"))
        .current_dir(repo)
        .env("BKT_EVENTS", "-")
        .env_remove("BKT_BASE")
        .env_remove("BKT_REPO")
        .args(args)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let evs: Vec<Event> = stdout
        .lines()
        .map(|l| toboggan::events::parse(l).unwrap_or_else(|| panic!("not an event: {l}")))
        .collect();
    (evs, String::from_utf8_lossy(&out.stderr).into_owned())
}

fn finished(evs: &[Event]) -> (Outcome, Option<String>, Option<String>) {
    match evs.last() {
        Some(Event::Finished {
            outcome,
            reason,
            branch,
            ..
        }) => (*outcome, reason.clone(), branch.clone()),
        other => panic!("last event is not finished: {other:?}"),
    }
}

#[test]
fn integrate_reports_progress_and_a_typed_outcome() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = repo(tmp.path());
    let base = commit(&repo, "a.c", "base");
    let c1 = commit(&repo, "b.c", "first");
    let c2 = commit(&repo, "BREAK", "breaks");
    let run_dir = tmp.path().join("run");
    let (evs, text) = events(
        &repo,
        &[
            "integrate",
            "--base",
            &base,
            "--build-cmd",
            "test ! -e BREAK",
            "--run-dir",
            run_dir.to_str().unwrap(),
            "--branch",
            "built",
            &c1,
            &c2,
        ],
    );
    // Standard output holds events only; the human report went to standard error, without the
    // machine-only progress lines.
    assert!(
        matches!(&evs[0], Event::Started { version, command } if *version == toboggan::events::VERSION && command == "integrate")
    );
    assert!(evs
        .iter()
        .any(|e| matches!(e, Event::Progress { total: 2, .. })));
    assert_eq!(
        evs.iter()
            .filter(|e| matches!(e, Event::Finished { .. }))
            .count(),
        1
    );
    assert_eq!(finished(&evs), (Outcome::Ok, None, Some("built".into())));
    assert!(text.contains("integrate: OK"), "{text}");
    assert!(!text.contains("[integrate "), "{text}");
}

#[test]
fn a_sweep_on_a_moved_base_is_refused_with_a_reason() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = repo(tmp.path());
    let b1 = commit(&repo, "a.c", "base");
    let up = commit(&repo, "b.c", "upstream");
    let b2 = commit(&repo, "c.c", "moved base");
    let run_dir = tmp.path().join("run");
    let sweep = |base: &str| {
        events(
            &repo,
            &[
                "run",
                "--base",
                base,
                "--build-cmd",
                "true",
                "--skip-baseline",
                "--run-dir",
                run_dir.to_str().unwrap(),
                "--range",
                &format!("{b1}..{up}"),
            ],
        )
    };
    let (evs, _) = sweep(&b1);
    assert!(evs
        .iter()
        .any(|e| matches!(e, Event::Verdict { sha, .. } if *sha == up)));
    assert_eq!(finished(&evs).0, Outcome::Ok);
    let (evs, _) = sweep(&b2);
    assert_eq!(
        finished(&evs),
        (Outcome::Refused, Some("base_moved".into()), None)
    );
}

#[test]
fn the_control_socket_answers_while_served_and_not_after() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = repo(tmp.path());
    commit(&repo, "a.c", "base");
    assert!(toboggan::control::status(&repo).is_none());
    {
        let _serving = toboggan::control::serve(&repo).unwrap();
        toboggan::control::update(|s| s.line = "working".into());
        let st = toboggan::control::status(&repo).expect("answers");
        assert_eq!(st.line, "working");
        assert_eq!(st.pid, std::process::id());
        // A second worker for the same repository cannot take the name.
        assert!(toboggan::control::serve(&repo).is_err());
        assert!(toboggan::control::send(&repo, "bogus").is_err());
    }
    assert!(toboggan::control::status(&repo).is_none());

    // The CLI reports a missing worker by its exit status.
    let out = Command::new(env!("CARGO_BIN_EXE_toboggan"))
        .args(["worker", "--repo", repo.to_str().unwrap(), "status"])
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn apply_only_records_build_candidates_and_a_build_run_settles_them() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = repo(tmp.path());
    let base = commit(&repo, "a.c", "base");
    let up = commit(&repo, "b.c", "upstream");
    let run_dir = tmp.path().join("run");
    let sweep = |extra: &[&str]| {
        let mut args = vec![
            "run",
            "--base",
            &base,
            "--build-cmd",
            "true",
            "--skip-baseline",
            "--run-dir",
            run_dir.to_str().unwrap(),
            "--range",
        ];
        let range = format!("{base}..{up}");
        args.push(&range);
        args.extend_from_slice(extra);
        events(&repo, &args).0.into_iter().find_map(|e| match e {
            Event::Verdict { status, .. } => Some(status),
            _ => None,
        })
    };
    assert_eq!(sweep(&["--apply-only"]).as_deref(), Some("applies"));
    // A second apply-only run keeps the verdict; a run that builds settles it.
    assert_eq!(sweep(&["--apply-only"]).as_deref(), Some("applies"));
    assert_eq!(sweep(&[]).as_deref(), Some("builds"));
}
