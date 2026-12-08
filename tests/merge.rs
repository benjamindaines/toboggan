// Landing a tested branch: the base's own cherry-pick and revert trailers settle where a change stands,
// `toboggan merge` refuses an unsafe repository and otherwise makes a real merge commit, and the browser
// merges a green integrate and moves its base onto the result.

use std::path::Path;
use std::process::Command;

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use toboggan::browse::App;
use toboggan::catalog::{Catalog, State};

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

/// main: h1 (base); upstream: h1 + u1 (a.c) + u2 (b.c).
fn repo(tmp: &Path) -> (std::path::PathBuf, String, String, String) {
    let repo = tmp.join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    let h1 = commit(&repo, "h.c", "1\n", "history one");
    git(&repo, &["checkout", "-q", "-b", "upstream"]);
    let u1 = commit(&repo, "a.c", "1\n", "upstream one");
    let u2 = commit(&repo, "b.c", "1\n", "upstream two");
    git(&repo, &["checkout", "-q", "main"]);
    (repo, h1, u1, u2)
}

fn toboggan(repo: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_toboggan"))
        .current_dir(repo)
        .env_remove("BKT_BASE")
        .env_remove("BKT_REPO")
        .args(args)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

#[test]
fn trailers_in_the_base_settle_picks_and_reverts() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _h1, u1, u2) = repo(tmp.path());
    let h2 = commit(&repo, "h.c", "2\n", "history two");
    git(&repo, &["cherry-pick", "-x", &u1]);
    git(&repo, &["cherry-pick", "-x", &u2]);
    let copy2 = git(&repo, &["rev-parse", "HEAD"]);
    git(&repo, &["revert", "--no-edit", &h2]);
    git(&repo, &["revert", "--no-edit", &copy2]);

    let mut cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
    cat.load_history(100).unwrap();
    let state = |sha: &str| {
        let i = cat.rows.iter().position(|r| r.sha == sha).unwrap();
        cat.state(i)
    };
    assert_eq!(state(&u1), State::OnTree);
    // u2 was carried in and then reverted: out of the tree again.
    assert_eq!(state(&u2), State::Unprocessed);
    assert_eq!(state(&h2), State::Reverted);
}

#[test]
fn old_bkt_stack_subjects_count_as_provenance() {
    // Integrate's stack commits used to be committed as `bkt-stack <12-char sha>` with no trailer;
    // a history holding them still settles the upstream rows they carried.
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _h1, u1, u2) = repo(tmp.path());
    std::fs::write(repo.join("a.c"), "1\n").unwrap();
    git(&repo, &["add", "a.c"]);
    git(
        &repo,
        &["commit", "-q", "-m", &format!("bkt-stack {}", &u1[..12])],
    );
    std::fs::write(repo.join("b.c"), "1\n").unwrap();
    git(&repo, &["add", "b.c"]);
    git(
        &repo,
        &["commit", "-q", "-m", &format!("bkt-stack {}", &u2[..12])],
    );
    let copy2 = git(&repo, &["rev-parse", "HEAD"]);
    git(&repo, &["revert", "--no-edit", &copy2]);

    let mut cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
    cat.load_history(100).unwrap();
    let state = |sha: &str| {
        let i = cat.rows.iter().position(|r| r.sha == sha).unwrap();
        cat.state(i)
    };
    assert_eq!(state(&u1), State::OnTree);
    // u2's stack commit was reverted: out of the tree again.
    assert_eq!(state(&u2), State::Unprocessed);
}

#[test]
fn merge_guards_then_merges_with_a_merge_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, h1, u1, _u2) = repo(tmp.path());
    git(&repo, &["checkout", "-q", "-b", "toboggan/x"]);
    git(&repo, &["cherry-pick", "-x", &u1]);
    git(&repo, &["checkout", "-q", "main"]);

    // Uncommitted change to a tracked file.
    std::fs::write(repo.join("h.c"), "dirty\n").unwrap();
    let (ok, text) = toboggan(&repo, &["merge", "toboggan/x"]);
    assert!(!ok && text.contains("uncommitted changes"), "{text}");
    git(&repo, &["checkout", "-q", "--", "h.c"]);

    // Detached HEAD.
    git(&repo, &["checkout", "-q", "--detach", "main"]);
    let (ok, text) = toboggan(&repo, &["merge", "toboggan/x"]);
    assert!(!ok && text.contains("detached"), "{text}");
    git(&repo, &["checkout", "-q", "main"]);

    // An untracked file does not block.
    std::fs::write(repo.join("scratch.txt"), "x\n").unwrap();
    let (ok, text) = toboggan(&repo, &["merge", "toboggan/x", "--base", &h1]);
    assert!(ok, "{text}");
    assert!(
        text.contains("merged toboggan/x into main: 1 commit(s)"),
        "{text}"
    );
    assert!(!text.contains("has not been built"), "{text}");
    let parents = git(&repo, &["rev-list", "--parents", "-n1", "HEAD"]);
    assert_eq!(parents.split_whitespace().count(), 3, "{parents}");
    assert!(git(&repo, &["log", "-1", "--format=%B"]).contains("upstream one"));

    let (ok, text) = toboggan(&repo, &["merge", "toboggan/x"]);
    assert!(!ok && text.contains("already merged"), "{text}");
}

#[test]
fn merge_message_lists_commits_with_links_and_keeps_their_authors() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _h1, u1, _u2) = repo(tmp.path());
    // An upstream commit with a long subject and a mailing-list Link: trailer, by another author.
    git(&repo, &["checkout", "-q", "upstream"]);
    std::fs::write(repo.join("c.c"), "1\n").unwrap();
    git(&repo, &["add", "c.c"]);
    let long = "z".repeat(140);
    let body = format!("{long}\n\nLink: https://lore.kernel.org/r/abc@example\n");
    git(
        &repo,
        &[
            "commit",
            "-q",
            "--author=Up Stream <up@stream.example>",
            "--date=2001-02-03T04:05:06+00:00",
            "-m",
            &body,
        ],
    );
    let u3 = git(&repo, &["rev-parse", "HEAD"]);
    git(&repo, &["checkout", "-q", "-b", "toboggan/y", "main"]);
    git(&repo, &["cherry-pick", "-x", &u1]);
    git(&repo, &["cherry-pick", "-x", &u3]);
    let p1 = git(&repo, &["rev-parse", "HEAD~1"]);
    let p3 = git(&repo, &["rev-parse", "HEAD"]);
    git(&repo, &["checkout", "-q", "main"]);

    let (ok, text) = toboggan(&repo, &["merge", "toboggan/y"]);
    assert!(ok, "{text}");
    let msg = git(&repo, &["log", "-1", "--format=%B"]);
    let lines: Vec<&str> = msg.lines().collect();
    assert_eq!(lines[0], "Merge toboggan/y into main", "{msg}");
    assert!(msg.contains("2 commits merged:"), "{msg}");
    // Oldest first; short sha then subject; a cherry-pick links to the upstream commit.
    let first = lines
        .iter()
        .position(|l| l.starts_with(&p1[..12]))
        .expect("p1 listed");
    assert_eq!(lines[first], format!("{} upstream one", &p1[..12]));
    assert!(
        lines[first + 1].trim().ends_with(&format!("/+/{u1}")),
        "{msg}"
    );
    // A long subject is cut to 100 characters plus "..."; a Link: trailer is preferred.
    let third = lines
        .iter()
        .position(|l| l.starts_with(&p3[..12]))
        .expect("p3 listed");
    assert_eq!(lines[third], format!("{} {}...", &p3[..12], &long[..100]));
    assert_eq!(
        lines[third + 1].trim(),
        "https://lore.kernel.org/r/abc@example"
    );
    // The merged commits keep their authors; the merge commit is the merger's.
    assert_eq!(
        git(&repo, &["show", "-s", "--format=%an %aI", &p3]),
        "Up Stream 2001-02-03T04:05:06+00:00"
    );
    assert_eq!(git(&repo, &["show", "-s", "--format=%an", "HEAD"]), "test");
}

#[test]
fn browser_merges_a_green_integrate_and_keeps_working() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _h1, u1, u2) = repo(tmp.path());
    let cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
    let mut app = App::new(cat, "test".into()).unwrap();
    app.patch_dir = tmp.path().join("patches");
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    app.build_cmd = Some("true".into());
    let key = |app: &mut App, code: KeyCode| {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
    };

    // Mark u1 (the upstream row just above the base) and integrate it.
    key(&mut app, KeyCode::Char('k'));
    assert_eq!(app.current().unwrap().sha, u1);
    key(&mut app, KeyCode::Char(' '));
    key(&mut app, KeyCode::Char('I'));
    app.run_pending();
    let start = std::time::Instant::now();
    while app.tick() {
        assert!(start.elapsed().as_secs() < 60, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        app.status_text().contains("M merge"),
        "{}",
        app.status_text()
    );

    // Dirty tree: refused, nothing changes.
    std::fs::write(repo.join("h.c"), "dirty\n").unwrap();
    key(&mut app, KeyCode::Char('M'));
    assert!(
        app.status_text().contains("cannot merge"),
        "{}",
        app.status_text()
    );
    git(&repo, &["checkout", "-q", "--", "h.c"]);

    // n cancels, y merges.
    let before = git(&repo, &["rev-parse", "HEAD"]);
    key(&mut app, KeyCode::Char('M'));
    assert!(app.status_text().contains("y / n"), "{}", app.status_text());
    key(&mut app, KeyCode::Char('n'));
    assert_eq!(git(&repo, &["rev-parse", "HEAD"]), before);
    key(&mut app, KeyCode::Char('M'));
    key(&mut app, KeyCode::Char('y'));
    assert!(
        app.status_text().contains("merged toboggan/"),
        "{}",
        app.status_text()
    );
    let head = git(&repo, &["rev-parse", "HEAD"]);
    assert_ne!(head, before);

    // K: the base moves to the merge; u1 is in the tree by its trailer, u2 still to do.
    key(&mut app, KeyCode::Char('K'));
    assert!(
        app.status_text().contains("base is now"),
        "{}",
        app.status_text()
    );
    assert!(!app.job_running());
    let cat = app.catalog();
    assert_eq!(cat.base, head);
    let state = |sha: &str| cat.state(cat.rows.iter().position(|r| r.sha == sha).unwrap());
    assert_eq!(state(&u1), State::OnTree);
    assert_eq!(state(&u2), State::Unprocessed);
    assert!(cat
        .results_path()
        .unwrap()
        .to_string_lossy()
        .contains(&format!("runs/base-{}", &head[..12])));
}

#[test]
fn keep_working_chains_batches_and_m_merges_the_whole_chain() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, h1, u1, u2) = repo(tmp.path());
    let cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
    let mut app = App::new(cat, "test".into()).unwrap();
    app.patch_dir = tmp.path().join("patches");
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    app.build_cmd = Some("true".into());
    let key = |app: &mut App, code: KeyCode| {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
    };
    let integrate = |app: &mut App, sha: &str| {
        let i = app
            .catalog()
            .rows
            .iter()
            .position(|r| r.sha == sha)
            .unwrap();
        app.select_catalog_index(i);
        key(app, KeyCode::Char(' '));
        key(app, KeyCode::Char('I'));
        app.run_pending();
        let start = std::time::Instant::now();
        while app.tick() {
            assert!(start.elapsed().as_secs() < 60, "{:?}", app.job_output());
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(
            app.status_text().contains("K keep"),
            "{}",
            app.status_text()
        );
        // K without M; the re-sweep offer is declined.
        key(app, KeyCode::Char('K'));
        key(app, KeyCode::Esc);
    };

    // Nothing integrated yet: M in the list has nothing to merge.
    key(&mut app, KeyCode::Char('M'));
    assert!(
        app.status_text().contains("no integrated chain"),
        "{}",
        app.status_text()
    );

    integrate(&mut app, &u1);
    let first = git(&repo, &["rev-parse", "toboggan/integrated"]);
    assert_eq!(app.catalog().base, first);
    // Export stamps are per second; the second batch needs a stamp of its own.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    integrate(&mut app, &u2);
    let tip = git(&repo, &["rev-parse", "toboggan/integrated"]);
    assert_eq!(app.catalog().base, tip);
    // Each batch is rebuilt from the checked-out branch with everything pending replayed on top
    // (the first result included), so the second result holds both batches directly on main;
    // it is a fresh replay, not a stack on the first result.
    let main = git(&repo, &["rev-parse", "main"]);
    assert_eq!(git(&repo, &["merge-base", &main, &tip]), main);
    let _ = first;
    let subjects = git(&repo, &["log", "--format=%s", &format!("{h1}..{tip}")]);
    assert!(
        subjects.contains("upstream one") && subjects.contains("upstream two"),
        "{subjects}"
    );
    assert_eq!(
        toboggan::merge::chain_head(&repo, "main").unwrap(),
        Some(tip.clone())
    );

    // M in the list merges the whole chain, both batches at once.
    let before = git(&repo, &["rev-parse", "HEAD"]);
    key(&mut app, KeyCode::Char('M'));
    assert!(
        app.status_text().contains("2 integrated commit(s)"),
        "{}",
        app.status_text()
    );
    key(&mut app, KeyCode::Char('n'));
    assert_eq!(git(&repo, &["rev-parse", "HEAD"]), before);
    key(&mut app, KeyCode::Char('M'));
    key(&mut app, KeyCode::Char('y'));
    assert!(
        app.status_text()
            .contains("merged toboggan/integrated into main (2 commit(s)"),
        "{}",
        app.status_text()
    );
    assert!(std::fs::read_to_string(repo.join("a.c")).is_ok());
    assert!(std::fs::read_to_string(repo.join("b.c")).is_ok());
    key(&mut app, KeyCode::Char('M'));
    assert!(
        app.status_text()
            .contains("already holds every integrated commit"),
        "{}",
        app.status_text()
    );
    // Once merged, main contains the chain, so a restart no longer moves the base onto it.
    assert_eq!(toboggan::merge::chain_head(&repo, "main").unwrap(), None);
}

#[test]
fn a_sweep_against_a_run_of_another_base_goes_to_a_run_for_this_base() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, h1, u1, _u2) = repo(tmp.path());
    // A run made against another base (u1 standing in for a base the branch was reset away from).
    let old_dir = repo.join(".git/benos-kernel-tool/runs/default");
    std::fs::create_dir_all(&old_dir).unwrap();
    let old = old_dir.join("results.jsonl");
    let rec = serde_json::json!({
        "base": u1, "candidate": u1, "short": &u1[..12], "subject": "", "status": "builds",
        "changed_paths": [], "conflict_files": [], "build_code": null, "duration_secs": 0,
        "error_excerpt": "", "log_path": null, "upstream_shas": [], "cve_fixes": [],
        "cve_introduces": [], "fixes": false, "cc_stable": false
    });
    std::fs::write(&old, format!("{rec}\n")).unwrap();
    let before = std::fs::read_to_string(&old).unwrap();

    let cat = Catalog::open(&repo, "main", "upstream", Some(&old)).unwrap();
    let mut app = App::new(cat, "default".into()).unwrap();
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    app.build_cmd = Some("true".into());
    app.start_sweep(toboggan::browse::SweepScope::Unprocessed)
        .unwrap();
    assert!(
        app.status_text().contains("sweeping into run base-"),
        "{}",
        app.status_text()
    );
    let start = std::time::Instant::now();
    while app.tick() {
        assert!(start.elapsed().as_secs() < 60, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        app.status_text().contains("sweep finished"),
        "{} {:?}",
        app.status_text(),
        app.job_output()
    );
    let joined = app.catalog().results_path().unwrap().to_path_buf();
    assert!(
        joined
            .to_string_lossy()
            .contains(&format!("runs/base-{}", &h1[..12])),
        "{}",
        joined.display()
    );
    assert_eq!(std::fs::read_to_string(&old).unwrap(), before);
}

#[test]
fn the_runs_own_compiled_set_is_optional_and_follows_the_run() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _h1, _u1, _u2) = repo(tmp.path());
    let cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
    let mut app = App::new(cat, "none".into()).unwrap();
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    // The build writes no <run-dir>/out, so the run's compiled.txt cannot be generated.
    app.build_cmd = Some("true".into());
    app.compiled_in_run = true;
    app.start_sweep(toboggan::browse::SweepScope::Unprocessed)
        .unwrap();
    let start = std::time::Instant::now();
    while app.tick() {
        assert!(start.elapsed().as_secs() < 60, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let out = app.job_output().join("\n");
    assert!(app.status_text().contains("sweep finished"), "{out}");
    assert!(out.contains("not generated, sweeping unfiltered"), "{out}");
    let set = app.compiled_set.clone().unwrap();
    assert!(
        set.ends_with("runs/default/compiled.txt"),
        "{}",
        set.display()
    );
}

#[test]
fn a_stopped_config_change_sweep_resumes_without_clearing_the_build_output() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, h1, u1, _u2) = repo(tmp.path());
    let run = repo.join(".git/benos-kernel-tool/runs/default");
    // Sweeps of runs under runs/ build into the shared output directory.
    let shared = repo.join(".git/benos-kernel-tool/runs/shared");
    std::fs::create_dir_all(shared.join("out")).unwrap();
    std::fs::create_dir_all(&run).unwrap();
    let rec = serde_json::json!({
        "base": h1, "candidate": u1, "short": &u1[..12], "subject": "", "status": "builds",
        "changed_paths": ["a.c"], "conflict_files": [], "build_code": 0, "duration_secs": 0,
        "error_excerpt": "", "log_path": null, "upstream_shas": [], "cve_fixes": [],
        "cve_introduces": [], "fixes": false, "cc_stable": false
    });
    std::fs::write(run.join("results.jsonl"), format!("{rec}\n")).unwrap();
    // Output of the new configuration's baseline, and the marker of a config change in progress.
    let sentinel = shared.join("out/kept.o");
    std::fs::write(&sentinel, "").unwrap();
    std::fs::write(run.join("reconfig-pending"), "").unwrap();

    let cat = Catalog::open(&repo, "main", "upstream", Some(&run.join("results.jsonl"))).unwrap();
    let mut app = App::new(cat, "default".into()).unwrap();
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    app.build_cmd = Some("true".into());
    app.compiled_in_run = true;
    app.start_sweep(toboggan::browse::SweepScope::Reconfig)
        .unwrap();
    assert!(
        app.status_text()
            .contains("resuming the config-change sweep"),
        "{}",
        app.status_text()
    );
    assert!(sentinel.exists());
    let start = std::time::Instant::now();
    while app.tick() {
        assert!(start.elapsed().as_secs() < 60, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let out = app.job_output().join("\n");
    assert!(app.status_text().contains("sweep finished"), "{out}");
    // No compiled set yet means the baseline had not finished: it runs again.
    assert!(out.contains("[baseline]"), "{out}");
    assert!(!run.join("reconfig-pending").exists());

    // A fresh config change clears the output again.
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    app.start_sweep(toboggan::browse::SweepScope::Reconfig)
        .unwrap();
    assert!(!sentinel.exists());
    assert!(run.join("reconfig-pending").exists());
    while app.tick() {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!run.join("reconfig-pending").exists());
}

#[test]
fn esc_stops_a_sweep_and_the_view_leaves_stopping() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _h1, _u1, _u2) = repo(tmp.path());
    let cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
    let mut app = App::new(cat, "none".into()).unwrap();
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    // The baseline passes; each candidate build sleeps long enough to be stopped in.
    app.build_cmd = Some("[ \"$BKT_CANDIDATE\" = \"$BKT_BASE\" ] || sleep 30".into());
    app.start_sweep(toboggan::browse::SweepScope::Unprocessed)
        .unwrap();
    let start = std::time::Instant::now();
    while !app.job_output().iter().any(|l| l.starts_with("[1/")) {
        assert!(app.tick(), "{:?}", app.job_output());
        assert!(start.elapsed().as_secs() < 30, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(
        app.status_text().contains("stopping"),
        "{}",
        app.status_text()
    );
    let stop = std::time::Instant::now();
    while app.tick() {
        assert!(stop.elapsed().as_secs() < 10, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        !app.status_text().contains("stopping"),
        "{}",
        app.status_text()
    );
    assert!(
        app.status_text().contains("sweep STOPPED"),
        "{}",
        app.status_text()
    );
    // The view stays up until Esc; r runs the sweep again from where it stopped.
    app.handle_key(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE));
    assert!(app.job_running(), "{}", app.status_text());
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    let stop = std::time::Instant::now();
    while app.tick() {
        assert!(stop.elapsed().as_secs() < 10, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        app.status_text().contains("sweep STOPPED"),
        "{}",
        app.status_text()
    );
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(!app.job_running());
    assert!(app.status_text().is_empty(), "{}", app.status_text());
}

#[test]
fn build_breaks_again_rebuilds_only_the_recorded_breaks() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, h1, u1, u2) = repo(tmp.path());
    let run = repo.join(".git/benos-kernel-tool/runs/default");
    std::fs::create_dir_all(&run).unwrap();
    let rec = |sha: &str, status: &str| {
        serde_json::json!({
            "base": h1, "candidate": sha, "short": &sha[..12], "subject": "", "status": status,
            "changed_paths": [], "conflict_files": [], "build_code": 127, "duration_secs": 0,
            "error_excerpt": "sh: 1: ./build.sh: not found", "log_path": null,
            "upstream_shas": [], "cve_fixes": [], "cve_introduces": [], "fixes": false,
            "cc_stable": false
        })
        .to_string()
    };
    let results = run.join("results.jsonl");
    std::fs::write(
        &results,
        format!("{}\n{}\n", rec(&u1, "build_breaks"), rec(&u2, "conflict")),
    )
    .unwrap();
    let cat = Catalog::open(&repo, "main", "upstream", Some(&results)).unwrap();
    let mut app = App::new(cat, "default".into()).unwrap();
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    app.build_cmd = Some("true".into());
    app.start_sweep(toboggan::browse::SweepScope::Breaks)
        .unwrap();
    assert!(
        app.status_text().contains("1 commit(s)"),
        "{}",
        app.status_text()
    );
    let start = std::time::Instant::now();
    while app.tick() {
        assert!(start.elapsed().as_secs() < 60, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let cat = app.catalog();
    let state = |sha: &str| cat.state(cat.rows.iter().position(|r| r.sha == sha).unwrap());
    assert_eq!(state(&u1), State::Green, "{:?}", app.job_output());
    assert_eq!(state(&u2), State::Conflict);
}

#[test]
fn a_config_change_resumes_over_the_list_it_started_with() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, h1, u1, u2) = repo(tmp.path());
    let run = repo.join(".git/benos-kernel-tool/runs/default");
    std::fs::create_dir_all(run.join("out")).unwrap();
    // Only u1 was recorded before the stop; the sweep was started over u1 and u2.
    let rec = serde_json::json!({
        "base": h1, "candidate": u1, "short": &u1[..12], "subject": "", "status": "builds",
        "changed_paths": [], "conflict_files": [], "build_code": 0, "duration_secs": 0,
        "error_excerpt": "", "log_path": null, "upstream_shas": [], "cve_fixes": [],
        "cve_introduces": [], "fixes": false, "cc_stable": false
    });
    std::fs::write(run.join("results.jsonl"), format!("{rec}\n")).unwrap();
    std::fs::write(run.join("browser-candidates.txt"), format!("{u2}\n{u1}\n")).unwrap();
    std::fs::write(run.join("reconfig-pending"), "").unwrap();
    std::fs::write(run.join("compiled.txt"), "a.c\nb.c\n").unwrap();

    let cat = Catalog::open(&repo, "main", "upstream", Some(&run.join("results.jsonl"))).unwrap();
    let mut app = App::new(cat, "default".into()).unwrap();
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    app.build_cmd = Some("true".into());
    app.compiled_in_run = true;
    app.start_sweep(toboggan::browse::SweepScope::Reconfig)
        .unwrap();
    assert!(
        app.status_text().contains("(2 commit(s)"),
        "{}",
        app.status_text()
    );
    let start = std::time::Instant::now();
    while app.tick() {
        assert!(start.elapsed().as_secs() < 60, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let cat = app.catalog();
    let state = |sha: &str| cat.state(cat.rows.iter().position(|r| r.sha == sha).unwrap());
    assert_eq!(state(&u2), State::Green, "{:?}", app.job_output());
    assert!(!run.join("reconfig-pending").exists());
}

#[test]
fn unread_history_matters_only_to_filters_it_can_pass() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _h1, _u1, _u2) = repo(tmp.path());
    let cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
    assert!(!cat.history_done(), "no history read yet");
    use toboggan::catalog::{Filter, StatusFilter};
    assert!(cat.history_can_match(&Filter::default()));
    let actionable = Filter {
        status: StatusFilter::Actionable,
        ..Filter::default()
    };
    assert!(!cat.history_can_match(&actionable));
    let unprocessed = Filter {
        states: Some([State::Unprocessed].into_iter().collect()),
        ..Filter::default()
    };
    assert!(!cat.history_can_match(&unprocessed));
    let on_tree = Filter {
        states: Some([State::OnTree].into_iter().collect()),
        ..Filter::default()
    };
    assert!(cat.history_can_match(&on_tree));
    let cve = Filter {
        cve_only: true,
        ..Filter::default()
    };
    assert!(!cat.history_can_match(&cve));
}

#[test]
fn integrate_reports_stay_after_keep_working_and_the_cursor_stays() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _h1, u1, u2) = repo(tmp.path());
    let cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
    let mut app = App::new(cat, "test".into()).unwrap();
    app.patch_dir = tmp.path().join("patches");
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    // Any stack holding u1's change breaks the build; u2 alone builds.
    app.build_cmd = Some("[ ! -e \"$BKT_WORKTREE/a.c\" ]".into());
    let key = |app: &mut App, code: KeyCode| {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
    };
    for sha in [&u1, &u2] {
        let i = app
            .catalog()
            .rows
            .iter()
            .position(|r| &r.sha == sha)
            .unwrap();
        app.select_catalog_index(i);
        key(&mut app, KeyCode::Char(' '));
    }
    let i = app.catalog().rows.iter().position(|r| r.sha == u1).unwrap();
    app.select_catalog_index(i);
    key(&mut app, KeyCode::Char('I'));
    app.run_pending();
    let start = std::time::Instant::now();
    while app.tick() {
        assert!(start.elapsed().as_secs() < 60, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        app.status_text().contains("K keep"),
        "{} {:?}",
        app.status_text(),
        app.job_output()
    );
    assert_eq!(
        app.stack_outcome(&u1),
        Some(toboggan::integrate::Outcome::Breaks)
    );
    // K, then no sweep: the list is where the integrate was started, with its reports.
    key(&mut app, KeyCode::Char('K'));
    key(&mut app, KeyCode::Esc);
    assert!(!app.job_running());
    assert_eq!(app.current().unwrap().sha, u1, "{}", app.status_text());
    assert_eq!(
        app.stack_outcome(&u1),
        Some(toboggan::integrate::Outcome::Breaks)
    );
}

#[test]
fn browser_squishes_side_branches_and_merges_the_result() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _h1, u1, u2) = repo(tmp.path());
    let (ok, out) = toboggan(
        &repo,
        &["export", "--base", "main", &u1, "--branch", "toboggan/a"],
    );
    assert!(ok, "{out}");
    let (ok, out) = toboggan(
        &repo,
        &[
            "export",
            "--base",
            "main",
            &u1,
            &u2,
            "--branch",
            "toboggan/b",
        ],
    );
    assert!(ok, "{out}");
    let cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
    let mut app = App::new(cat, "test".into()).unwrap();
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    app.build_cmd = Some("test -f a.c && test -f b.c".into());
    let key = |app: &mut App, code: KeyCode| {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
    };

    // Both branches carry work main lacks, so both start selected; d flips the direction.
    key(&mut app, KeyCode::Char('B'));
    key(&mut app, KeyCode::Char('d'));
    key(&mut app, KeyCode::Char('d'));
    key(&mut app, KeyCode::Enter);
    let start = std::time::Instant::now();
    while app.tick() {
        assert!(start.elapsed().as_secs() < 60, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let status = app.status_text().to_string();
    assert!(
        status.starts_with("OK: 2 commit(s)"),
        "{status} {:?}",
        app.job_output()
    );
    assert!(status.contains("M merge"), "{status}");

    key(&mut app, KeyCode::Char('M'));
    assert!(app.status_text().contains("y / n"), "{}", app.status_text());
    assert!(
        !app.status_text().contains("not been built"),
        "{}",
        app.status_text()
    );
    key(&mut app, KeyCode::Char('y'));
    assert!(
        app.status_text().contains("merged toboggan/squish-"),
        "{}",
        app.status_text()
    );
    assert!(repo.join("a.c").exists() && repo.join("b.c").exists());
    // u1 is replayed once although both branches carry it.
    let log = git(
        &repo,
        &["log", "--no-merges", "--format=%s", "HEAD~1..HEAD"],
    );
    assert_eq!(log.matches("upstream one").count(), 1, "{log}");
}
