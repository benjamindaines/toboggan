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

    // Detached HEAD.
    git(&repo, &["checkout", "-q", "--detach", "main"]);
    let (ok, text) = toboggan(&repo, &["merge", "toboggan/x", "--untested"]);
    assert!(!ok && text.contains("detached"), "{text}");
    git(&repo, &["checkout", "-q", "main"]);

    // An untracked file does not block.
    std::fs::write(repo.join("scratch.txt"), "x\n").unwrap();
    let (ok, text) = toboggan(&repo, &["merge", "toboggan/x", "--untested"]);
    assert!(ok, "{text}");
    assert!(
        text.contains("merged toboggan/x into main: 1 commit(s)"),
        "{text}"
    );
    assert!(!text.contains("has not been built"), "{text}");
    let parents = git(&repo, &["rev-list", "--parents", "-n1", "HEAD"]);
    assert_eq!(parents.split_whitespace().count(), 3, "{parents}");
    assert!(git(&repo, &["log", "-1", "--format=%B"]).contains("upstream one"));

    // M4: main holds toboggan/x now, so the merge retired it to the attic.
    assert!(git(&repo, &["branch", "--list", "toboggan/x"]).is_empty());
    assert!(!git(&repo, &["for-each-ref", "refs/toboggan/attic/"]).is_empty());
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

    let (ok, text) = toboggan(&repo, &["merge", "toboggan/y", "--untested"]);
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
    // The merged commits keep their authors; the merge commit is the merger's. The author date is
    // compared as epoch seconds: `%aI` renders UTC as `+00:00` or `Z` depending on the git version.
    assert_eq!(
        git(&repo, &["show", "-s", "--format=%an %at", &p3]),
        "Up Stream 981173106"
    );
    assert_eq!(git(&repo, &["show", "-s", "--format=%an", "HEAD"]), "test");
}

#[test]
fn browser_keeps_working_after_a_green_integrate_and_v_merges() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _h1, u1, u2) = repo(tmp.path());
    let cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
    let mut app = App::new(cat, "test".into()).unwrap();
    app.patch_dir = tmp.path().join("patches");
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    app.build_cmd = Some("true".into());
    let key = |app: &mut App, code: KeyCode| {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
        app.follow_head();
    };

    // Mark u1 (the upstream row just above the base) and integrate it.
    key(&mut app, KeyCode::Char('k'));
    assert_eq!(app.current().unwrap().sha, u1);
    key(&mut app, KeyCode::Char(' '));
    let before = git(&repo, &["rev-parse", "HEAD"]);
    key(&mut app, KeyCode::Char('I'));
    app.run_pending();
    finish_integrate(&mut app);

    // The base moved onto the integrated branch without a merge: u1 is in the tree by its
    // trailer, u2 was swept against the new base, and the checked-out branch is untouched.
    assert_eq!(git(&repo, &["rev-parse", "HEAD"]), before);
    let base = app.catalog().base.clone();
    assert_ne!(base, before);
    {
        let cat = app.catalog();
        let state = |sha: &str| cat.state(cat.rows.iter().position(|r| r.sha == sha).unwrap());
        assert_eq!(state(&u1), State::OnTree);
        assert_ne!(state(&u2), State::Unprocessed);
        assert!(cat
            .results_path()
            .unwrap()
            .to_string_lossy()
            .contains(&format!("runs/base-{}", &base[..12])));
    }
    // V is lit until the work is merged, and merging happens there: M asks, n cancels, M y merges.
    assert!(app.finalize_pending());
    key(&mut app, KeyCode::Char('V'));
    key(&mut app, KeyCode::Char('M'));
    assert!(app.status_text().contains("y / n"), "{}", app.status_text());
    key(&mut app, KeyCode::Char('n'));
    assert_eq!(git(&repo, &["rev-parse", "HEAD"]), before);
    key(&mut app, KeyCode::Char('M'));
    key(&mut app, KeyCode::Char('y'));
    let head = git(&repo, &["rev-parse", "HEAD"]);
    assert_ne!(head, before, "{}", app.status_text());
    assert!(
        app.status_text().contains("merged toboggan/"),
        "{}",
        app.status_text()
    );
    key(&mut app, KeyCode::Esc);
    // The list stays on the integrated branch (the merge holds the same tree), so the verdicts
    // swept against it are kept; V is no longer lit.
    assert_eq!(app.catalog().base, base);
    assert!(!app.finalize_pending());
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
        // Kept working on without a merge; the sweep that follows runs to its end.
        finish_integrate(app);
    };

    let branches = |repo: &std::path::Path| -> Vec<String> {
        git(
            repo,
            &[
                "for-each-ref",
                "--format=%(refname:short)",
                "refs/heads/toboggan/",
            ],
        )
        .lines()
        .map(str::to_string)
        .collect()
    };
    let batches = |repo: &std::path::Path| -> usize {
        branches(repo)
            .iter()
            .filter(|b| toboggan::gate::ns::is_batch(b))
            .count()
    };

    // Nothing staged yet: M has nothing to merge.
    key(&mut app, KeyCode::Char('M'));
    assert!(
        app.status_text().contains("nothing to merge"),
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
    // I3: the second round builds against the base the first advanced to, so the first result
    // is an ancestor of the second, which holds both batches.
    assert_eq!(git(&repo, &["merge-base", &first, &tip]), first);
    let subjects = git(&repo, &["log", "--format=%s", &format!("{h1}..{tip}")]);
    assert!(
        subjects.contains("upstream one") && subjects.contains("upstream two"),
        "{subjects}"
    );
    // I6: both batches stay live; I4: the superseded first result is in the attic, so only the
    // second result is a branch.
    assert_eq!(batches(&repo), 2, "{:?}", branches(&repo));
    let results: Vec<String> = branches(&repo)
        .into_iter()
        .filter(|b| toboggan::gate::ns::is_result(b))
        .collect();
    assert_eq!(results.len(), 1, "{results:?}");
    assert_eq!(git(&repo, &["rev-parse", &results[0]]), tip);

    // M1: the newest result is built, holds every batch and descends from main: M merges it
    // without building again.
    let before = git(&repo, &["rev-parse", "HEAD"]);
    key(&mut app, KeyCode::Char('M'));
    assert!(
        app.status_text().contains("built, holds every batch"),
        "{}",
        app.status_text()
    );
    key(&mut app, KeyCode::Char('n'));
    assert_eq!(git(&repo, &["rev-parse", "HEAD"]), before);
    key(&mut app, KeyCode::Char('M'));
    key(&mut app, KeyCode::Char('y'));
    assert!(
        app.status_text().contains("into main (2 commit(s)"),
        "{}",
        app.status_text()
    );
    assert!(std::fs::read_to_string(repo.join("a.c")).is_ok());
    assert!(std::fs::read_to_string(repo.join("b.c")).is_ok());
    // M4: the batches and the result main now holds are retired.
    assert_eq!(batches(&repo), 0, "{:?}", branches(&repo));
    key(&mut app, KeyCode::Char('M'));
    assert!(
        app.status_text().contains("nothing to merge"),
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
fn a_background_sweep_leaves_the_list_live_and_s_x_stops_it() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _h1, _u1, _u2) = repo(tmp.path());
    let cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
    let mut app = App::new(cat, "none".into()).unwrap();
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    let key = |app: &mut App, code: KeyCode| {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
    };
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
    // The sweep runs detached: the list keeps its keys, and no job view covers it.
    let before = app.current().unwrap().sha.clone();
    key(&mut app, KeyCode::Char('k'));
    assert_ne!(app.current().unwrap().sha, before, "{}", app.status_text());
    assert!(!screen(&mut app).contains("┌ sweep "));
    // J shows the sweep in the right pane, keys still reach the list; J hides it again.
    key(&mut app, KeyCode::Char('J'));
    assert!(screen(&mut app).contains("┌ sweep "));
    key(&mut app, KeyCode::Char('j'));
    assert_eq!(app.current().unwrap().sha, before);
    key(&mut app, KeyCode::Char('J'));
    assert!(!screen(&mut app).contains("┌ sweep "));
    // S over the running sweep: x stops it.
    std::thread::sleep(std::time::Duration::from_millis(300));
    key(&mut app, KeyCode::Char('S'));
    assert!(screen(&mut app).contains("x stops it"));
    key(&mut app, KeyCode::Char('x'));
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
        app.status_text().contains("sweep STOPPED"),
        "{}",
        app.status_text()
    );
    // S again starts on the stopped entry; Enter (and the whole-sweep warning's y) resumes it.
    key(&mut app, KeyCode::Char('S'));
    key(&mut app, KeyCode::Enter);
    key(&mut app, KeyCode::Char('y'));
    assert!(app.job_running(), "{}", app.status_text());
    key(&mut app, KeyCode::Char('S'));
    key(&mut app, KeyCode::Char('x'));
    let stop = std::time::Instant::now();
    while app.tick() {
        assert!(stop.elapsed().as_secs() < 30, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        app.status_text().contains("sweep STOPPED"),
        "{}",
        app.status_text()
    );
    assert!(!app.job_running());
}

#[test]
fn a_browser_started_while_a_sweep_runs_follows_it() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _h1, _u1, _u2) = repo(tmp.path());
    let open = || {
        let cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
        let mut app = App::new(cat, "none".into()).unwrap();
        app.exe = env!("CARGO_BIN_EXE_toboggan").into();
        app.build_cmd = Some("[ \"$BKT_CANDIDATE\" = \"$BKT_BASE\" ] || sleep 3".into());
        app
    };
    let mut first = open();
    first
        .start_sweep(toboggan::browse::SweepScope::Unprocessed)
        .unwrap();
    let start = std::time::Instant::now();
    while !first.job_output().iter().any(|l| l.starts_with("[1/")) {
        assert!(
            first.tick(),
            "{} {:?}",
            first.status_text(),
            first.job_output()
        );
        assert!(start.elapsed().as_secs() < 30, "{:?}", first.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    // The first browser goes away; the sweep does not.
    drop(first);
    let mut second = open();
    second.pump();
    assert!(second.job_running(), "{}", second.status_text());
    assert!(
        second.status_text().contains("still runs"),
        "{}",
        second.status_text()
    );
    while second.tick() {
        assert!(start.elapsed().as_secs() < 60, "{:?}", second.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        second.status_text().contains("sweep finished"),
        "{} {:?}",
        second.status_text(),
        second.job_output()
    );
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
        app.status_text().contains("Base moved onto it"),
        "{} {:?}",
        app.status_text(),
        app.job_output()
    );
    assert_eq!(
        app.stack_outcome(&u1),
        Some(toboggan::integrate::Outcome::Breaks)
    );
    // Kept working on, and once the sweep that follows is stopped: the list is where the
    // integrate was started, with its reports.
    key(&mut app, KeyCode::Esc);
    while app.tick() {
        assert!(start.elapsed().as_secs() < 90, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    key(&mut app, KeyCode::Esc);
    assert!(!app.job_running());
    assert_eq!(app.current().unwrap().sha, u1, "{}", app.status_text());
    assert_eq!(
        app.stack_outcome(&u1),
        Some(toboggan::integrate::Outcome::Breaks)
    );
}

#[test]
fn browser_squish_writes_the_preview_and_m_integrates_then_merges() {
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
    let tips = |repo: &std::path::Path| git(repo, &["rev-parse", "toboggan/a", "toboggan/b"]);
    let before_tips = tips(&repo);
    let cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
    let mut app = App::new(cat, "test".into()).unwrap();
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    // A build that always fails: squish must not run it (S6).
    app.build_cmd = Some("false".into());
    let key = |app: &mut App, code: KeyCode| {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
    };
    let run = |app: &mut App| {
        let start = std::time::Instant::now();
        while app.tick() {
            assert!(start.elapsed().as_secs() < 60, "{:?}", app.job_output());
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    };

    // Both batches carry work main lacks, so both start selected; d flips the direction.
    key(&mut app, KeyCode::Char('B'));
    key(&mut app, KeyCode::Char('d'));
    key(&mut app, KeyCode::Char('d'));
    key(&mut app, KeyCode::Enter);
    run(&mut app);
    let status = app.status_text().to_string();
    assert!(
        status.starts_with("OK: 2 commit(s)") && status.contains("not built"),
        "{status} {:?}",
        app.job_output()
    );
    // S8: the result is the preview branch; S2: u1 is replayed once although both batches carry
    // it; S10: the batches are untouched and main has not moved.
    assert!(status.contains("toboggan/squish-preview"), "{status}");
    let log = git(
        &repo,
        &["log", "--format=%s", "main..toboggan/squish-preview"],
    );
    assert_eq!(log.matches("upstream one").count(), 1, "{log}");
    assert_eq!(tips(&repo), before_tips);
    assert!(!git(&repo, &["log", "--format=%s", "-1", "main"]).contains("Merge"));
    // A second squish moves the preview instead of refusing an existing branch.
    key(&mut app, KeyCode::Esc);
    key(&mut app, KeyCode::Char('B'));
    key(&mut app, KeyCode::Enter);
    run(&mut app);
    assert!(
        app.status_text().starts_with("OK: 2 commit(s)"),
        "{}",
        app.status_text()
    );
    key(&mut app, KeyCode::Esc);

    // M2: nothing was integrated, so M integrates strictly first, then merges once it builds.
    app.build_cmd = Some("test -f a.c && test -f b.c".into());
    key(&mut app, KeyCode::Char('M'));
    assert!(
        app.status_text().contains("integrate strictly"),
        "{}",
        app.status_text()
    );
    key(&mut app, KeyCode::Char('y'));
    run(&mut app);
    assert!(
        app.status_text().contains("merged toboggan/squish-"),
        "{} {:?}",
        app.status_text(),
        app.job_output()
    );
    assert!(repo.join("a.c").exists() && repo.join("b.c").exists());
    // M4: the batches main now holds are retired; the preview is left alone.
    assert!(git(&repo, &["branch", "--list", "toboggan/a", "toboggan/b"]).is_empty());
    assert!(!git(&repo, &["branch", "--list", "toboggan/squish-preview"]).is_empty());
}

/// main: h.c and m.c (five lines each); toboggan/x changes line 1 of m.c and adds a.c.
fn dirty_repo(tmp: &Path) -> (std::path::PathBuf, String) {
    let repo = tmp.join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    commit(&repo, "h.c", "1\n", "history one");
    let base = commit(&repo, "m.c", "a\nb\nc\nd\ne\n", "history two");
    git(&repo, &["checkout", "-q", "-b", "toboggan/x"]);
    commit(&repo, "m.c", "A\nb\nc\nd\ne\n", "change m line one");
    commit(&repo, "a.c", "1\n", "add a");
    git(&repo, &["checkout", "-q", "main"]);
    (repo, base)
}

#[test]
fn merge_keeps_uncommitted_edits_the_merge_does_not_touch() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, base) = dirty_repo(tmp.path());
    std::fs::write(repo.join("h.c"), "edited\n").unwrap();
    let (ok, text) = toboggan(&repo, &["merge", "toboggan/x", "--untested"]);
    assert!(ok, "{text}");
    assert!(text.contains("1 uncommitted edit(s) kept"), "{text}");
    assert_eq!(
        std::fs::read_to_string(repo.join("h.c")).unwrap(),
        "edited\n"
    );
    assert_eq!(std::fs::read_to_string(repo.join("a.c")).unwrap(), "1\n");
    assert_eq!(git(&repo, &["rev-parse", "ORIG_HEAD"]), base);
    assert_eq!(git(&repo, &["status", "--porcelain"]), "M h.c");
    assert_eq!(git(&repo, &["stash", "list"]), "");
}

#[test]
fn merge_carries_edits_to_a_file_the_merge_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _base) = dirty_repo(tmp.path());
    // Line 5 edited locally; the merge changes line 1 of the same file.
    std::fs::write(repo.join("m.c"), "a\nb\nc\nd\nE\n").unwrap();
    let (ok, text) = toboggan(&repo, &["merge", "toboggan/x", "--untested"]);
    assert!(ok, "{text}");
    assert!(text.contains("kept"), "{text}");
    assert_eq!(
        std::fs::read_to_string(repo.join("m.c")).unwrap(),
        "A\nb\nc\nd\nE\n"
    );
    assert_eq!(git(&repo, &["stash", "list"]), "");
    assert_eq!(git(&repo, &["show", "HEAD:m.c"]), "A\nb\nc\nd\ne");
}

#[test]
fn merge_sets_clashing_edits_aside_in_a_named_stash() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _base) = dirty_repo(tmp.path());
    // Line 1 edited locally, the same line the merge changes.
    std::fs::write(repo.join("m.c"), "Z\nb\nc\nd\ne\n").unwrap();
    let (ok, text) = toboggan(&repo, &["merge", "toboggan/x", "--untested"]);
    assert!(ok, "{text}");
    assert!(text.contains("set aside"), "{text}");
    assert!(text.contains("m.c"), "{text}");
    // The work tree holds the merge as committed; the edit waits in the stash.
    assert_eq!(
        git(&repo, &["status", "--porcelain", "--untracked-files=no"]),
        ""
    );
    assert!(git(&repo, &["stash", "list"]).contains("toboggan: uncommitted edits"));
    git(&repo, &["checkout", "-q", "stash@{0}", "--", "m.c"]);
    assert_eq!(
        std::fs::read_to_string(repo.join("m.c")).unwrap(),
        "Z\nb\nc\nd\ne\n"
    );
}

#[test]
fn conflicting_merge_changes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _base) = dirty_repo(tmp.path());
    let head = commit(&repo, "m.c", "Q\nb\nc\nd\ne\n", "main changes m line one");
    std::fs::write(repo.join("h.c"), "edited\n").unwrap();
    let (ok, text) = toboggan(&repo, &["merge", "toboggan/x", "--untested"]);
    assert!(
        !ok && text.contains("m.c") && text.contains("nothing was merged"),
        "{text}"
    );
    assert_eq!(git(&repo, &["rev-parse", "HEAD"]), head);
    assert_eq!(
        std::fs::read_to_string(repo.join("h.c")).unwrap(),
        "edited\n"
    );
}

/// The browser drawn on a 160x40 test terminal, as text.
fn screen(app: &mut App) -> String {
    use ratatui::{backend::TestBackend, Terminal};
    let mut term = Terminal::new(TestBackend::new(160, 40)).unwrap();
    term.draw(|f| app.render(f)).unwrap();
    let buf = term.backend().buffer().clone();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

/// Run the browser's job to its end.
fn finish_job(app: &mut App) {
    let start = std::time::Instant::now();
    while app.tick() {
        assert!(start.elapsed().as_secs() < 60, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Run a green integrate to its end: the browser keeps working on its branch at once and sweeps
/// the next commits against it; that sweep is run to its end too and its view closed.
fn finish_integrate(app: &mut App) {
    finish_job(app);
    let st = app.status_text();
    assert!(
        st.contains("Base moved onto it") || st.contains("base is now"),
        "{} {:?}",
        app.status_text(),
        app.job_output()
    );
    assert!(
        !app.status_text().contains("M merge"),
        "{}",
        app.status_text()
    );
    if app.job_running() {
        finish_job(app);
        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    }
    assert!(!app.job_running());
}

#[test]
fn a_list_on_the_checked_out_branch_follows_a_merge_made_outside_it() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _h1, u1, u2) = repo(tmp.path());
    let cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
    let mut app = App::new(cat, "test".into()).unwrap();
    app.patch_dir = tmp.path().join("patches");
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    app.build_cmd = Some("true".into());
    let key = |app: &mut App, code: KeyCode| {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
        app.follow_head();
    };
    key(&mut app, KeyCode::Char('k'));
    assert_eq!(app.current().unwrap().sha, u1);
    key(&mut app, KeyCode::Char(' '));
    key(&mut app, KeyCode::Char('I'));
    app.run_pending();
    finish_integrate(&mut app);
    let branch = git(
        &repo,
        &[
            "for-each-ref",
            "--format=%(refname:short)",
            "refs/heads/toboggan/squish-*",
        ],
    );
    // A list opened on the checked-out branch follows a merge made outside it (the CLI here), and
    // u1 shows in the tree.
    let cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
    let mut app = App::new(cat, "test".into()).unwrap();
    key(&mut app, KeyCode::Char('j'));
    let (ok, out) = toboggan(&repo, &["merge", branch.trim()]);
    assert!(ok, "{out}");
    let head = git(&repo, &["rev-parse", "HEAD"]);
    key(&mut app, KeyCode::Char('j'));
    let cat = app.catalog();
    assert_eq!(cat.base, head, "{}", app.status_text());
    let row = |sha: &str| cat.rows.iter().position(|r| r.sha == sha).unwrap();
    assert!(cat.rows[row(&u1)].present());
    assert_eq!(cat.state(row(&u1)), State::OnTree);
    assert!(!cat.rows[row(&u2)].present());
    assert!(
        app.status_text().contains("list follows it"),
        "{}",
        app.status_text()
    );

    // A commit made outside the browser is followed too.
    let outside = commit(&repo, "o.c", "1\n", "outside commit");
    key(&mut app, KeyCode::Char('j'));
    assert_eq!(app.catalog().base, outside);
}

#[test]
fn a_list_on_an_unmerged_result_does_not_follow_the_checked_out_branch() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _h1, u1, _u2) = repo(tmp.path());
    let cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
    let mut app = App::new(cat, "test".into()).unwrap();
    app.patch_dir = tmp.path().join("patches");
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    app.build_cmd = Some("true".into());
    let key = |app: &mut App, code: KeyCode| {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
        app.follow_head();
    };
    key(&mut app, KeyCode::Char('k'));
    assert_eq!(app.current().unwrap().sha, u1);
    key(&mut app, KeyCode::Char(' '));
    key(&mut app, KeyCode::Char('I'));
    app.run_pending();
    // Kept working on without merging: the base is the result branch, which is not checked out.
    finish_integrate(&mut app);
    let base = app.catalog().base.clone();
    assert_ne!(base, git(&repo, &["rev-parse", "HEAD"]));
    commit(&repo, "o.c", "1\n", "outside commit");
    key(&mut app, KeyCode::Char('j'));
    assert_eq!(app.catalog().base, base);
}

#[test]
fn a_break_stays_shown_after_a_later_integrate_that_leaves_the_commit_out() {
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
    let select = |app: &mut App, sha: &str| {
        let i = app
            .catalog()
            .rows
            .iter()
            .position(|r| r.sha == sha)
            .unwrap();
        app.select_catalog_index(i);
    };
    select(&mut app, &u1);
    key(&mut app, KeyCode::Char(' '));
    key(&mut app, KeyCode::Char('I'));
    app.run_pending();
    finish_job(&mut app);
    assert_eq!(
        app.stack_outcome(&u1),
        Some(toboggan::integrate::Outcome::Breaks),
        "{:?}",
        app.job_output()
    );
    key(&mut app, KeyCode::Esc);

    // A second integrate of u2 alone: u1's break from the first stays on its row.
    // The first pass's branch (u1 alone, every commit dropped) is set aside, so the second pass
    // does not replay u1.
    for _ in 0..10 {
        key(&mut app, KeyCode::Char('U'));
    }
    assert!(app.marks().is_empty());
    for b in git(
        &repo,
        &[
            "for-each-ref",
            "--format=%(refname:short)",
            "refs/heads/toboggan",
        ],
    )
    .lines()
    {
        git(&repo, &["branch", "-D", b]);
    }
    select(&mut app, &u2);
    key(&mut app, KeyCode::Char(' '));
    key(&mut app, KeyCode::Char('I'));
    app.run_pending();
    finish_job(&mut app);
    assert_eq!(
        app.stack_outcome(&u2),
        Some(toboggan::integrate::Outcome::Built),
        "{:?}",
        app.job_output()
    );
    assert_eq!(
        app.stack_outcome(&u1),
        Some(toboggan::integrate::Outcome::Breaks)
    );
}

#[test]
fn the_overview_lists_a_green_integrate_merges_it_and_retires_it() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, h1, u1, _u2) = repo(tmp.path());
    let cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
    let mut app = App::new(cat, "test".into()).unwrap();
    app.patch_dir = tmp.path().join("patches");
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    app.build_cmd = Some("true".into());
    app.origin = Some(h1.clone());
    let key = |app: &mut App, code: KeyCode| {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
        app.follow_head();
    };
    key(&mut app, KeyCode::Char('k'));
    assert_eq!(app.current().unwrap().sha, u1);
    key(&mut app, KeyCode::Char(' '));
    key(&mut app, KeyCode::Char('I'));
    app.run_pending();
    finish_integrate(&mut app);
    let base = app.catalog().base.clone();

    // The CLI and the browser read the same state.
    let (ok, out) = toboggan(&repo, &["overview", "--base", &h1]);
    assert!(ok, "{out}");
    assert!(out.contains("checked out: main"), "{out}");
    // The batch (I6: kept by integrate), the integrate's result and the chain branch that
    // keeping working moved (toboggan/integrated) are waiting.
    assert!(out.contains("3 toboggan branch(es) waiting"), "{out}");
    assert!(out.contains("1 unmerged  built on HEAD"), "{out}");
    assert!(out.contains("OK:"), "{out}");
    assert!(out.contains("report: "), "{out}");

    // V opens on the bottom line: the integrate's own branch, which carries everything. The
    // batch it combined is a row above it, the pass is one wave, and the chain branch
    // (toboggan/integrated) is not a row of its own.
    key(&mut app, KeyCode::Char('V'));
    let text = screen(&mut app);
    assert!(
        text.contains("Overview") && text.contains("SCORE"),
        "{text}"
    );
    assert!(
        text.contains("waves 1") && text.contains("wave 1"),
        "{text}"
    );
    assert!(text.contains("dropped 0 (0 break, 0 conflict)"), "{text}");
    assert!(
        text.contains("── attic") && text.contains("(empty)"),
        "{text}"
    );
    assert!(!text.contains("toboggan/integrated "), "{text}");
    assert!(
        text.lines()
            .any(|l| l.contains("toboggan/2026") && l.contains("no build on record")),
        "{text}"
    );
    let squish = text
        .lines()
        .filter(|l| l.contains("built on HEAD"))
        .find_map(|l| {
            let at = l.find("toboggan/squish-")?;
            Some(l[at..].split_whitespace().next()?.to_string())
        })
        .expect("the integrate's branch is on the bottom line");
    let bottom = text
        .lines()
        .find(|l| l.contains(&squish) && l.contains("built on HEAD"))
        .unwrap()
        .to_string();
    assert!(bottom.contains('▶') && bottom.contains("▲"), "{bottom}");
    assert!(
        bottom.contains("+1") && bottom.contains("built on HEAD"),
        "{bottom}"
    );
    // M (M1) asks, n cancels, M y merges; the list stays on the integrated branch it moved to.
    let before = git(&repo, &["rev-parse", "HEAD"]);
    key(&mut app, KeyCode::Char('M'));
    assert!(
        app.status_text().contains("built, holds every batch"),
        "{}",
        app.status_text()
    );
    key(&mut app, KeyCode::Char('n'));
    assert_eq!(git(&repo, &["rev-parse", "HEAD"]), before);
    key(&mut app, KeyCode::Char('V'));
    key(&mut app, KeyCode::Char('M'));
    key(&mut app, KeyCode::Char('y'));
    let head = git(&repo, &["rev-parse", "HEAD"]);
    assert_ne!(head, before, "{}", app.status_text());
    assert!(
        app.status_text().contains("the list stays on")
            && app.status_text().contains("2 branch(es) it holds retired"),
        "{}",
        app.status_text()
    );
    // M4: the batch and the result main now holds are in the attic; the chain branch takes the
    // bottom line.
    key(&mut app, KeyCode::Char('V'));
    let text = screen(&mut app);
    assert!(text.contains("+2 since"), "{text}");
    assert!(text.contains("toboggan/integrated"), "{text}");
    let attic = |repo: &std::path::Path| {
        git(
            repo,
            &[
                "for-each-ref",
                "--format=%(refname)",
                "refs/toboggan/attic/",
            ],
        )
        .lines()
        .count()
    };
    assert_eq!(attic(&repo), 2);
    // Selection holds one kind: an attic cell selected, Space on a branch is refused.
    let leaf = squish.trim_start_matches("toboggan/");
    let dir = git(&repo, &["rev-parse", "--git-common-dir"]);
    let dir = repo
        .join(dir.trim())
        .join("benos-kernel-tool/squish")
        .join(squish.replace('/', "_"));
    assert!(dir.is_dir(), "{}", dir.display());
    // Two attic cells (the batch, then the result) and the chain, where V opens: k goes up to
    // the result's cell, Space selects it and steps back down to the chain.
    key(&mut app, KeyCode::Char('k'));
    key(&mut app, KeyCode::Char(' '));
    assert!(screen(&mut app).contains("1 selected"));
    key(&mut app, KeyCode::Char(' '));
    assert!(
        app.status_text().contains("attic entries are selected"),
        "{}",
        app.status_text()
    );
    // G y reclaims the selected entry: its attic ref and its run directory go, nothing else.
    key(&mut app, KeyCode::Char('G'));
    assert!(
        app.status_text().contains("no git gc? y / n"),
        "{}",
        app.status_text()
    );
    key(&mut app, KeyCode::Char('y'));
    assert!(
        app.status_text().contains("reclaimed 1 attic entry"),
        "{}",
        app.status_text()
    );
    assert_eq!(attic(&repo), 1);
    assert!(!dir.exists());
    let left = git(
        &repo,
        &[
            "for-each-ref",
            "--format=%(refname)",
            "refs/toboggan/attic/",
        ],
    );
    assert!(!left.contains(leaf), "{left}");
    key(&mut app, KeyCode::Esc);
    assert!(!screen(&mut app).contains("Overview"));
    assert_eq!(app.catalog().base, base);
}

#[test]
fn integrates_share_one_work_tree_and_build_output() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _h1, u1, u2) = repo(tmp.path());
    let cat = Catalog::open(&repo, "main", "upstream", None).unwrap();
    let mut app = App::new(cat, "test".into()).unwrap();
    app.patch_dir = tmp.path().join("patches");
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    // Each build appends its work tree to a file in the build output.
    app.build_cmd = Some(
        "mkdir -p \"$BKT_RUNDIR/out\" && echo \"$BKT_WORKTREE\" >> \"$BKT_RUNDIR/out/builds\""
            .into(),
    );
    let key = |app: &mut App, code: KeyCode| {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
    };
    let select = |app: &mut App, sha: &str| {
        let i = app
            .catalog()
            .rows
            .iter()
            .position(|r| r.sha == sha)
            .unwrap();
        app.select_catalog_index(i);
    };
    for sha in [&u1, &u2] {
        select(&mut app, sha);
        key(&mut app, KeyCode::Char(' '));
        key(&mut app, KeyCode::Char('I'));
        app.run_pending();
        finish_integrate(&mut app);
        std::thread::sleep(std::time::Duration::from_millis(1100));
    }
    let state = repo.join(".git/benos-kernel-tool/squish");
    let builds = std::fs::read_to_string(state.join("shared/out/builds")).unwrap();
    let trees: Vec<&str> = builds.lines().collect();
    assert!(trees.len() >= 2, "{builds}");
    assert!(trees.iter().all(|t| *t == trees[0]), "{builds}");
    assert!(trees[0].ends_with("squish/shared/worktree"), "{builds}");
    // No run keeps a work tree or build output of its own.
    for e in std::fs::read_dir(&state).unwrap().flatten() {
        if e.file_name() == "shared" {
            continue;
        }
        assert!(
            !e.path().join("worktree").exists(),
            "{}",
            e.path().display()
        );
        assert!(!e.path().join("out").exists(), "{}", e.path().display());
    }
    // Per-run output left by older versions is reclaimable; the shared one is not.
    let old = state.join("toboggan_squish-old/out");
    std::fs::create_dir_all(&old).unwrap();
    std::fs::write(old.join("vmlinux.o"), "x").unwrap();
    let rec = toboggan::reset::reclaimable(&repo);
    assert!(
        rec.iter()
            .any(|(p, _)| p.ends_with("toboggan_squish-old/out")),
        "{rec:?}"
    );
    assert!(
        !rec.iter().any(|(p, _)| p.starts_with(state.join("shared"))),
        "{rec:?}"
    );
}

/// docs/verbs.md M5: a merge whose tree no build has passed is refused unless --untested.
#[test]
fn merge_refuses_a_tree_no_build_has_passed() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _h1, u1, _u2) = repo(tmp.path());
    git(&repo, &["checkout", "-q", "-b", "toboggan/x"]);
    git(&repo, &["cherry-pick", "-x", &u1]);
    git(&repo, &["checkout", "-q", "main"]);
    let before = git(&repo, &["rev-parse", "HEAD"]);
    let (ok, text) = toboggan(&repo, &["merge", "toboggan/x"]);
    assert!(!ok && text.contains("no build has passed"), "{text}");
    assert_eq!(git(&repo, &["rev-parse", "HEAD"]), before);
    let (ok, text) = toboggan(&repo, &["merge", "toboggan/x", "--untested"]);
    assert!(ok && text.contains("merged with --untested"), "{text}");
}

/// A dropped revert approves the revert only: a pick of the same commit is still a change to
/// integrate (docs/verbs.md M1, M2).
#[test]
fn an_approved_drop_keeps_its_direction() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}");
    };
    run(&["init", "-q", "-b", "main"]);
    let dir = repo.join(".git/benos-kernel-tool/integrate/browser");
    std::fs::create_dir_all(&dir).unwrap();
    let x = "1".repeat(40);
    let rec = |dir: Option<&str>, subject: &str| {
        let mut v = serde_json::json!({
            "base": "b", "commit": "c".repeat(40), "source": x, "short": "c",
            "subject": subject, "outcome": "breaks"
        });
        if let Some(d) = dir {
            v["direction"] = d.into();
        }
        v.to_string()
    };
    std::fs::write(
        dir.join("integrate.jsonl"),
        format!(
            "{}\n{}\n",
            rec(Some("revert"), "Revert \"x\""),
            rec(None, "Revert \"old record\"")
        ),
    )
    .unwrap();
    let approved = toboggan::merge::approved_drops(&repo);
    use toboggan::git::Direction;
    assert!(approved.contains(&(x.clone(), Direction::Revert)));
    assert!(!approved.contains(&(x, Direction::Pick)));
}
