// Browser over a synthetic repository: the opening selection, navigation and jumps, the filters, and a
// render to an in-memory terminal (list, skipped bar, detail and diff panes, bottom bar).

use std::path::Path;
use std::process::Command;

use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use toboggan::browse::{App, Outcome};
use toboggan::catalog::Catalog;

fn git(dir: &Path, args: &[&str], date: Option<&str>) -> String {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(dir).args(args);
    if let Some(d) = date {
        cmd.env("GIT_COMMITTER_DATE", d).env("GIT_AUTHOR_DATE", d);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "git {:?}: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn commit(dir: &Path, file: &str, body: &str, msg: &str, date: &str) -> String {
    std::fs::write(dir.join(file), body).unwrap();
    git(dir, &["add", file], None);
    git(dir, &["commit", "-q", "-m", msg], Some(date));
    git(dir, &["rev-parse", "HEAD"], None)
}

fn record(base: &str, sha: &str, status: &str, cve_fixes: &[&str]) -> String {
    serde_json::json!({
        "base": base, "candidate": sha, "short": &sha[..12], "subject": "", "status": status,
        "changed_paths": [], "conflict_files": [], "build_code": null, "duration_secs": 0,
        "error_excerpt": "", "log_path": null, "upstream_shas": [], "cve_fixes": cve_fixes,
        "cve_introduces": [], "fixes": false, "cc_stable": false
    })
    .to_string()
}

fn key(app: &mut App, code: KeyCode) -> Outcome {
    app.handle_key(KeyEvent::new(code, KeyModifiers::NONE))
}

fn typed(app: &mut App, text: &str) {
    for c in text.chars() {
        key(app, KeyCode::Char(c));
    }
    key(app, KeyCode::Enter);
}

fn screen(app: &mut App) -> String {
    let mut term = Terminal::new(TestBackend::new(140, 30)).unwrap();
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

struct Fixture {
    _tmp: tempfile::TempDir,
    app: App,
    base: String,
    conflict: String,
    revert: String,
    unswept: String,
    old: String,
}

fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"], None);
    git(&repo, &["config", "user.email", "t@example.com"], None);
    git(&repo, &["config", "user.name", "test"], None);
    git(&repo, &["config", "commit.gpgsign", "false"], None);

    let old = commit(&repo, "h.c", "1\n", "history one", "2024-01-01T00:00:00Z");
    commit(&repo, "h.c", "2\n", "history two", "2024-02-01T00:00:00Z");
    let base = commit(&repo, "h.c", "3\n", "history three", "2024-03-01T00:00:00Z");
    let applied = commit(&repo, "u.c", "1\n", "already there", "2025-01-01T00:00:00Z");
    let conflict = commit(&repo, "u.c", "2\n", "net: cve fix", "2025-02-01T00:00:00Z");
    let revert = commit(
        &repo,
        "u.c",
        "3\n",
        "Revert \"thing\"",
        "2025-03-01T00:00:00Z",
    );
    let unswept = commit(&repo, "u.c", "4\n", "not swept yet", "2025-04-01T00:00:00Z");
    git(&repo, &["branch", "upstream"], None);
    git(&repo, &["checkout", "-q", "--detach", &base], None);

    let results = tmp.path().join("results.jsonl");
    std::fs::write(
        &results,
        [
            record(&base, &applied, "already_applied", &[]),
            record(&base, &conflict, "conflict", &["CVE-2025-0001"]),
            record(&base, &revert, "build_breaks", &[]),
        ]
        .join("\n")
            + "\n",
    )
    .unwrap();

    let cat = Catalog::open(&repo, &base, "upstream", Some(&results)).unwrap();
    let app = App::new(cat, "test-run".into()).unwrap();
    Fixture {
        _tmp: tmp,
        app,
        base,
        conflict,
        revert,
        unswept,
        old,
    }
}

fn selected(app: &App) -> String {
    app.current().map(|r| r.sha.clone()).unwrap_or_default()
}

#[test]
fn browser_opens_on_base_and_navigates() {
    let mut fx = fixture();
    let app = &mut fx.app;
    assert_eq!(selected(app), fx.base);

    // Upstream sits above the base: k leaves it, j returns.
    key(app, KeyCode::Char('k'));
    assert_ne!(selected(app), fx.base);
    key(app, KeyCode::Char('j'));
    assert_eq!(selected(app), fx.base);
    key(app, KeyCode::Char('g'));
    assert_eq!(selected(app), fx.unswept);
    key(app, KeyCode::Char('G'));
    assert_eq!(selected(app), fx.old);
    key(app, KeyCode::Char('b'));
    assert_eq!(selected(app), fx.base);

    // Frontier: where the sweep left off, the oldest upstream commit with no verdict.
    key(app, KeyCode::Char('f'));
    assert_eq!(selected(app), fx.unswept);
    // Skipped notable commits cycle with n.
    key(app, KeyCode::Char('n'));
    let first = selected(app);
    key(app, KeyCode::Char('n'));
    let second = selected(app);
    let mut got = vec![first, second];
    got.sort();
    let mut want = vec![fx.conflict.clone(), fx.revert.clone()];
    want.sort();
    assert_eq!(got, want);

    // Date jump lands on the oldest row dated on or after the day.
    key(app, KeyCode::Char('@'));
    typed(app, "2025-02-15");
    assert_eq!(selected(app), fx.revert);

    // q while a message shows dismisses the message; the next q quits.
    assert_eq!(key(app, KeyCode::Char('q')), Outcome::Continue);
    assert_eq!(key(app, KeyCode::Char('q')), Outcome::Quit);
}

#[test]
fn browser_filters_and_renders() {
    let mut fx = fixture();
    let app = &mut fx.app;

    // Text filter narrows to the revert.
    key(app, KeyCode::Char('/'));
    typed(app, "revert");
    assert_eq!(selected(app), fx.revert);
    key(app, KeyCode::Char('x'));

    // CVE-only keeps the CVE fix.
    key(app, KeyCode::Char('c'));
    assert_eq!(selected(app), fx.conflict);
    app.ensure_view();
    let text = screen(app);
    assert!(text.contains("net: cve fix"), "{text}");
    assert!(text.contains("CVE-2025-0001"), "{text}");
    assert!(text.contains("test-run"), "{text}");
    assert!(!text.contains("not swept yet"), "{text}");

    // The diff pane shows the patch once focused.
    key(app, KeyCode::Char('c'));
    key(app, KeyCode::Enter);
    app.ensure_view();
    let text = screen(app);
    assert!(text.contains("diff --git"), "{text}");
}

#[test]
fn marks_export_a_patch_series() {
    let mut fx = fixture();
    let out = fx._tmp.path().join("patches");
    let app = &mut fx.app;
    app.patch_dir = out.clone();

    // Nothing marked: P only reports.
    key(app, KeyCode::Char('P'));
    app.run_pending();
    assert!(!out.exists());

    use toboggan::git::Direction;
    // Above the base: the CVE fix (swept as a conflict) marks as a pick; `r` turns it into a revert
    // and back off. The oldest upstream commit was swept as already applied: it is in the tree, so
    // Space leaves it unmarked and names `r`, which marks it as a revert. The base itself is in the
    // tree: `r` marks a revert there too.
    key(app, KeyCode::Char('k'));
    key(app, KeyCode::Char('k'));
    key(app, KeyCode::Char(' '));
    assert_eq!(app.marks().get(&fx.conflict), Some(&Direction::Pick));
    key(app, KeyCode::Char('k'));
    key(app, KeyCode::Char('r'));
    assert_eq!(app.marks().get(&fx.conflict), Some(&Direction::Revert));
    key(app, KeyCode::Char('k'));
    key(app, KeyCode::Char('r'));
    assert_eq!(app.marks().get(&fx.conflict), None);
    let applied = app.current().unwrap().sha.clone();
    key(app, KeyCode::Char(' '));
    assert_eq!(app.marks().get(&applied), None);
    assert!(
        app.status_text().contains("IN THE TREE"),
        "{}",
        app.status_text()
    );
    key(app, KeyCode::Char('r'));
    assert_eq!(app.marks().get(&applied), Some(&Direction::Revert));
    key(app, KeyCode::Char('b'));
    key(app, KeyCode::Char('r'));
    assert_eq!(app.marks().len(), 2);
    assert_eq!(app.marks().get(&fx.base), Some(&Direction::Revert));
    assert!(screen(app).contains("marked 2"));

    key(app, KeyCode::Char('P'));
    app.run_pending();
    let dirs: Vec<_> = std::fs::read_dir(&out).unwrap().collect();
    assert_eq!(dirs.len(), 1);
    let dir = dirs[0].as_ref().unwrap().path();
    let patches = std::fs::read_dir(&dir)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|x| x == "patch")
        })
        .count();
    // The already-applied commit's change is not really in this synthetic base, so only the base's
    // revert produces a patch; the other is listed.
    let summary = std::fs::read_to_string(dir.join("SUMMARY.txt")).unwrap();
    assert_eq!(patches, 1, "{summary}");
    assert!(summary.contains(&applied[..7]), "{summary}");
    assert!(screen(app).contains("wrote 1 patch(es)"));

    key(app, KeyCode::Char('U'));
    assert!(app.marks().is_empty());
}

#[test]
fn integrate_key_builds_the_marks_in_a_child() {
    let mut fx = fixture();
    let app = &mut fx.app;
    app.patch_dir = fx._tmp.path().join("patches");
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();

    // No build command: I only reports. (The cursor opens on the base, in the tree: `r`.)
    key(app, KeyCode::Char('r'));
    key(app, KeyCode::Char('I'));
    app.run_pending();
    assert!(!app.job_running());
    assert!(app.status_text().contains("BKT_BUILD_CMD"));

    app.build_cmd = Some("echo '  CC      kernel/x.o'; echo '  LD      vmlinux'".into());
    key(app, KeyCode::Char('I'));
    app.run_pending();
    let start = std::time::Instant::now();
    while app.tick() {
        assert!(start.elapsed().as_secs() < 60, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        app.status_text().contains("OK"),
        "{} {:?}",
        app.status_text(),
        app.job_output()
    );
    let text = screen(app);
    assert!(text.contains("integrate toboggan/"), "{text}");
    assert!(text.contains("1 obj"), "{text}");

    // Scroll keys stay in the finished view instead of leaving it.
    key(app, KeyCode::Char('j'));
    key(app, KeyCode::Char('k'));
    assert!(screen(app).contains("integrate toboggan/"));

    // Esc closes the finished view.
    key(app, KeyCode::Esc);
    assert!(!screen(app).contains("integrate toboggan/"));
}

#[test]
fn compiled_set_tags_rows_that_touch_nothing_compiled() {
    let mut fx = fixture();
    // Only h.c is compiled: upstream rows change u.c, the base changes h.c. Rows without a record are
    // resolved when visited.
    let repo = fx._tmp.path().join("repo");
    let mut cat = Catalog::open(&repo, &fx.base, "upstream", None).unwrap();
    cat.set_compiled(["h.c".to_string()].into_iter().collect());
    fx.app = App::new(cat, "t".into()).unwrap();
    let app = &mut fx.app;

    key(app, KeyCode::Char('k'));
    app.ensure_view();
    assert_eq!(app.current().unwrap().relevant, Some(false));
    assert!(screen(app).contains("NOT COMPILED"));
    key(app, KeyCode::Char('b'));
    app.ensure_view();
    assert_eq!(app.current().unwrap().relevant, Some(true));

    // R hides rows known not to be compiled.
    key(app, KeyCode::Char('k'));
    app.ensure_view();
    key(app, KeyCode::Char('R'));
    key(app, KeyCode::Char('g'));
    assert_ne!(app.current().unwrap().relevant, Some(false));
}

#[test]
fn pickers_filter_states_and_switch_upstream() {
    use toboggan::catalog::State;
    let mut fx = fixture();
    let repo = fx._tmp.path().join("repo");
    // A shorter upstream branch: only the first two upstream commits.
    git(&repo, &["branch", "short", &fx.conflict], None);
    let app = &mut fx.app;

    // F, none, tick "on tree" (legend position 9 of 11), apply: only in-tree rows remain.
    key(app, KeyCode::Char('F'));
    key(app, KeyCode::Char('n'));
    let pos = State::ALL.iter().position(|s| *s == State::OnTree).unwrap();
    for _ in 0..pos {
        key(app, KeyCode::Char('j'));
    }
    key(app, KeyCode::Char(' '));
    key(app, KeyCode::Enter);
    assert!(screen(app).contains("only tree"));
    // The top row is the upstream commit swept as already applied: in the tree too.
    key(app, KeyCode::Char('g'));
    assert_eq!(
        app.current().unwrap().status(),
        Some(&toboggan::results::Status::AlreadyApplied)
    );
    key(app, KeyCode::Char('x'));

    // Tab, type, Enter: the upstream side is re-read for the chosen branch.
    key(app, KeyCode::Tab);
    for c in "short".chars() {
        key(app, KeyCode::Char(c));
    }
    key(app, KeyCode::Enter);
    assert_eq!(selected(app), fx.base);
    let text = screen(app);
    assert!(text.contains("upstream short"), "{text}");
    key(app, KeyCode::Char('g'));
    assert_eq!(selected(app), fx.conflict);
}

#[test]
fn sweep_key_runs_unprocessed_commits_and_reloads_the_list() {
    let mut fx = fixture();
    let app = &mut fx.app;
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();

    // No build command: S only reports.
    key(app, KeyCode::Char('S'));
    assert!(app.status_text().contains("BKT_BUILD_CMD"));

    app.build_cmd = Some("echo '  CC      kernel/x.o'".into());
    key(app, KeyCode::Char('S'));
    let text = screen(app);
    assert!(text.contains("every unprocessed upstream commit"), "{text}");
    assert!(text.contains("CVE fixes not swept yet"), "{text}");
    // Third entry: every unprocessed upstream commit, after its warning.
    for _ in 0..2 {
        key(app, KeyCode::Char('j'));
    }
    key(app, KeyCode::Enter);
    assert!(!app.job_running());
    assert!(
        app.status_text()
            .contains("discarded at the next integrate"),
        "{}",
        app.status_text()
    );
    key(app, KeyCode::Char('y'));
    assert!(app.job_running(), "{}", app.status_text());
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
    let results = std::fs::read_to_string(fx._tmp.path().join("results.jsonl")).unwrap();
    assert!(results.contains(&fx.unswept), "{results}");
    let i = app
        .catalog()
        .rows
        .iter()
        .position(|r| r.sha == fx.unswept)
        .unwrap();
    assert_ne!(
        app.catalog().state(i),
        toboggan::catalog::State::Unprocessed
    );
    key(app, KeyCode::Esc);
    assert!(!app.job_running());
}

#[test]
fn redo_sweep_reclassifies_everything_and_generates_the_compiled_set() {
    let mut fx = fixture();
    let app = &mut fx.app;
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    // The configured compiled set does not exist yet; the sweep generates it from a Kbuild-style
    // .cmd the fake build writes under $BKT_RUNDIR/out, naming the work tree's u.c.
    let compiled = fx._tmp.path().join("compiled.txt");
    app.compiled_set = Some(compiled.clone());
    app.build_cmd = Some(
        "mkdir -p \"$BKT_RUNDIR/out\" && \
         printf 'source_u.o := %s/u.c\\n' \"$BKT_WORKTREE\" > \"$BKT_RUNDIR/out/.u.o.cmd\""
            .into(),
    );
    key(app, KeyCode::Char('R'));
    assert!(
        app.status_text().contains("compiled.txt"),
        "{}",
        app.status_text()
    );

    key(app, KeyCode::Char('S'));
    let text = screen(app);
    assert!(text.contains("redo all upstream"), "{text}");
    // Fifth entry: redo, after its warning.
    for _ in 0..4 {
        key(app, KeyCode::Char('j'));
    }
    key(app, KeyCode::Enter);
    key(app, KeyCode::Char('y'));
    assert!(app.job_running(), "{}", app.status_text());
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
    assert_eq!(std::fs::read_to_string(&compiled).unwrap(), "u.c\n");
    assert!(app.catalog().has_compiled());
    // Three recorded commits plus all four upstream commits classified again.
    let results = std::fs::read_to_string(fx._tmp.path().join("results.jsonl")).unwrap();
    assert_eq!(results.lines().count(), 7, "{results}");
    assert!(results.contains(&fx.conflict));
}

#[test]
fn hiding_on_tree_rows_keeps_position_and_reads_history_in_bounded_steps() {
    use toboggan::catalog::State;
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"], None);
    // 6000 history commits through fast-import, far more than one bounded read.
    let mut stream = String::new();
    for n in 1..=6000 {
        let body = format!("{n}\n");
        stream.push_str(&format!(
            "commit refs/heads/main\nmark :{n}\ncommitter t <t@example.com> {} +0000\n\
             data 4\nh{:03}\nM 644 inline h.c\ndata {}\n{body}\n",
            1_600_000_000 + n,
            n % 1000,
            body.len()
        ));
    }
    let mut fi = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["fast-import", "--quiet"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    fi.stdin
        .take()
        .unwrap()
        .write_all(stream.as_bytes())
        .unwrap();
    assert!(fi.wait().unwrap().success());
    git(&repo, &["config", "user.email", "t@example.com"], None);
    git(&repo, &["config", "user.name", "test"], None);
    git(&repo, &["config", "commit.gpgsign", "false"], None);
    git(&repo, &["checkout", "-q", "main"], None);
    let base = git(&repo, &["rev-parse", "HEAD"], None);
    let up1 = commit(&repo, "u.c", "1\n", "upstream one", "2030-01-01T00:00:00Z");
    commit(&repo, "u.c", "2\n", "upstream two", "2030-02-01T00:00:00Z");
    git(&repo, &["branch", "upstream"], None);
    git(&repo, &["checkout", "-q", "--detach", &base], None);

    let cat = Catalog::open(&repo, &base, "upstream", None).unwrap();
    let mut app = App::new(cat, "default".into()).unwrap();
    assert_eq!(selected(&app), base);

    // F, untick "on tree", apply.
    key(&mut app, KeyCode::Char('F'));
    let pos = State::ALL.iter().position(|s| *s == State::OnTree).unwrap();
    for _ in 0..pos {
        key(&mut app, KeyCode::Char('j'));
    }
    key(&mut app, KeyCode::Char(' '));
    key(&mut app, KeyCode::Enter);
    // The base is hidden: the cursor lands on its nearest neighbour, the upstream row above it.
    assert_eq!(selected(&app), up1);
    let text = screen(&mut app);
    assert!(text.contains("default [hide tree]"), "{text}");

    // A move at the end of the visible list reads a bounded amount of history, not all of it.
    let before = app.catalog().rows.len();
    key(&mut app, KeyCode::Char('j'));
    let after = app.catalog().rows.len();
    assert!(after - before <= 4 * 500, "read {} rows", after - before);
    assert!(after < 6000);

    // The state picker still opens with the filter active, and f reports where it went.
    key(&mut app, KeyCode::Char('F'));
    assert!(
        screen(&mut app).contains("Show which states"),
        "{}",
        screen(&mut app)
    );
    key(&mut app, KeyCode::Esc);
    key(&mut app, KeyCode::Char('f'));
    assert!(
        app.status_text().contains("frontier"),
        "{}",
        app.status_text()
    );
}

#[test]
fn hidden_cursor_lands_on_the_nearest_actionable_row() {
    let mut fx = fixture();
    let app = &mut fx.app;
    // On the oldest history row; a text filter hides it and leaves only on-tree rows, none of them
    // actionable: the cursor falls back to the nearest visible row.
    key(app, KeyCode::Char('G'));
    assert_eq!(selected(app), fx.old);
    key(app, KeyCode::Char('/'));
    typed(app, "history t");
    assert_ne!(selected(app), fx.old);
    key(app, KeyCode::Char('x'));

    // From the base, hiding the on-tree state lands on the nearest actionable row: the CVE fix that
    // conflicted, just above the already-applied commit.
    key(app, KeyCode::Char('b'));
    key(app, KeyCode::Char('F'));
    let pos = toboggan::catalog::State::ALL
        .iter()
        .position(|s| *s == toboggan::catalog::State::OnTree)
        .unwrap();
    for _ in 0..pos {
        key(app, KeyCode::Char('j'));
    }
    key(app, KeyCode::Char(' '));
    key(app, KeyCode::Enter);
    assert_eq!(selected(app), fx.conflict);
    let text = screen(app);
    assert!(text.contains("[hide tree]"), "{text}");
}

#[test]
fn p_jumps_to_the_newest_processed_upstream_commit() {
    let mut fx = fixture();
    let app = &mut fx.app;
    key(app, KeyCode::Char('p'));
    // Records exist for applied, conflict and revert; the newest of them is the revert. The
    // unswept commit above it is counted.
    assert_eq!(selected(app), fx.revert);
    assert!(
        app.status_text().contains("1 unprocessed above"),
        "{}",
        app.status_text()
    );
}

#[test]
fn v_shows_the_build_log_of_a_broken_commit_from_its_first_error() {
    let mut fx = fixture();
    let repo = fx._tmp.path().join("repo");
    // A record for the revert with a full build log: 40 lines, the error on line 30.
    let logs = fx._tmp.path().join("logs");
    std::fs::create_dir_all(&logs).unwrap();
    let log = logs.join("revert.log");
    let mut text: String = (1..30).map(|n| format!("  CC      obj{n}.o\n")).collect();
    text.push_str("drivers/x.c:7:3: \u{1b}[31merror:\u{1b}[0m 'y' undeclared\n");
    text.extend((31..=40).map(|n| format!("tail line {n}\n")));
    std::fs::write(&log, text).unwrap();
    let mut rec: serde_json::Value =
        serde_json::from_str(&record(&fx.base, &fx.revert, "build_breaks", &[])).unwrap();
    rec["log_path"] = serde_json::Value::String(log.to_string_lossy().into_owned());
    let results = fx._tmp.path().join("results.jsonl");
    std::fs::write(&results, format!("{rec}\n")).unwrap();
    let cat = Catalog::open(&repo, &fx.base, "upstream", Some(&results)).unwrap();
    fx.app = App::new(cat, "t".into()).unwrap();
    let app = &mut fx.app;

    // No log on the base: v only reports.
    key(app, KeyCode::Char('v'));
    assert!(
        app.status_text().contains("no build log"),
        "{}",
        app.status_text()
    );

    key(app, KeyCode::Char('/'));
    typed(app, "Revert");
    assert_eq!(selected(app), fx.revert);
    key(app, KeyCode::Char('v'));
    let text = screen(app);
    assert!(text.contains("build log"), "{text}");
    // Opened a few lines above the error, with the colour codes stripped.
    assert!(text.contains("error: 'y' undeclared"), "{text}");
    assert!(!text.contains("obj1.o"), "{text}");
    // Scrolls to the end of the log, past what the record pane's excerpt holds.
    key(app, KeyCode::Char('G'));
    assert!(screen(app).contains("tail line 40"));
    // v again returns to the patch.
    key(app, KeyCode::Char('v'));
    assert!(screen(app).contains("(v build log)"));
}

#[test]
fn integrate_drops_a_breaker_and_the_list_shows_each_outcome() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"], None);
    git(&repo, &["config", "user.email", "t@example.com"], None);
    git(&repo, &["config", "user.name", "test"], None);
    git(&repo, &["config", "commit.gpgsign", "false"], None);
    let base = commit(&repo, "h.c", "1\n", "base", "2024-01-01T00:00:00Z");
    let first = commit(&repo, "a.c", "a\n", "first fix", "2025-01-01T00:00:00Z");
    let breaker = commit(
        &repo,
        "BREAK",
        "x\n",
        "breaking fix",
        "2025-02-01T00:00:00Z",
    );
    let third = commit(&repo, "c.c", "c\n", "third fix", "2025-03-01T00:00:00Z");
    git(&repo, &["branch", "upstream"], None);
    git(&repo, &["checkout", "-q", "--detach", &base], None);

    let cat = Catalog::open(&repo, &base, "upstream", None).unwrap();
    let mut app = App::new(cat, "t".into()).unwrap();
    app.patch_dir = tmp.path().join("patches");
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    app.build_cmd = Some("test ! -e BREAK".into());
    // Mark the three upstream commits (space moves down after marking).
    key(&mut app, KeyCode::Char('g'));
    for _ in 0..3 {
        key(&mut app, KeyCode::Char(' '));
    }
    key(&mut app, KeyCode::Char('I'));
    app.run_pending();
    let start = std::time::Instant::now();
    while app.tick() {
        assert!(start.elapsed().as_secs() < 60, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        app.status_text().contains("1 dropped"),
        "{} {:?}",
        app.status_text(),
        app.job_output()
    );
    // The integrate page carries the overall bar; its progress lines stay out of the report.
    let text = screen(&mut app);
    assert!(text.contains("overall 3/3 commits settled"), "{text}");
    assert!(!text.contains("[integrate "), "{text}");
    key(&mut app, KeyCode::Esc);
    key(&mut app, KeyCode::Char('U'));

    // The breaker carries the integrate report: `!` in the list, the outcome in the record pane,
    // and its stack build log behind v.
    let text = screen(&mut app);
    assert!(text.contains("stack BREAKS"), "{text}");
    assert!(text.contains("stack ok"), "{text}");
    key(&mut app, KeyCode::Char('/'));
    typed(&mut app, "breaking");
    assert_eq!(selected(&app), breaker);
    let text = screen(&mut app);
    assert!(text.contains("breaks the stack"), "{text}");
    // The breaker itself is not offered as a related commit (it is the selection's original).
    assert!(
        !text
            .lines()
            .any(|l| l.contains("related") && l.contains("breaking fix")),
        "{text}"
    );
    assert!(
        text.lines()
            .any(|l| l.contains(&format!("!{}", &breaker[..12])) || l.contains("! ")),
        "{text}"
    );
    key(&mut app, KeyCode::Char('v'));
    assert!(
        screen(&mut app).contains("build log"),
        "{}",
        screen(&mut app)
    );
    key(&mut app, KeyCode::Char('h'));
    // The integrate report is kept after the job view is gone and reopens with o.
    key(&mut app, KeyCode::Char('o'));
    let text = screen(&mut app);
    assert!(text.contains("┌ report "), "{text}");
    assert!(text.contains("DROP  "), "{text}");
    key(&mut app, KeyCode::Char('o'));
    assert!(!screen(&mut app).contains("┌ report "));
    let _ = (first, third);
}

#[test]
fn sweep_next_n_asks_for_a_count_and_sweeps_that_many() {
    let mut fx = fixture();
    let app = &mut fx.app;
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    app.build_cmd = Some("true".into());
    key(app, KeyCode::Char('S'));
    let text = screen(app);
    assert!(text.contains("next 10 unprocessed"), "{text}");
    assert!(text.contains("next N unprocessed"), "{text}");
    // Eighth entry: next N.
    for _ in 0..7 {
        key(app, KeyCode::Char('j'));
    }
    key(app, KeyCode::Enter);
    assert!(screen(app).contains("sweep the next"));
    typed(app, "1");
    assert!(app.job_running(), "{}", app.status_text());
    assert!(
        app.status_text().contains("sweeping 1 commit"),
        "{}",
        app.status_text()
    );
    let start = std::time::Instant::now();
    while app.tick() {
        assert!(start.elapsed().as_secs() < 60, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let results = std::fs::read_to_string(fx._tmp.path().join("results.jsonl")).unwrap();
    assert!(results.contains(&fx.unswept), "{results}");
}

#[test]
fn bottom_bar_wraps_to_two_rows_and_help_lists_every_key() {
    let mut fx = fixture();
    let app = &mut fx.app;
    let text = screen(app);
    let lines: Vec<&str> = text.lines().collect();
    let n = lines.len();
    // The last two rows of the 30-row screen carry key hints; the overflow points at the help.
    assert!(lines[n - 2].contains("j/k move"), "{text}");
    assert!(lines[n - 1].contains("? all keys"), "{text}");
    key(app, KeyCode::Char('?'));
    let text = screen(app);
    assert!(text.contains("List keys"), "{text}");
    assert!(
        text.contains("the last integrate or sweep report"),
        "{text}"
    );
    assert!(text.contains("unprocessed"), "{text}");
}

#[test]
fn config_changed_rebuilds_the_baseline_and_regenerates_the_compiled_set() {
    let mut fx = fixture();
    let app = &mut fx.app;
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    // A stale compiled set and build output from the old configuration.
    let compiled = fx._tmp.path().join("compiled.txt");
    std::fs::write(&compiled, "old.c\n").unwrap();
    let stale = fx._tmp.path().join("out").join("stale.o");
    std::fs::create_dir_all(stale.parent().unwrap()).unwrap();
    std::fs::write(&stale, "x").unwrap();
    app.compiled_set = Some(compiled.clone());
    app.build_cmd = Some(
        "mkdir -p \"$BKT_RUNDIR/out\" && \
         printf 'source_u.o := %s/u.c\\n' \"$BKT_WORKTREE\" > \"$BKT_RUNDIR/out/.u.o.cmd\""
            .into(),
    );
    key(app, KeyCode::Char('S'));
    assert!(screen(app).contains("config changed"));
    for _ in 0..8 {
        key(app, KeyCode::Char('j'));
    }
    key(app, KeyCode::Enter);
    assert!(app.job_running(), "{}", app.status_text());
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
    // The old output is gone, the baseline ran, and the set comes from the new build.
    assert!(!stale.exists());
    assert_eq!(std::fs::read_to_string(&compiled).unwrap(), "u.c\n");
    assert!(app.catalog().has_compiled());
}

#[test]
fn the_skipped_bar_sits_on_the_list_border_and_the_columns_align() {
    let mut fx = fixture();
    let app = &mut fx.app;
    key(app, KeyCode::Char('b'));
    key(app, KeyCode::Char('f'));
    let text = screen(app);
    let rows: Vec<&str> = text.lines().collect();
    // The status row of the bottom bar (key hints below it), and above it the row where both
    // boxes end, with the skipped bar over the list's.
    let at = rows
        .iter()
        .position(|r| r.contains("frontier:"))
        .expect("status row");
    assert!(rows[at + 1].contains("move"), "{text}");
    let border = rows[at - 1];
    assert!(border.contains("left behind"), "{text}");
    assert!(border.starts_with('└') && border.ends_with('┘'), "{text}");
    assert!(border.matches('└').count() == 2, "{text}");
}

#[test]
fn rows_on_screen_are_settled_before_the_cursor_reaches_them() {
    let fx = fixture();
    let repo = fx._tmp.path().join("repo");
    let mut cat = Catalog::open(&repo, &fx.base, "upstream", None).unwrap();
    cat.set_compiled(["h.c".to_string()].into_iter().collect());
    let mut app = App::new(cat, "t".into()).unwrap();
    // One draw, no cursor movement: every row on screen already has its relevance, so its state
    // does not change when the cursor later passes over it.
    screen(&mut app);
    let cat = app.catalog();
    assert!(cat.rows.iter().all(|r| r.relevant.is_some()));
    let i = cat.rows.iter().position(|r| r.sha == fx.unswept).unwrap();
    assert_eq!(cat.rows[i].relevant, Some(false));
}

#[test]
fn up_and_down_recall_earlier_text_filters() {
    let mut fx = fixture();
    let app = &mut fx.app;
    key(app, KeyCode::Char('/'));
    typed(app, "revert");
    key(app, KeyCode::Char('/'));
    for _ in 0.."revert".len() {
        key(app, KeyCode::Backspace);
    }
    typed(app, "cve");
    assert_eq!(selected(app), fx.conflict);

    // A new filter line: Up shows the newest entry, Up again the one before, Down returns to the
    // newer one and past it to the line as typed.
    key(app, KeyCode::Char('x'));
    key(app, KeyCode::Char('/'));
    key(app, KeyCode::Char('z'));
    key(app, KeyCode::Up);
    assert!(screen(app).contains("/cve_"));
    key(app, KeyCode::Up);
    assert!(screen(app).contains("/revert_"));
    key(app, KeyCode::Down);
    assert!(screen(app).contains("/cve_"));
    key(app, KeyCode::Down);
    assert!(screen(app).contains("/z_"));
    key(app, KeyCode::Up);
    key(app, KeyCode::Up);
    key(app, KeyCode::Enter);
    assert_eq!(selected(app), fx.revert);

    // The history is kept in the repository for the next session.
    let repo = fx._tmp.path().join("repo");
    let saved =
        std::fs::read_to_string(repo.join(".git/benos-kernel-tool/search-history")).unwrap();
    assert_eq!(saved, "cve\nrevert\n");
}

#[test]
fn the_cve_sweep_builds_only_unswept_cve_fixes() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"], None);
    git(&repo, &["config", "user.email", "t@example.com"], None);
    git(&repo, &["config", "user.name", "test"], None);
    git(&repo, &["config", "commit.gpgsign", "false"], None);
    let intro = commit(&repo, "a.c", "1\n", "a: hole", "2024-01-01T00:00:00Z");
    let base = commit(&repo, "h.c", "1\n", "base", "2024-02-01T00:00:00Z");
    let fix = commit(&repo, "a.c", "2\n", "a: fix hole", "2025-01-01T00:00:00Z");
    let plain = commit(&repo, "p.c", "1\n", "plain", "2025-02-01T00:00:00Z");
    git(&repo, &["branch", "upstream"], None);
    git(&repo, &["checkout", "-q", "--detach", &base], None);
    let vulns = tmp.path().join("vulns/cve/published/2025");
    std::fs::create_dir_all(&vulns).unwrap();
    std::fs::write(
        vulns.join("CVE-2025-0011.dyad"),
        format!("5.10:{intro}:5.10.1:{fix}\n"),
    )
    .unwrap();

    let results = tmp.path().join("results.jsonl");
    let mut cat = Catalog::open(&repo, &base, "upstream", Some(&results)).unwrap();
    cat.set_cve_index(toboggan::annotate::CveIndex::build(&tmp.path().join("vulns")).unwrap())
        .unwrap();
    let mut app = App::new(cat, "t".into()).unwrap();
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    app.build_cmd = Some("true".into());
    key(&mut app, KeyCode::Char('S'));
    // First entry, highlighted on opening: the CVE fixes.
    key(&mut app, KeyCode::Enter);
    assert!(app.job_running(), "{}", app.status_text());
    let start = std::time::Instant::now();
    while app.tick() {
        assert!(start.elapsed().as_secs() < 60, "{:?}", app.job_output());
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let run = repo.join(".git/benos-kernel-tool/runs");
    let found: Vec<String> = std::fs::read_dir(&run)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|d| std::fs::read_to_string(d.path().join("results.jsonl")).ok())
        .chain(std::fs::read_to_string(&results).ok())
        .collect();
    let all = found.join("");
    assert!(all.contains(&fix), "{all} {:?}", app.job_output());
    assert!(!all.contains(&plain), "{all}");
}

#[test]
fn survey_marks_the_high_water_row_and_m_moves_it() {
    let mut fx = fixture();
    let app = &mut fx.app;
    // The fixture's oldest upstream commit is recorded already applied: the derived mark.
    app.pump();
    let start = std::time::Instant::now();
    while app.background_busy() {
        assert!(start.elapsed().as_secs() < 30);
        std::thread::sleep(std::time::Duration::from_millis(20));
        app.pump();
    }
    assert!(
        app.status_text().contains("survey:"),
        "{}",
        app.status_text()
    );
    let text = screen(app);
    assert_eq!(text.matches('◆').count(), 1, "{text}");

    // m on the newest upstream commit sets the mark there by hand; m again on it goes back to
    // the derived mark.
    key(app, KeyCode::Char('g'));
    key(app, KeyCode::Char('m'));
    assert!(
        app.status_text().contains("set by hand"),
        "{}",
        app.status_text()
    );
    assert_eq!(app.catalog().high_water(), Some(0));
    let text = screen(app);
    assert!(text.contains("high-water mark, set by hand"), "{text}");
    key(app, KeyCode::Char('m'));
    assert!(
        app.status_text().contains("derived again"),
        "{}",
        app.status_text()
    );

    // The sweep picker lists the backlog entry.
    app.build_cmd = Some("true".into());
    key(app, KeyCode::Char('S'));
    let text = screen(app);
    assert!(text.contains("backlog: passed over"), "{text}");
}

#[test]
fn corner_shows_disk_and_i_offers_secured_cve_commits() {
    let mut fx = fixture();
    let app = &mut fx.app;
    let text = screen(app);
    assert!(text.contains("disk ") && text.contains(" free"), "{text}");
    let top = text.lines().next().unwrap();
    assert!(top.trim_end().ends_with(" free ─┐"), "{top}");
    assert!(!top.contains("daemon"), "{top}");

    // A secure state for this base with the unswept commit secured.
    let repo = fx._tmp.path().join("repo");
    let base = app.catalog().base.clone();
    let state = toboggan::secure::Progress {
        base: base.clone(),
        tip: base.clone(),
        builds_stopped: false,
        outcomes: vec![toboggan::secure::Outcome {
            item: toboggan::secure::Item {
                sha: fx.unswept.clone(),
                subject: "not swept yet".into(),
                way: toboggan::secure::Way::Pick,
                band: toboggan::secure::Band::Above,
                cves: vec!["CVE-2025-0200".into()],
            },
            verdict: toboggan::secure::Verdict::Secured,
            files: Vec::new(),
            excerpt: String::new(),
        }],
    };
    let path = toboggan::secure::state_path(&repo, &base).unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, serde_json::to_string(&state).unwrap()).unwrap();
    std::fs::write(
        path.parent().unwrap().join("report.txt"),
        "secure: base x  1 of 1 CVEs secured\n",
    )
    .unwrap();
    assert!(screen(app).contains("secure"), "{}", screen(app));

    // w opens the report.
    key(app, KeyCode::Char('w'));
    assert!(screen(app).contains("1 of 1 CVEs secured"));
    key(app, KeyCode::Char('w'));

    // I with another commit marked offers the secured one; Esc cancels without integrating.
    app.build_cmd = Some("true".into());
    key(app, KeyCode::Char('/'));
    typed(app, "revert");
    key(app, KeyCode::Char(' '));
    key(app, KeyCode::Char('I'));
    assert!(
        app.status_text()
            .contains("1 CVE commit(s) the secure worker verified"),
        "{}",
        app.status_text()
    );
    key(app, KeyCode::Esc);
    assert!(app.status_text().contains("cancelled"));
}

#[test]
fn first_run_screen_shows_once_and_is_remembered() {
    let mut fx = fixture();
    fx.app.maybe_welcome();
    assert!(screen(&mut fx.app).contains("first scan needed"));
    // Keys go to the screen: j moves, Enter on "Later" closes it.
    key(&mut fx.app, KeyCode::Char('j'));
    key(&mut fx.app, KeyCode::Char('j'));
    key(&mut fx.app, KeyCode::Enter);
    assert!(!screen(&mut fx.app).contains("first scan needed"));
    fx.app.maybe_welcome();
    assert!(!screen(&mut fx.app).contains("first scan needed"));
}

#[test]
fn settings_lines_are_replaced_or_appended() {
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("t/config.env");
    toboggan::config::set_in(&f, "BKT_BG_CORES", "4").unwrap();
    std::fs::write(&f, "# c\nexport BKT_BG_CORES=2\nBKT_REPO=/k\n").unwrap();
    toboggan::config::set_in(&f, "BKT_BG_CORES", "6").unwrap();
    toboggan::config::set_in(&f, "BKT_DETACH", "plain").unwrap();
    assert_eq!(
        std::fs::read_to_string(&f).unwrap(),
        "# c\nBKT_BG_CORES=6\nBKT_REPO=/k\nBKT_DETACH=plain\n"
    );
}

#[test]
fn leaving_a_filter_keeps_the_selected_row_in_view_with_rows_around_it() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"], None);
    git(&repo, &["config", "user.email", "t@example.com"], None);
    git(&repo, &["config", "user.name", "test"], None);
    git(&repo, &["config", "commit.gpgsign", "false"], None);
    let base = commit(&repo, "h.c", "0\n", "history", "2024-01-01T00:00:00Z");
    let mut shas = Vec::new();
    for i in 0..120 {
        let msg = if i % 10 == 5 {
            format!("fix {i}\n\nFixes: CVE-2025-{:04}", i)
        } else {
            format!("change {i}")
        };
        shas.push(commit(
            &repo,
            &format!("f{i}.c"),
            "x\n",
            &msg,
            &format!("2025-01-01T00:{:02}:{:02}Z", i / 60, i % 60),
        ));
    }
    git(&repo, &["branch", "upstream"], None);
    git(&repo, &["checkout", "-q", "--detach", &base], None);
    let vulns = tmp.path().join("vulns/cve/published/2025");
    std::fs::create_dir_all(&vulns).unwrap();
    for i in (5..120).step_by(10) {
        std::fs::write(
            vulns.join(format!("CVE-2025-{i:04}.dyad")),
            format!("5.10:{}:5.10.1:{}\n", "1".repeat(40), shas[i]),
        )
        .unwrap();
    }
    let mut cat = Catalog::open(&repo, &base, "upstream", None).unwrap();
    cat.set_cve_index(toboggan::annotate::CveIndex::build(&tmp.path().join("vulns")).unwrap())
        .unwrap();
    let mut app = App::new(cat, "t".into()).unwrap();
    screen(&mut app);
    // Up into the middle of the upstream rows, onto a CVE fix.
    let target = shas[55].clone();
    while selected(&app) != target {
        key(&mut app, KeyCode::Char('k'));
    }
    key(&mut app, KeyCode::Char('c'));
    screen(&mut app);
    assert_eq!(selected(&app), target);
    key(&mut app, KeyCode::Char('c'));
    let text = screen(&mut app);
    assert_eq!(selected(&app), target);
    // Rows on both sides of it are drawn: its neighbours in the unfiltered list.
    assert!(text.contains(&shas[50][..10]), "{text}");
    assert!(text.contains(&shas[60][..10]), "{text}");
}

#[test]
fn a_filter_that_shows_nothing_returns_to_the_row_selected_before() {
    let mut fx = fixture();
    let app = &mut fx.app;
    key(app, KeyCode::Char('k'));
    key(app, KeyCode::Char('k'));
    app.ensure_view();
    let before = selected(app);
    assert!(!before.is_empty());
    typed(app, "/no such commit anywhere");
    // The filter dialog: "/" opened it and Enter submitted the text.
    assert_eq!(selected(app), "");
    key(app, KeyCode::Char('x'));
    assert_eq!(selected(app), before);
}

#[test]
fn short_status_names_the_current_task() {
    use toboggan::browse::short_status;
    assert_eq!(
        short_status("first scan: baseline build + compiled set, then backlog of 7147"),
        "baseline build"
    );
    assert_eq!(
        short_status("first scan: backlog 12/7147"),
        "backlog 12/7147"
    );
    assert_eq!(
        short_status("3/40 CVEs secured; batch 2/9 (25 commits, below)"),
        "CVE batch 2/9"
    );
    assert_eq!(
        short_status("40/40 CVEs secured; idle, watching ref"),
        "idle"
    );
    assert_eq!(short_status("surveying (no builds)"), "surveying");
    assert!(short_status("first scan failed: x").starts_with("error"));
}

#[test]
fn start_filter_opens_on_the_compiled_view() {
    let mut fx = fixture();
    let repo = fx._tmp.path().join("repo");
    let mut cat = Catalog::open(&repo, &fx.base, "upstream", None).unwrap();
    cat.set_compiled(["h.c".to_string()].into_iter().collect());
    fx.app = App::new(cat, "t".into()).unwrap();
    let app = &mut fx.app;
    app.start_compiled_filter();
    assert!(screen(app).contains("compiled]"), "{}", screen(app));
    // R turns it off like any other filter.
    key(app, KeyCode::Char('R'));
    assert!(!screen(app).contains("compiled]"));

    // Without a compiled set the list opens unfiltered.
    let mut fx = fixture();
    fx.app.start_compiled_filter();
    assert!(!screen(&mut fx.app).contains("compiled]"));
}

#[test]
fn after_an_integrate_the_marks_change_and_integrate_runs_again_without_esc() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"], None);
    git(&repo, &["config", "user.email", "t@example.com"], None);
    git(&repo, &["config", "user.name", "test"], None);
    git(&repo, &["config", "commit.gpgsign", "false"], None);
    let base = commit(&repo, "h.c", "1\n", "base", "2024-01-01T00:00:00Z");
    let c1 = commit(&repo, "a.c", "1\n", "first", "2025-01-01T00:00:00Z");
    let c2 = commit(&repo, "BREAK", "1\n", "breaks", "2025-02-01T00:00:00Z");
    let c3 = commit(&repo, "c.c", "1\n", "third", "2025-03-01T00:00:00Z");
    git(&repo, &["branch", "upstream"], None);
    git(&repo, &["checkout", "-q", "-B", "main", &base], None);
    let cat = Catalog::open(&repo, &base, "upstream", None).unwrap();
    let mut app = App::new(cat, "t".into()).unwrap();
    let app = &mut app;
    app.patch_dir = tmp.path().join("patches");
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    app.build_cmd = Some("test ! -e BREAK".into());
    let idx = |app: &App, sha: &str| {
        app.catalog()
            .rows
            .iter()
            .position(|r| r.sha == sha)
            .unwrap()
    };
    let wait = |app: &mut App| {
        let start = std::time::Instant::now();
        while app.tick() {
            assert!(start.elapsed().as_secs() < 60);
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    };
    for c in [&c1, &c2, &c3] {
        let i = idx(app, c);
        app.select_catalog_index(i);
        key(app, KeyCode::Char(' '));
    }
    assert_eq!(app.marks().len(), 3);
    key(app, KeyCode::Char('I'));
    app.run_pending();
    wait(app);
    assert!(
        app.status_text().contains("1 dropped"),
        "{}",
        app.status_text()
    );
    // The finished view is still open (no Esc): list keys must reach the list.
    let i = idx(app, &c2);
    app.select_catalog_index(i);
    key(app, KeyCode::Char(' '));
    assert_eq!(
        app.marks().len(),
        2,
        "Space unmarks while the finished view is open"
    );
    std::thread::sleep(std::time::Duration::from_millis(1100));
    key(app, KeyCode::Char('I'));
    app.run_pending();
    assert!(app.job_running(), "{}", app.status_text());
    wait(app);
    // The second run replays the first result (the breaker is not met again: its branch was
    // retired) and builds.
    let st = app.status_text();
    assert!(
        st.contains("OK: 2 commit(s)") && !st.contains("dropped"),
        "{st}"
    );
}

#[test]
fn integrate_records_what_the_base_already_has_and_what_conflicts_with_it() {
    use toboggan::catalog::State;
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"], None);
    git(&repo, &["config", "user.email", "t@example.com"], None);
    git(&repo, &["config", "user.name", "test"], None);
    git(&repo, &["config", "commit.gpgsign", "false"], None);
    let root = commit(&repo, "k.h", "1\n", "root", "2024-01-01T00:00:00Z");
    // Upstream: c1 adds a.c; c2 changes k.h.
    let c1 = commit(&repo, "a.c", "1\n", "fix a", "2025-01-01T00:00:00Z");
    let c2 = commit(&repo, "k.h", "2\n", "fix k", "2025-02-01T00:00:00Z");
    git(&repo, &["branch", "upstream"], None);
    // The base carries c1's change under another sha and message, and its own change to k.h.
    git(&repo, &["checkout", "-q", "-B", "main", &root], None);
    commit(
        &repo,
        "a.c",
        "1\n",
        "vendor: same change",
        "2024-06-01T00:00:00Z",
    );
    let base = commit(
        &repo,
        "k.h",
        "vendor\n",
        "vendor: k",
        "2024-07-01T00:00:00Z",
    );
    let cat = Catalog::open(&repo, &base, "upstream", None).unwrap();
    let mut app = App::new(cat, "t".into()).unwrap();
    let app = &mut app;
    app.patch_dir = tmp.path().join("patches");
    app.exe = env!("CARGO_BIN_EXE_toboggan").into();
    app.build_cmd = Some("true".into());
    let idx = |app: &App, sha: &str| {
        app.catalog()
            .rows
            .iter()
            .position(|r| r.sha == sha)
            .unwrap()
    };
    for c in [&c1, &c2] {
        let i = idx(app, c);
        app.select_catalog_index(i);
        key(app, KeyCode::Char(' '));
    }
    key(app, KeyCode::Char('I'));
    app.run_pending();
    assert!(!app.job_running());
    let msg = app.status_text();
    assert!(
        msg.contains("conflicts with the base") && msg.contains("k.h"),
        "{msg}"
    );
    // c1 is now on tree and unmarked; c2 is a recorded conflict and stays marked.
    let i1 = idx(app, &c1);
    let i2 = idx(app, &c2);
    assert_eq!(app.catalog().state(i1), State::OnTree);
    assert_eq!(app.catalog().state(i2), State::Conflict);
    assert_eq!(app.marks().len(), 1);
}

#[test]
fn secure_report_lists_its_commits_and_shows_their_marks() {
    use toboggan::git::Direction;
    use toboggan::secure::{Report, ReportEntry};
    let mut fx = fixture();
    let app = &mut fx.app;
    let report = Report {
        header: "secure: test".into(),
        sections: vec![(
            "NOT TRIED YET".into(),
            vec![ReportEntry {
                cve: "CVE-2025-0001".into(),
                sha: fx.conflict.clone(),
                way: Direction::Pick,
                subject: "fix".into(),
                why: None,
            }],
        )],
    };
    let dir = toboggan::secure::dir(&app.catalog().repo).unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("report.json"),
        serde_json::to_string(&report).unwrap(),
    )
    .unwrap();

    key(app, KeyCode::Char('w'));
    assert_eq!(
        selected(app),
        fx.conflict,
        "the list holds the report's commit"
    );
    let text = screen(app);
    assert!(text.contains("1/1"), "{text}");
    assert!(text.contains("marked 0 of 1"), "{text}");
    key(app, KeyCode::Char(' '));
    assert_eq!(app.marks().get(&fx.conflict), Some(&Direction::Pick));
    let text = screen(app);
    assert!(
        text.contains("marked 1 of 1") && text.contains("[+]"),
        "{text}"
    );

    // w closes the report and lifts its filter; the mark stays.
    key(app, KeyCode::Char('w'));
    assert!(!screen(app).contains("marked 1 of 1"));
    assert!(app.catalog().rows.len() > 1);
    assert_eq!(app.marks().len(), 1);
}

/// The foreground colour of the first cell of the first occurrence of `text` on screen.
fn colour_of(app: &mut App, text: &str) -> Option<ratatui::style::Color> {
    let mut term = Terminal::new(TestBackend::new(200, 30)).unwrap();
    term.draw(|f| app.render(f)).unwrap();
    let buf = term.backend().buffer().clone();
    for y in 0..buf.area.height {
        let row: String = (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect();
        if let Some(byte) = row.find(text) {
            let x = row[..byte].chars().count() as u16;
            return Some(buf[(x, y)].fg);
        }
    }
    None
}

#[test]
fn key_hints_are_white_unless_unavailable() {
    use ratatui::style::Color;
    let mut fx = fixture();
    let app = &mut fx.app;
    // Always available: white. Nothing marked: P, E, U grey. No build command: S grey.
    assert_eq!(colour_of(app, " b base "), Some(Color::White));
    assert_eq!(colour_of(app, " P patches "), Some(Color::DarkGray));
    assert_eq!(colour_of(app, " S sweep "), Some(Color::DarkGray));
    // A mark makes the export keys available.
    key(app, KeyCode::Char('k'));
    key(app, KeyCode::Char('k'));
    key(app, KeyCode::Char(' '));
    assert!(!app.marks().is_empty());
    assert_eq!(colour_of(app, " P patches "), Some(Color::White));
    // A build command makes the sweep available.
    app.build_cmd = Some("true".into());
    assert_eq!(colour_of(app, " S sweep "), Some(Color::White));
}
