// Catalog over a synthetic repository: upstream rows joined with results, the history stream below the
// base, the frontier, the notable skipped commits, the filters, and the date jump.

use std::path::Path;
use std::process::Command;

use toboggan::catalog::{parse_date, Catalog, Filter, Side, StatusFilter};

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

/// Record line for the results file, with the fields the catalog reads.
fn record(base: &str, sha: &str, status: &str, cve_fixes: &[&str]) -> String {
    serde_json::json!({
        "base": base, "candidate": sha, "short": &sha[..12], "subject": "", "status": status,
        "changed_paths": [], "conflict_files": [], "build_code": null, "duration_secs": 0,
        "error_excerpt": "", "log_path": null, "upstream_shas": [], "cve_fixes": cve_fixes,
        "cve_introduces": [], "fixes": false, "cc_stable": false
    })
    .to_string()
}

#[test]
fn catalog_joins_streams_and_filters() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();
    git(repo, &["init", "-q", "-b", "main"], None);
    git(repo, &["config", "user.email", "t@example.com"], None);
    git(repo, &["config", "user.name", "test"], None);
    git(repo, &["config", "commit.gpgsign", "false"], None);

    // History: three commits, the last of which is the base.
    commit(repo, "h.c", "1\n", "history one", "2024-01-01T00:00:00Z");
    commit(repo, "h.c", "2\n", "history two", "2024-02-01T00:00:00Z");
    let base = commit(repo, "h.c", "3\n", "history three", "2024-03-01T00:00:00Z");
    // Upstream: four commits past the base, oldest first.
    let applied = commit(repo, "u.c", "1\n", "already there", "2025-01-01T00:00:00Z");
    let conflict = commit(repo, "u.c", "2\n", "fix: cve fix", "2025-02-01T00:00:00Z");
    let revert = commit(
        repo,
        "u.c",
        "3\n",
        "Revert \"something\"",
        "2025-03-01T00:00:00Z",
    );
    let unswept = commit(repo, "u.c", "4\n", "not swept yet", "2025-04-01T00:00:00Z");
    git(repo, &["branch", "upstream"], None);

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

    let mut cat = Catalog::open(repo, &base, "upstream", Some(&results)).unwrap();
    // Upstream rows newest first, joined with their records.
    assert_eq!(cat.base_index, 4);
    let shas: Vec<&str> = cat.rows.iter().map(|r| r.sha.as_str()).collect();
    assert_eq!(
        shas,
        vec![&unswept[..], &revert[..], &conflict[..], &applied[..]]
    );
    assert!(cat.rows[0].record.is_none());
    assert!(cat.rows.iter().all(|r| r.side == Side::Upstream));

    // History streams in on request, in chunks, and ends.
    assert_eq!(cat.load_history(2).unwrap(), 2);
    assert_eq!(cat.rows[4].sha, base);
    assert_eq!(cat.load_history(10).unwrap(), 1);
    assert!(cat.history_done());
    assert_eq!(cat.load_history(10).unwrap(), 0);
    assert_eq!(cat.rows.len(), 7);

    // The frontier is where the sweep left off: the oldest upstream commit with no verdict.
    assert_eq!(cat.frontier(), Some(0));
    // Notable skipped commits below it: the blocked CVE fix and the blocked revert.
    assert_eq!(cat.skipped_notable(), vec![1, 2]);

    let f = Filter {
        status: StatusFilter::Actionable,
        ..Filter::default()
    };
    assert_eq!(cat.visible(&f), vec![1, 2]);
    // A commit the tree carries is no pick, whatever its verdict: the actionable filter drops it.
    cat.rows[2].in_tree = Some(true);
    assert_eq!(cat.visible(&f), vec![1]);
    cat.rows[2].in_tree = None;
    // `only` keeps the named commits (the secure report's).
    let f = Filter {
        only: Some([conflict.clone()].into_iter().collect()),
        ..Filter::default()
    };
    assert_eq!(cat.visible(&f), vec![2]);
    let f = Filter {
        cve_only: true,
        ..Filter::default()
    };
    assert_eq!(cat.visible(&f), vec![2]);
    let f = Filter {
        hide_settled: true,
        text: Some("REVERT".into()),
        ..Filter::default()
    };
    assert_eq!(cat.visible(&f), vec![1]);
    let f = Filter {
        since: parse_date("2025-02-01"),
        until: parse_date("2025-04-01"),
        ..Filter::default()
    };
    assert_eq!(cat.visible(&f), vec![1, 2]);

    // Date jump: the oldest row dated on or after the day.
    assert_eq!(
        cat.index_at(parse_date("2025-02-15").unwrap()).unwrap(),
        Some(1)
    );
    assert_eq!(
        cat.index_at(parse_date("2024-02-01").unwrap()).unwrap(),
        Some(5)
    );
    assert_eq!(
        cat.index_at(parse_date("2030-01-01").unwrap()).unwrap(),
        None
    );
}

#[test]
fn list_prints_the_window_and_skipped_bar() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();
    git(repo, &["init", "-q", "-b", "main"], None);
    git(repo, &["config", "user.email", "t@example.com"], None);
    git(repo, &["config", "user.name", "test"], None);
    git(repo, &["config", "commit.gpgsign", "false"], None);
    let base = commit(repo, "a.c", "1\n", "base", "2024-01-01T00:00:00Z");
    let fix = commit(repo, "a.c", "2\n", "a fix", "2025-01-01T00:00:00Z");
    git(repo, &["branch", "up"], None);
    let results = tmp.path().join("r.jsonl");
    std::fs::write(
        &results,
        record(&base, &fix, "conflict", &["CVE-2025-9"]) + "\n",
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_toboggan"))
        .args([
            "list",
            "--repo",
            repo.to_str().unwrap(),
            "--base",
            &base,
            "--upstream",
            "up",
        ])
        .arg(&results)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("──── base"), "{text}");
    assert!(text.contains("CVE-FIX"), "{text}");
    assert!(text.contains("skipped: 1 CVE fix(es)"), "{text}");
    assert!(text.contains(" tree "), "{text}");
}

/// History below the base with a non-UTF-8 subject (a Latin-1 commit recorded without an encoding
/// header) streams in with the bad bytes replaced; the read does not fail.
#[test]
fn history_with_non_utf8_subject_loads() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();
    git(repo, &["init", "-q", "-b", "main"], None);
    git(repo, &["config", "user.email", "t@example.com"], None);
    git(repo, &["config", "user.name", "test"], None);
    git(repo, &["config", "commit.gpgsign", "false"], None);

    let first = commit(repo, "h.c", "1\n", "history one", "2024-01-01T00:00:00Z");
    // `git commit` re-encodes a non-UTF-8 message, so the commit object is written by hand:
    // "caf\xe9" is Latin-1 e-acute, invalid as UTF-8, with no encoding header.
    let tree = git(repo, &["rev-parse", "HEAD^{tree}"], None);
    let mut obj = format!(
        "tree {tree}\nparent {first}\nauthor t <t@example.com> 1706745600 +0000\n\
         committer t <t@example.com> 1706745600 +0000\n\n"
    )
    .into_bytes();
    obj.extend_from_slice(b"caf\xe9 subject\n");
    let raw = repo.join("raw-commit");
    std::fs::write(&raw, &obj).unwrap();
    let latin1 = git(
        repo,
        &["hash-object", "-t", "commit", "-w", raw.to_str().unwrap()],
        None,
    );
    git(repo, &["reset", "-q", "--hard", &latin1], None);
    let base = commit(repo, "h.c", "3\n", "history three", "2024-03-01T00:00:00Z");
    git(repo, &["branch", "upstream"], None);

    let mut cat = Catalog::open(repo, &base, "upstream", None).unwrap();
    assert_eq!(cat.load_history(10).unwrap(), 3);
    assert!(cat.history_done());
    let subjects: Vec<&str> = cat.rows.iter().map(|r| r.subject.as_str()).collect();
    assert!(
        subjects.contains(&"caf\u{fffd} subject"),
        "subjects: {subjects:?}"
    );
}
