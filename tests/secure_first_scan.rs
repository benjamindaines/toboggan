// The secure worker's first scan: the backlog below the high-water mark is swept into the base's
// run (`runs/base-<sha12>`), where the browser reads it, before the CVE batches.

use std::path::Path;
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {:?}", args);
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn write_commit(dir: &Path, file: &str, body: &str, msg: &str) -> String {
    std::fs::write(dir.join(file), body).unwrap();
    git(dir, &["add", file]);
    git(dir, &["commit", "-q", "-m", msg]);
    git(dir, &["rev-parse", "HEAD"])
}

#[test]
fn the_first_scan_sweeps_the_backlog_into_the_base_run() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    let root = write_commit(&repo, "r.c", "root\n", "root");
    git(&repo, &["checkout", "-q", "-b", "upstream"]);
    let passed_over = write_commit(&repo, "s.c", "s\n", "s: passed over");
    let carried = write_commit(&repo, "c.c", "c\n", "c: carried");
    let newer = write_commit(&repo, "n.c", "n\n", "n: newer than the mark");
    git(&repo, &["checkout", "-q", "main"]);
    write_commit(&repo, "t.c", "t\n", "tree own");
    git(&repo, &["cherry-pick", &carried]);
    let base = git(&repo, &["rev-parse", "HEAD"]);
    let _ = root;
    let vulns = tmp.path().join("vulns/cve/published/2025");
    std::fs::create_dir_all(&vulns).unwrap();
    // One record, so the index is not empty; it names commits outside this history.
    std::fs::write(
        vulns.join("CVE-2025-0500.dyad"),
        format!("5.10:{}:5.10.1:{}\n", "1".repeat(40), "2".repeat(40)),
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_toboggan"))
        .args(["secure", "--repo"])
        .arg(&repo)
        .args(["--base", "main", "--upstream", "upstream", "--vulns-dir"])
        .arg(tmp.path().join("vulns"))
        .args(["--build-cmd", "true", "--once", "--vulns-pull", "0"])
        .output()
        .unwrap();
    let log =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{log}");

    let results = repo
        .join(".git/benos-kernel-tool/runs")
        .join(format!("base-{}", &base[..12]))
        .join("results.jsonl");
    let text = std::fs::read_to_string(&results).unwrap_or_else(|_| panic!("{log}"));
    assert!(text.contains(&passed_over), "{text}\n{log}");
    // Checked, not built: builds happen in batches.
    assert!(text.contains("\"status\":\"applies\""), "{text}");
    assert!(!text.contains("\"status\":\"builds\""), "{text}");
    // Above the mark is not part of the first scan.
    assert!(!text.contains(&newer), "{text}");
    assert!(log.contains("first scan"), "{log}");
}

#[test]
fn the_first_scan_stops_once_the_candidate_pool_is_full() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    write_commit(&repo, "r.c", "root\n", "root");
    git(&repo, &["checkout", "-q", "-b", "upstream"]);
    write_commit(&repo, "a.c", "a\n", "a: passed over");
    write_commit(&repo, "b.c", "b\n", "b: passed over");
    let carried = write_commit(&repo, "c.c", "c\n", "c: carried");
    git(&repo, &["checkout", "-q", "main"]);
    git(&repo, &["cherry-pick", &carried]);
    let base = git(&repo, &["rev-parse", "HEAD"]);
    let vulns = tmp.path().join("vulns/cve/published/2025");
    std::fs::create_dir_all(&vulns).unwrap();
    std::fs::write(
        vulns.join("CVE-2025-0500.dyad"),
        format!("5.10:{}:5.10.1:{}\n", "1".repeat(40), "2".repeat(40)),
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_toboggan"))
        .env("BKT_CANDIDATES", "1")
        .args(["secure", "--repo"])
        .arg(&repo)
        .args(["--base", "main", "--upstream", "upstream", "--vulns-dir"])
        .arg(tmp.path().join("vulns"))
        .args(["--build-cmd", "true", "--once", "--vulns-pull", "0"])
        .output()
        .unwrap();
    let log =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{log}");
    let results = repo
        .join(".git/benos-kernel-tool/runs")
        .join(format!("base-{}", &base[..12]))
        .join("results.jsonl");
    let text = std::fs::read_to_string(&results).unwrap_or_else(|_| panic!("{log}"));
    assert_eq!(
        text.matches("\"status\":\"applies\"").count(),
        1,
        "{text}\n{log}"
    );
    assert!(log.contains("[pool] 1 build candidates"), "{log}");
}
