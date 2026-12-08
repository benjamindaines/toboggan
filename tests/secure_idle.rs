// An idle secure worker pulls the vulns repository and stacks the fixes of CVE records that arrive
// after its pass finished. Run as a child process, since the interrupt flag is process-wide.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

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

fn init(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q", "-b", "main"]);
    git(dir, &["config", "user.email", "t@example.com"]);
    git(dir, &["config", "user.name", "test"]);
    git(dir, &["config", "commit.gpgsign", "false"]);
}

fn write_commit(dir: &Path, file: &str, body: &str, msg: &str) -> String {
    if let Some(parent) = dir.join(file).parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(dir.join(file), body).unwrap();
    git(dir, &["add", file]);
    git(dir, &["commit", "-q", "-m", msg]);
    git(dir, &["rev-parse", "HEAD"])
}

fn wait_for(what: impl Fn() -> bool, label: &str) {
    let start = Instant::now();
    while !what() {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "timed out: {label}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn an_idle_worker_pulls_new_cve_records_and_secures_them() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    init(&repo);
    let base_a = write_commit(&repo, "a.c", "hole\n", "a: hole");
    let base = write_commit(&repo, "b.c", "hole\n", "b: hole");
    git(&repo, &["checkout", "-q", "-b", "upstream"]);
    let fix_a = write_commit(&repo, "a.c", "fixed\n", "a: fix");
    let fix_b = write_commit(&repo, "b.c", "fixed\n", "b: fix");
    git(&repo, &["checkout", "-q", "main"]);

    // The vulns "remote" and the worker's checkout of it.
    let origin = tmp.path().join("vulns-origin");
    init(&origin);
    write_commit(
        &origin,
        "cve/published/2025/CVE-2025-0400.dyad",
        &format!("5.10:{base_a}:5.10.1:{fix_a}\n"),
        "CVE-2025-0400",
    );
    let vulns = tmp.path().join("vulns");
    let out = Command::new("git")
        .args(["clone", "-q"])
        .arg(&origin)
        .arg(&vulns)
        .output()
        .unwrap();
    assert!(out.status.success());

    let mut child = Command::new(env!("CARGO_BIN_EXE_toboggan"))
        .args(["secure", "--repo"])
        .arg(&repo)
        .args(["--base", "main", "--upstream", "upstream", "--vulns-dir"])
        .arg(&vulns)
        .args(["--build-cmd", "true", "--vulns-pull", "1"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let status = toboggan::secure::status_path(&repo).unwrap();
    let read = || std::fs::read_to_string(&status).unwrap_or_default();
    wait_for(|| read().contains("idle"), "first pass idle");
    let outcomes = || {
        toboggan::secure::load(&repo, &base)
            .map(|p| p.outcomes.len())
            .unwrap_or(0)
    };
    assert_eq!(outcomes(), 1, "{}", read());
    assert!(read().contains("vulns pulled"), "{}", read());

    // A record published later reaches the worker through its own pull.
    write_commit(
        &origin,
        "cve/published/2025/CVE-2025-0401.dyad",
        &format!("5.10:{base}:5.10.1:{fix_b}\n"),
        "CVE-2025-0401",
    );
    wait_for(|| outcomes() == 2, "second record secured");
    wait_for(|| read().contains("2/2 CVEs secured; idle"), "idle again");

    let (pid, _) = toboggan::secure::running(&repo).unwrap();
    unsafe { libc::kill(pid, libc::SIGINT) };
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(toboggan::secure::running(&repo).is_none());
}
