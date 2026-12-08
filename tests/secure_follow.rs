// A secure worker following a ref starts over on the new base when the ref has moved, keeps
// watching once done, and stops cleanly on SIGINT. Run as a child process, since the interrupt
// flag is process-wide.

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

fn write_commit(dir: &Path, file: &str, body: &str, msg: &str) -> String {
    std::fs::write(dir.join(file), body).unwrap();
    git(dir, &["add", file]);
    git(dir, &["commit", "-q", "-m", msg]);
    git(dir, &["rev-parse", "HEAD"])
}

#[test]
fn a_following_worker_moves_to_the_new_base_and_stops_on_sigint() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    let intro = write_commit(&repo, "a.c", "hole\n", "a: hole");
    git(&repo, &["checkout", "-q", "-b", "upstream"]);
    let fix = write_commit(&repo, "a.c", "fixed\n", "a: fix");
    git(&repo, &["checkout", "-q", "-b", "tree", &intro]);
    let old = write_commit(&repo, "t.c", "1\n", "tree one");
    // The followed branch has already moved past the base the worker is started on.
    let new = write_commit(&repo, "t.c", "2\n", "tree two");
    let vulns = tmp.path().join("vulns/cve/published/2025");
    std::fs::create_dir_all(&vulns).unwrap();
    std::fs::write(
        vulns.join("CVE-2025-0300.dyad"),
        format!("5.10:{intro}:5.10.1:{fix}\n"),
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_toboggan"))
        .args(["secure", "--repo"])
        .arg(&repo)
        .args(["--base", &old, "--upstream", "upstream", "--vulns-dir"])
        .arg(tmp.path().join("vulns"))
        .args(["--build-cmd", "true", "--follow", "tree"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let status = toboggan::secure::status_path(&repo).unwrap();
    let start = Instant::now();
    loop {
        let s = std::fs::read_to_string(&status).unwrap_or_default();
        if s.contains("watching tree") {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(60), "{s}");
        std::thread::sleep(Duration::from_millis(100));
    }
    let p = toboggan::secure::load(&repo, &new).expect("state for the new base");
    assert_eq!(p.outcomes.len(), 1);
    assert!(toboggan::secure::load(&repo, &old).is_none());
    let (pid, base) = toboggan::secure::running(&repo).unwrap();
    assert_eq!(base, new);
    unsafe { libc::kill(pid, libc::SIGINT) };
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(toboggan::secure::running(&repo).is_none());
    // The stack is kept reachable for the base it was built on.
    let kept = git(
        &repo,
        &["rev-parse", &format!("refs/toboggan/secure/{}", &new[..12])],
    );
    assert_eq!(kept, p.tip);
}
