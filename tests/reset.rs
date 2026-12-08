// `toboggan reset`: one question per kind of state; the state directory is moved aside and the
// refs it deletes are listed there.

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

#[test]
fn reset_moves_state_aside_and_deletes_refs_by_kind() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    std::fs::write(repo.join("a"), "1").unwrap();
    git(&repo, &["add", "a"]);
    git(&repo, &["commit", "-q", "-m", "one"]);
    let head = git(&repo, &["rev-parse", "HEAD"]);
    git(&repo, &["branch", "toboggan/integrated"]);
    git(&repo, &["branch", "toboggan/20261202-1"]);
    git(&repo, &["branch", "toboggan-secure"]);
    git(&repo, &["update-ref", "refs/toboggan/secure/abc", &head]);
    let state = repo.join(".git/benos-kernel-tool/runs/x");
    std::fs::create_dir_all(&state).unwrap();

    // Without a terminal the answers come from stdin: move yes, prune yes, branches yes,
    // toboggan-secure no, kept stacks yes.
    let mut child = Command::new(env!("CARGO_BIN_EXE_toboggan"))
        .args(["reset", "--repo"])
        .arg(&repo)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .env_remove("BKT_REPO")
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let mut i = child.stdin.take().unwrap();
        i.write_all(b"y\ny\ny\nn\ny\n").unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    // A test runner may have a terminal; then the answers were not read from stdin.
    if std::fs::File::open("/dev/tty").is_ok() {
        return;
    }
    assert!(out.status.success(), "{text}");
    assert!(!repo.join(".git/benos-kernel-tool").exists(), "{text}");
    let aside: Vec<_> = std::fs::read_dir(repo.join(".git"))
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("benos-kernel-tool.old-")
        })
        .collect();
    assert_eq!(aside.len(), 1, "{text}");
    let listed = std::fs::read_to_string(aside[0].path().join("refs.txt")).unwrap();
    assert!(
        listed.contains("refs/heads/toboggan/integrated"),
        "{listed}"
    );
    assert!(listed.contains("refs/toboggan/secure/abc"), "{listed}");
    let refs = git(&repo, &["for-each-ref", "--format=%(refname)"]);
    assert!(refs.contains("refs/heads/toboggan-secure"), "{refs}");
    assert!(!refs.contains("refs/heads/toboggan/"), "{refs}");
    assert!(!refs.contains("refs/toboggan/"), "{refs}");
}
