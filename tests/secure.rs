// The secure worker over a synthetic repository: CVE fixes below and above the high-water mark
// stacked in batches, a breaker bisected out, a conflict dropped, an introducer with no fix
// reverted, and the state resumed.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use toboggan::secure::{self, Band, Item, Verdict, Way};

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

fn write_commit(dir: &Path, file: &str, body: &str, msg: &str) -> String {
    std::fs::write(dir.join(file), body).unwrap();
    git(dir, &["add", file]);
    git(dir, &["commit", "-q", "-m", msg]);
    git(dir, &["rev-parse", "HEAD"])
}

fn dyad(vulns: &Path, cve: &str, intro: &str, fix: &str) {
    let dir = vulns.join("cve/published/2025");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(format!("{cve}.dyad")),
        format!("5.10:{intro}:5.10.1:{fix}\n"),
    )
    .unwrap();
}

fn item(sha: &str, band: Band) -> Item {
    Item {
        sha: sha.into(),
        subject: String::new(),
        way: Way::Pick,
        band,
        cves: Vec::new(),
    }
}

#[test]
fn batches_alternate_bands_oldest_first_with_reverts_last() {
    // Newest first, as the catalog lists upstream rows.
    let order: Vec<String> = ["a5", "a4", "a3", "b3", "b2", "b1"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut items = vec![
        item("b1", Band::Below),
        item("b2", Band::Below),
        item("b3", Band::Below),
        item("a3", Band::Above),
        item("a4", Band::Above),
        item("a5", Band::Above),
    ];
    items.push(Item {
        way: Way::Revert,
        ..item("t1", Band::Tree)
    });
    let shas = |b: &Vec<Item>| {
        b.iter()
            .map(|i| i.sha.clone())
            .collect::<Vec<_>>()
            .join(",")
    };
    let got: Vec<String> = secure::schedule(&items, &order, 2)
        .iter()
        .map(shas)
        .collect();
    assert_eq!(got, vec!["b1,b2", "a3,a4", "b3", "a5", "t1"]);
}

#[test]
fn the_worker_secures_what_builds_and_reports_the_rest() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    let root = write_commit(&repo, "r.c", "root\n", "root");
    let intro_a = write_commit(&repo, "a.c", "hole a\n", "a: hole");
    let intro_b = write_commit(&repo, "b.c", "hole b\n", "b: hole");
    let intro_c = write_commit(&repo, "c.c", "hole c\n", "c: hole");
    let intro_d = write_commit(&repo, "d.c", "hole d\n", "d: hole");

    // Upstream: fixes for a (builds), b (breaks the build), c (builds), d (conflicts).
    git(&repo, &["checkout", "-q", "-b", "upstream"]);
    let fix_a = write_commit(&repo, "a.c", "fixed a\n", "a: fix");
    std::fs::write(repo.join("BREAK"), "x\n").unwrap();
    git(&repo, &["add", "BREAK"]);
    let fix_b = write_commit(&repo, "b.c", "fixed b\n", "b: fix that breaks");
    let fix_c = write_commit(&repo, "c.c", "fixed c\n", "c: fix");
    let fix_d = write_commit(&repo, "d.c", "upstream d\nfixed d\n", "d: fix");

    // The tree: its own change to d.c, so the d fix conflicts; an introducer with no fix.
    git(&repo, &["checkout", "-q", "-b", "tree", &intro_d]);
    write_commit(&repo, "d.c", "vendor d\n", "d: vendor change");
    let intro_e = write_commit(&repo, "e.c", "hole e\n", "e: hole without a fix");
    let base = git(&repo, &["rev-parse", "HEAD"]);
    let _ = root;

    let vulns = tmp.path().join("vulns");
    dyad(&vulns, "CVE-2025-0101", &intro_a, &fix_a);
    dyad(&vulns, "CVE-2025-0102", &intro_b, &fix_b);
    dyad(&vulns, "CVE-2025-0103", &intro_c, &fix_c);
    dyad(&vulns, "CVE-2025-0104", &intro_d, &fix_d);
    let dir = vulns.join("cve/published/2025");
    std::fs::write(
        dir.join("CVE-2025-0105.dyad"),
        format!("5.10:{intro_e}:0:0\n"),
    )
    .unwrap();

    let cfg = secure::Config {
        repo: repo.clone(),
        base_rev: base.clone(),
        upstream: "upstream".into(),
        vulns_dir: vulns.clone(),
        compiled_set: None,
        build_cmd: "test ! -e BREAK".into(),
        build_dir: None,
        chunk: 25,
        cores: Some(1),
        timeout: Duration::from_secs(60),
        follow: None,
        once: true,
        first_scan: false,
        disk_min: None,
        vulns_pull: std::time::Duration::ZERO,
    };
    secure::run(&cfg).unwrap();

    let p = secure::load(&repo, &base).unwrap();
    let verdict = |sha: &str| {
        p.outcomes
            .iter()
            .find(|o| o.item.sha == sha)
            .map(|o| o.verdict)
    };
    assert_eq!(verdict(&fix_a), Some(Verdict::Secured));
    assert_eq!(verdict(&fix_b), Some(Verdict::Breaks));
    assert_eq!(verdict(&fix_c), Some(Verdict::Secured));
    assert_eq!(verdict(&fix_d), Some(Verdict::Conflict));
    assert_eq!(verdict(&intro_e), Some(Verdict::Secured));
    let e = p.outcomes.iter().find(|o| o.item.sha == intro_e).unwrap();
    assert_eq!(e.item.way, Way::Revert);

    // The branch carries the secured stack: a and c picked, e reverted, nothing of b or d.
    let tip = git(&repo, &["rev-parse", secure::BRANCH]);
    assert_eq!(tip, p.tip);
    let log = git(&repo, &["log", "--format=%s", &format!("{base}..{tip}")]);
    assert!(log.contains("a: fix") && log.contains("c: fix"), "{log}");
    assert!(log.contains("Revert \"e: hole without a fix\""), "{log}");
    assert!(!log.contains("breaks") && !log.contains("d: fix"), "{log}");

    let report = std::fs::read_to_string(secure::dir(&repo).unwrap().join("report.txt")).unwrap();
    assert!(report.contains("3 of 5 CVEs secured"), "{report}");
    assert!(report.contains("CVE-2025-0102"), "{report}");
    assert!(report.contains("conflict: d.c"), "{report}");
    let status = std::fs::read_to_string(secure::status_path(&repo).unwrap()).unwrap();
    assert!(status.contains("3/5 CVEs secured; done"), "{status}");
    assert!(secure::running(&repo).is_none());

    // A second run finds nothing left to do and changes nothing.
    secure::run(&cfg).unwrap();
    assert_eq!(
        secure::load(&repo, &base).unwrap().outcomes.len(),
        p.outcomes.len()
    );
}

#[test]
fn unit_names_are_stable_per_repository() {
    let a = secure::unit_name(Path::new("/k/a"));
    assert_eq!(a, secure::unit_name(Path::new("/k/a")));
    assert_ne!(a, secure::unit_name(Path::new("/k/b")));
    assert!(a.starts_with("toboggan-secure-") && a.len() == "toboggan-secure-".len() + 8);
}

/// Reverts go newest first, in the order `order` gives them (`export::order_reverts`): a commit
/// is reverted before the one it was built on.
#[test]
fn reverts_are_scheduled_newest_first() {
    let order: Vec<String> = ["t2", "t1", "a1"].iter().map(|s| s.to_string()).collect();
    let items = vec![
        Item {
            way: Way::Revert,
            ..item("t1", Band::Tree)
        },
        Item {
            way: Way::Revert,
            ..item("t2", Band::Tree)
        },
        item("a1", Band::Above),
    ];
    let got: Vec<Vec<String>> = secure::schedule(&items, &order, 5)
        .iter()
        .map(|b| b.iter().map(|i| i.sha.clone()).collect())
        .collect();
    assert_eq!(
        got,
        vec![vec!["a1".to_string()], vec!["t2".into(), "t1".into()]]
    );
}
