// Row states and the per-CVE census over a synthetic repository and a synthetic vulns checkout: open
// (fix upstream), to revert (no fix), patched (fix in the tree), and a fix made moot because the
// introducing commit is itself only upstream.

use std::path::Path;
use std::process::Command;

use toboggan::annotate::CveIndex;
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

fn commit(dir: &Path, file: &str, msg: &str) -> String {
    let path = dir.join(file);
    let prev = std::fs::read_to_string(&path).unwrap_or_default();
    std::fs::write(&path, format!("{prev}{msg}\n")).unwrap();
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

#[test]
fn states_follow_the_cve_census() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);

    let open_intro = commit(&repo, "a.c", "a: open hole");
    let revert_intro = commit(&repo, "b.c", "b: hole without a fix");
    let patched_intro = commit(&repo, "c.c", "c: hole");
    let patched_fix = commit(&repo, "c.c", "c: fix hole");
    let plain = commit(&repo, "d.c", "d: plain");
    let base = git(&repo, &["rev-parse", "HEAD"]);
    let open_fix = commit(&repo, "a.c", "a: fix open hole");
    let up_intro = commit(&repo, "e.c", "e: upstream-only hole");
    let moot_fix = commit(&repo, "e.c", "e: fix upstream-only hole");
    let unswept = commit(&repo, "f.c", "f: unrelated");
    git(&repo, &["branch", "upstream"]);
    git(&repo, &["checkout", "-q", "--detach", &base]);

    let vulns = tmp.path().join("vulns");
    dyad(&vulns, "CVE-2025-0001", &open_intro, &open_fix);
    dyad(&vulns, "CVE-2025-0002", &revert_intro, "0");
    dyad(&vulns, "CVE-2025-0003", &patched_intro, &patched_fix);
    dyad(&vulns, "CVE-2025-0004", &up_intro, &moot_fix);

    let mut cat = Catalog::open(&repo, &base, "upstream", None).unwrap();
    cat.load_history(100).unwrap();
    cat.set_cve_index(CveIndex::build(&vulns).unwrap()).unwrap();
    let state = |cat: &Catalog, sha: &str| {
        let i = cat.rows.iter().position(|r| r.sha == sha).unwrap();
        cat.state(i)
    };
    assert_eq!(state(&cat, &open_intro), State::CveOnTree);
    assert_eq!(state(&cat, &open_fix), State::CveFix);
    assert_eq!(state(&cat, &revert_intro), State::CveToRevert);
    assert_eq!(state(&cat, &patched_intro), State::CvePatched);
    assert_eq!(state(&cat, &patched_fix), State::CvePatched);
    assert_eq!(state(&cat, &plain), State::OnTree);
    assert_eq!(state(&cat, &unswept), State::Unprocessed);
    // The fix for a hole only an unpicked upstream commit opens is moot: plain sweep state.
    assert_eq!(state(&cat, &moot_fix), State::Unprocessed);
    let i = cat.rows.iter().position(|r| r.sha == moot_fix).unwrap();
    assert!(cat.fix_is_moot(i));

    // A compiled set that leaves a.c out makes the open hole irrelevant.
    cat.set_compiled(
        ["b.c", "c.c", "d.c", "e.c", "f.c"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
    );
    let i = cat.rows.iter().position(|r| r.sha == open_intro).unwrap();
    cat.resolve_relevance(i);
    assert_eq!(cat.state(i), State::Irrelevant);
}

#[test]
fn cves_subcommand_prints_the_census() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    let intro = commit(&repo, "a.c", "a: hole");
    let base = commit(&repo, "b.c", "b: base");
    let fix = commit(&repo, "a.c", "a: fix");
    git(&repo, &["branch", "upstream"]);
    git(&repo, &["checkout", "-q", "--detach", &base]);
    let vulns = tmp.path().join("vulns");
    dyad(&vulns, "CVE-2025-0009", &intro, &fix);

    let out = Command::new(env!("CARGO_BIN_EXE_toboggan"))
        .args(["cves", "--repo"])
        .arg(&repo)
        .args(["--base", &base, "--upstream", "upstream", "--vulns-dir"])
        .arg(&vulns)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("CVE-OPEN"), "{text}");
    assert!(text.contains("CVE-2025-0009"), "{text}");
    assert!(text.contains(&fix[..12]), "{text}");
}

/// Build a repository with a hole opened in the tree (`a.c`, also touching the compiled `k.c`) and
/// fixed upstream in `a.c` alone; returns (temp dir holding `repo` and `vulns`, repo, base,
/// introducer, fix).
fn hole_fixed_outside_the_build() -> (
    tempfile::TempDir,
    std::path::PathBuf,
    String,
    String,
    String,
) {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    std::fs::write(repo.join("k.c"), "k\n").unwrap();
    git(&repo, &["add", "k.c"]);
    let intro = commit(&repo, "a.c", "a: hole");
    let base = commit(&repo, "k.c", "k: base");
    let fix = commit(&repo, "a.c", "a: fix hole");
    git(&repo, &["branch", "upstream"]);
    git(&repo, &["checkout", "-q", "--detach", &base]);
    let vulns = tmp.path().join("vulns");
    dyad(&vulns, "CVE-2025-0010", &intro, &fix);
    (tmp, repo, base, intro, fix)
}

#[test]
fn an_introduced_cve_whose_fixes_are_not_compiled_asks_for_nothing() {
    let (tmp, repo, base, intro, fix) = hole_fixed_outside_the_build();
    let mut cat = Catalog::open(&repo, &base, "upstream", None).unwrap();
    cat.load_history(100).unwrap();
    cat.set_cve_index(CveIndex::build(&tmp.path().join("vulns")).unwrap())
        .unwrap();
    let at = |cat: &Catalog, sha: &str| cat.rows.iter().position(|r| r.sha == sha).unwrap();
    assert_eq!(cat.state(at(&cat, &intro)), State::CveOnTree);
    // The compiled set holds k.c only: the fix touches nothing compiled, so the hole is not in the
    // build and the introducer no longer points at a fix that is itself shown irrelevant.
    cat.set_compiled(["k.c".to_string()].into_iter().collect());
    let shas = cat.unresolved_upstream();
    assert_eq!(shas, vec![fix.clone()]);
    let paths = toboggan::git::changed_paths_many(&repo, &shas).unwrap();
    assert_eq!(paths.get(&fix), Some(&vec!["a.c".to_string()]));
    assert_eq!(cat.apply_changed_paths(&paths), 1);
    assert_eq!(cat.state(at(&cat, &fix)), State::Irrelevant);
    assert_eq!(cat.state(at(&cat, &intro)), State::Irrelevant);
    // With the fix's file compiled, the hole is open again.
    cat.set_compiled(["k.c", "a.c"].iter().map(|s| s.to_string()).collect());
    let idx: Vec<usize> = (0..cat.rows.len()).collect();
    cat.resolve_relevance_many(&idx);
    assert_eq!(cat.state(at(&cat, &intro)), State::CveOnTree);
}

#[test]
fn a_vulns_index_loaded_after_the_sweep_tags_swept_rows() {
    let (tmp, repo, base, _intro, fix) = hole_fixed_outside_the_build();
    // A sweep that ran without --vulns-dir: the record carries no CVEs.
    let results = tmp.path().join("results.jsonl");
    std::fs::write(
        &results,
        format!(
            "{{\"base\":\"{base}\",\"candidate\":\"{fix}\",\"short\":\"{}\",\"subject\":\"a: fix \
             hole\",\"status\":\"builds\",\"changed_paths\":[\"a.c\"]}}\n",
            &fix[..12]
        ),
    )
    .unwrap();
    let mut cat = Catalog::open(&repo, &base, "upstream", Some(&results)).unwrap();
    let i = cat.rows.iter().position(|r| r.sha == fix).unwrap();
    assert!(cat.rows[i].record.is_some());
    assert!(cat.rows[i].cve_fixes.is_empty());
    cat.set_cve_index(CveIndex::build(&tmp.path().join("vulns")).unwrap())
        .unwrap();
    assert_eq!(cat.rows[i].cve_fixes, vec!["CVE-2025-0010".to_string()]);
    assert_eq!(cat.state(i), State::CveFix);
    // Re-reading the results (as during a sweep) keeps the index's tags.
    cat.reload_records(&results).unwrap();
    assert_eq!(cat.rows[i].cve_fixes, vec!["CVE-2025-0010".to_string()]);
}

#[test]
fn related_names_the_upstream_fix_and_the_introducer() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    let intro = commit(&repo, "a.c", "a: open hole");
    let base = git(&repo, &["rev-parse", "HEAD"]);
    let fix = commit(&repo, "a.c", "a: fix open hole");
    git(&repo, &["branch", "upstream"]);
    git(&repo, &["checkout", "-q", "--detach", &base]);
    let vulns = tmp.path().join("vulns");
    dyad(&vulns, "CVE-2025-0101", &intro, &fix);

    let mut cat = Catalog::open(&repo, &base, "upstream", None).unwrap();
    cat.load_history(100).unwrap();
    cat.set_cve_index(CveIndex::build(&vulns).unwrap()).unwrap();
    let at = |sha: &str| cat.rows.iter().position(|r| r.sha == sha).unwrap();

    // From the introducer in the tree: its upstream fix, first.
    let rel = cat.related(at(&intro));
    assert_eq!(rel.len(), 1, "{rel:?}");
    assert_eq!(rel[0].sha, fix);
    assert_eq!(rel[0].why, "upstream fix for CVE-2025-0101");
    assert_eq!(rel[0].idx, Some(at(&fix)));
    // From the fix: the commit that introduced the CVE.
    let rel = cat.related(at(&fix));
    assert_eq!(rel.len(), 1, "{rel:?}");
    assert_eq!(rel[0].sha, intro);
    assert_eq!(rel[0].why, "introduced CVE-2025-0101");
}
