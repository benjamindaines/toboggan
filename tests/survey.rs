// The survey: patch-id matches for upstream commits the tree carries under another sha, CVE hits
// deep in the base's history, and the high-water mark and backlog derived from them.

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
    std::fs::write(&path, format!("{prev}{}\n", msg.lines().next().unwrap())).unwrap();
    git(dir, &["add", file]);
    git(dir, &["commit", "-q", "-m", msg]);
    git(dir, &["rev-parse", "HEAD"])
}

#[test]
fn survey_finds_carried_commits_deep_cves_and_the_backlog() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    let root = commit(&repo, "r.c", "root");

    // Upstream: an old commit the tree passes over, one it carries, and a newer CVE fix.
    git(&repo, &["checkout", "-q", "-b", "upstream"]);
    let skipped = commit(&repo, "s.c", "s: old fix the tree never took");
    let carried = commit(&repo, "c.c", "c: carried into the tree");
    let fix = commit(&repo, "a.c", "a: fix hole");

    // The tree: a hole of its own, a CVE introducer recorded by provenance, the carried commit
    // picked without a trailer, then filler so the CVE commits sit below the first history row.
    git(&repo, &["checkout", "-q", "-b", "tree", &root]);
    let intro = commit(&repo, "a.c", "a: hole");
    let mainline = "1234567890abcdef1234567890abcdef12345678";
    let picked_intro = commit(
        &repo,
        "b.c",
        &format!("b: other hole\n\n(cherry picked from commit {mainline})"),
    );
    git(&repo, &["cherry-pick", &carried]);
    commit(&repo, "f.c", "filler one");
    let base = commit(&repo, "f.c", "filler two");

    let vulns = tmp.path().join("vulns/cve/published/2025");
    std::fs::create_dir_all(&vulns).unwrap();
    std::fs::write(
        vulns.join("CVE-2025-0020.dyad"),
        format!("5.10:{intro}:5.10.1:{fix}\n"),
    )
    .unwrap();
    std::fs::write(
        vulns.join("CVE-2025-0021.dyad"),
        format!("5.10:{mainline}:0:0\n"),
    )
    .unwrap();
    let index = CveIndex::build(&tmp.path().join("vulns")).unwrap();

    let survey = toboggan::survey::run(&repo, &base, "upstream", Some(&index));
    assert!(survey.notes.is_empty(), "{:?}", survey.notes);
    assert_eq!(
        survey.equivalent.iter().cloned().collect::<Vec<_>>(),
        vec![carried.clone()]
    );
    assert!(survey.tree.contains_key(&intro));
    assert!(survey.tree.contains_key(&picked_intro));
    assert_eq!(survey.tree[&picked_intro].paths, vec!["b.c".to_string()]);

    let mut cat = Catalog::open(&repo, &base, "upstream", None).unwrap();
    cat.load_history(1).unwrap();
    cat.set_cve_index(index).unwrap();
    let at = |cat: &Catalog, sha: &str| cat.rows.iter().position(|r| r.sha == sha).unwrap();
    assert_eq!(cat.high_water(), None);
    assert_eq!(cat.apply_survey(survey), 1);

    // The carried commit is in the tree and is the high-water mark; the older one is the backlog.
    assert_eq!(cat.state(at(&cat, &carried)), State::OnTree);
    assert_eq!(cat.high_water(), Some(at(&cat, &carried)));
    assert_eq!(cat.backlog(), vec![at(&cat, &skipped)]);
    // The fix's CVE is introduced in history not read yet: the fix is still wanted.
    assert_eq!(cat.state(at(&cat, &fix)), State::CveFix);
    let open = cat.tree_cves_open();
    assert_eq!(
        open,
        vec![
            ("CVE-2025-0020".to_string(), intro.clone(), State::CveOnTree),
            (
                "CVE-2025-0021".to_string(),
                picked_intro.clone(),
                State::CveToRevert
            ),
        ]
    );
    // Reading down to the introducer gives it a row with the same verdict.
    let i = cat.load_until(&intro).unwrap().unwrap();
    assert_eq!(cat.state(i), State::CveOnTree);

    // A hand-set mark replaces the derived one.
    cat.set_marker(Some(at(&cat, &fix)));
    assert_eq!(cat.high_water(), Some(at(&cat, &fix)));
    assert_eq!(cat.backlog(), vec![at(&cat, &skipped)]);
    cat.set_marker(None);
    assert_eq!(cat.high_water(), Some(at(&cat, &carried)));
}

#[test]
fn a_second_survey_reads_the_cache_and_scans_only_new_history() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    let root = commit(&repo, "r.c", "root");
    git(&repo, &["checkout", "-q", "-b", "upstream"]);
    let carried = commit(&repo, "c.c", "c: carried");
    let other = commit(&repo, "d.c", "d: not carried");
    git(&repo, &["checkout", "-q", "-b", "tree", &root]);
    // A commit of the tree's own first, so the pick gets a sha of its own.
    commit(&repo, "t.c", "tree own");
    git(&repo, &["cherry-pick", &carried]);
    let mainline_a = "1111111111111111111111111111111111111111";
    let mainline_b = "2222222222222222222222222222222222222222";
    let first = commit(
        &repo,
        "a.c",
        &format!("a: hole\n\n[ Upstream commit {mainline_a} ]"),
    );

    let vulns = tmp.path().join("vulns/cve/published/2025");
    std::fs::create_dir_all(&vulns).unwrap();
    std::fs::write(
        vulns.join("CVE-2025-0030.dyad"),
        format!("5.10:{mainline_a}:0:0\n"),
    )
    .unwrap();
    std::fs::write(
        vulns.join("CVE-2025-0031.dyad"),
        format!("5.10:{mainline_b}:0:0\n"),
    )
    .unwrap();
    let index = CveIndex::build(&tmp.path().join("vulns")).unwrap();

    let s1 = toboggan::survey::run_with(&repo, &first, "upstream", Some(&index), 3);
    assert!(s1.notes.is_empty(), "{:?}", s1.notes);
    assert_eq!(s1.equivalent.len(), 1);
    assert!(s1.equivalent.contains(&carried) && !s1.equivalent.contains(&other));
    assert!(s1.tree.contains_key(&first));

    // The base moves on: the new commit is scanned, the old one comes from the cache.
    let second = commit(
        &repo,
        "b.c",
        &format!("b: hole\n\n(cherry picked from commit {mainline_b})"),
    );
    let s2 = toboggan::survey::run_with(&repo, &second, "upstream", Some(&index), 2);
    assert!(s2.notes.is_empty(), "{:?}", s2.notes);
    assert_eq!(s2.equivalent, s1.equivalent);
    assert!(s2.tree.contains_key(&first) && s2.tree.contains_key(&second));
    assert_eq!(s2.tree[&first].paths, vec!["a.c".to_string()]);

    let dir = repo.join(".git/benos-kernel-tool/survey");
    let tips = std::fs::read_to_string(dir.join("provenance-tips-v2")).unwrap();
    assert_eq!(
        tips.lines().collect::<Vec<_>>(),
        vec![first.as_str(), second.as_str()]
    );
    // A survey of a base on another line of history does not see the provenance of the first.
    let s3 = toboggan::survey::run_with(&repo, &root, "upstream", Some(&index), 1);
    assert!(s3.tree.is_empty(), "{:?}", s3.tree);
}

#[test]
fn ancestry_of_many_shas_in_one_walk_with_a_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    let a = commit(&repo, "a.c", "a");
    let b = commit(&repo, "a.c", "b");
    git(&repo, &["checkout", "-q", "-b", "side", &a]);
    let side = commit(&repo, "s.c", "side");
    let missing = "f".repeat(40);
    let ask: std::collections::HashSet<String> =
        [a.clone(), b.clone(), side.clone(), missing.clone()]
            .into_iter()
            .collect();
    let got = toboggan::git::ancestors_among(&repo, &b, &ask).unwrap();
    let want: std::collections::HashSet<String> = [a.clone(), b.clone()].into_iter().collect();
    assert_eq!(got, want);
    // A second call answers from the cache file, the same way.
    assert_eq!(
        toboggan::git::ancestors_among(&repo, &b, &ask).unwrap(),
        want
    );
    let cached =
        std::fs::read_to_string(repo.join(".git/benos-kernel-tool/ancestry").join(&b)).unwrap();
    assert!(cached.contains(&format!("{side} 0")) && cached.contains(&format!("{a} 1")));
}

/// Ben's f2fs case: the tree carries an Android `UPSTREAM:` pick of a mainline fix from history it
/// shares with upstream; upstream later gained the stable copy of the same fix (`commit X
/// upstream`), with other context and so another patch id. The stable copy is in the tree.
#[test]
fn a_stable_copy_of_a_fix_the_tree_carries_as_an_android_pick_is_in_the_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    commit(&repo, "r.c", "root");
    let mainline = "cad83c968c2ebe97905f900326988ed37146c347";
    // Shared history: the Android pick.
    let android = commit(
        &repo,
        "f2fs.c",
        &format!("UPSTREAM: f2fs: fix to avoid racing\n\n(cherry picked from commit {mainline})"),
    );
    let fork = git(&repo, &["rev-parse", "HEAD"]);
    // Upstream: unrelated work, then the stable copy (a different line, so a different patch).
    git(&repo, &["checkout", "-q", "-b", "upstream"]);
    commit(&repo, "o.c", "other: unrelated");
    let stable = commit(
        &repo,
        "f2fs2.c",
        &format!("f2fs: fix to avoid racing\n\ncommit {mainline} upstream."),
    );
    // The tree: vendor work on top of the shared history.
    git(&repo, &["checkout", "-q", "-b", "tree", &fork]);
    let base = commit(&repo, "v.c", "vendor: patchback");

    let survey = toboggan::survey::run(&repo, &base, "upstream", None);
    assert_eq!(
        survey.carried_as.get(&stable),
        Some(&(android.clone(), mainline.to_string())),
        "{:?}",
        survey.notes
    );
    let mut cat = Catalog::open(&repo, &base, "upstream", None).unwrap();
    cat.apply_survey(survey);
    let row = cat.rows.iter().find(|r| r.sha == stable).unwrap();
    assert!(row.present());

    // A stack on the base does not apply the stable copy again.
    git(&repo, &["checkout", "-q", "--detach", &base]);
    let mut stack = Vec::new();
    match toboggan::stack::apply(&repo, &mut stack, &stable, "f2fs").unwrap() {
        toboggan::stack::Step::Included(e) => {
            assert_eq!(e.verdict, toboggan::verdict::Verdict::SameOrigin);
            assert!(e.summary().contains(&android[..12]), "{}", e.summary());
        }
        other => panic!("expected already carried, got {other:?}"),
    }
    assert!(stack.is_empty());
}
