// `toboggan pending` over a synthetic repository: two exported side branches, one merged into the
// working branch; the scan reports the upstream sources the working branch does not hold yet, and
// the rendered list reads back as candidates.

use std::path::Path;
use std::process::Command;

use toboggan::export::{self, Config, Item};
use toboggan::git::Direction;
use toboggan::{candidates, pending};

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

fn item(sha: &str, direction: Direction) -> Item {
    Item {
        sha: sha.to_string(),
        direction,
        note: None,
    }
}

fn export_to(repo: &Path, base: &str, items: Vec<Item>, out: &Path, branch: &str) {
    let cfg = Config {
        repo: repo.to_path_buf(),
        base: base.to_string(),
        items,
        out_dir: out.to_path_buf(),
        independent: false,
        cves: None,
        branch: Some(branch.to_string()),
    };
    export::run(&cfg).unwrap();
}

#[test]
fn unmerged_sources_round_trip_as_candidates() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "upstream"]);
    git(&repo, &["config", "user.email", "t@example.com"]);
    git(&repo, &["config", "user.name", "test"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    commit(&repo, "f.c", "one\n", "start");
    let bad = commit(&repo, "bad.c", "bug\n", "drivers: add the buggy thing");
    let base = commit(&repo, "g.c", "g\n", "the base");
    // An ACK-style commit carrying a mainline trailer of its own.
    let u1 = commit(
        &repo,
        "h.c",
        "h\n",
        "UPSTREAM: net: independent fix\n\n(cherry picked from commit \
         2222222222222222222222222222222222222222)",
    );
    let u2 = commit(&repo, "i.c", "i\n", "mm: second fix");
    let u3 = commit(&repo, "j.c", "j\n", "fs: third fix");
    git(&repo, &["checkout", "-q", "-b", "work", &base]);

    export_to(
        &repo,
        &base,
        vec![item(&bad, Direction::Revert), item(&u1, Direction::Pick)],
        &tmp.path().join("a"),
        "toboggan/a",
    );
    export_to(
        &repo,
        &base,
        vec![
            item(&bad, Direction::Revert),
            item(&u1, Direction::Pick),
            item(&u2, Direction::Pick),
            item(&u3, Direction::Pick),
        ],
        &tmp.path().join("b"),
        "toboggan/b",
    );
    // A fix written on a side branch, with no upstream source.
    git(&repo, &["checkout", "-q", "toboggan/b"]);
    commit(&repo, "k.c", "k\n", "fix the build");
    git(&repo, &["checkout", "-q", "work"]);
    // toboggan/a lands on the working branch; its revert and pick are no longer pending, and the
    // patch-identical copies on toboggan/b are not either.
    git(
        &repo,
        &["merge", "-q", "--no-ff", "--no-edit", "toboggan/a"],
    );

    let head = git(&repo, &["rev-parse", "HEAD"]);
    let p = pending::scan(&repo, &head, &[]).unwrap();
    assert_eq!(
        p.branches,
        vec![("toboggan/a".to_string(), 0), ("toboggan/b".to_string(), 3)]
    );
    let picks: Vec<&str> = p.picks().collect();
    assert_eq!(picks, vec![u2.as_str(), u3.as_str()]);
    assert_eq!(p.entries.iter().filter(|e| e.source.is_none()).count(), 1);

    // Before the merge, toboggan/a's pick is pending under the ACK sha, not the mainline one, and
    // the revert is listed once although both branches carry it.
    let p0 = pending::scan(&repo, &base, &[]).unwrap();
    let text = pending::render(&p0, "base", &base);
    assert!(text.contains(&format!("\n{u1} ")));
    assert_eq!(text.matches(&format!("revert {bad}")).count(), 1);
    let mut reverts = 0;
    let revs: Vec<&str> = text
        .lines()
        .filter_map(|l| candidates::list_pick(l, &mut reverts))
        .collect();
    assert_eq!(revs, vec![u1.as_str(), u2.as_str(), u3.as_str()]);
    assert_eq!(reverts, 1);

    // The file reads back through the sweep's candidate loader.
    let list = tmp.path().join("pending.txt");
    std::fs::write(&list, &text).unwrap();
    let loaded = candidates::from_revs(&repo, candidates::RevSource::File(list)).unwrap();
    let shas: Vec<&str> = loaded.iter().map(|c| c.sha.as_str()).collect();
    assert_eq!(shas, vec![u1.as_str(), u2.as_str(), u3.as_str()]);
}
