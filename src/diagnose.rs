// Build-break diagnosis: why the breaker of a stack does not build, in terms of commits.
//
// The bisection names the commit whose prefix first fails, with the compiler's error. The error
// names a symbol; the commits involved are found from it:
//
//   - The breaker removes the symbol (its diff deletes lines that mention it), yet the tree still
//     uses it. Typical of a revert whose change other code has since built on, and of vendor code
//     that arrived in a squash: no `Fixes:` link or provenance line records that dependency. Each
//     remaining use is listed with the tree commit that brought its line, found below the breaker
//     (`git log -G` on the exact line), so the dependent is named even when it is a 7000-file
//     patchback.
//   - The breaker uses the symbol and nothing provides it: a missing prerequisite. The upstream
//     range (`BKT_UPSTREAM`) is searched for the oldest commit above the stack that adds a line
//     mentioning it, in the error's directory and `include/`.
//
// For a revert, the upstream range and the tree are also searched for commits whose `Fixes:`
// trailer names the reverted commit (or the mainline commit it records): fixing forward with one
// of those keeps the change and repairs it, which is often cheaper than unwinding what was built
// on it.
//
// Every finding is a lead for a person to check, not a decision; nothing is applied or dropped
// here.

use std::path::Path;

use crate::annotate;
use crate::git;

/// How many uses, prerequisites or fixes are listed per finding.
const LIMIT: usize = 5;

/// A diagnostic the compiler or linker printed, reduced to what the search needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// Tree-relative file, when the diagnostic names one (a linker error does not).
    pub file: Option<String>,
    pub symbol: String,
}

/// Characters of a C identifier.
fn ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The first quoted C identifier after `from` in `line`: `'x'`, `"x"` or `` `x' ``.
fn quoted_ident(line: &str) -> Option<String> {
    let mut chars = line.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if !matches!(c, '\'' | '"' | '`') {
            continue;
        }
        let rest = &line[i + c.len_utf8()..];
        let end = rest.find(['\'', '"']).unwrap_or(rest.len());
        let cand = &rest[..end];
        if !cand.is_empty()
            && cand.chars().all(ident_char)
            && !cand.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            return Some(cand.to_string());
        }
    }
    None
}

/// The tree-relative path of a diagnostic's file: everything up to a job tree's `worktree/` is
/// dropped, as is a leading `./`.
fn relative(path: &str) -> String {
    let p = path
        .rsplit_once("/worktree/")
        .map_or(path, |(_, rest)| rest);
    p.trim_start_matches("./").to_string()
}

/// Parse the error lines of a build log excerpt. Recognised: `file:line:col: error: ... 'sym'`
/// (implicit declaration, undeclared identifier, unknown type, no member, conflicting types),
/// `undefined reference to `sym'`, and modpost's `"sym" [...] undefined!`. At most three distinct
/// symbols, in order.
pub fn parse(excerpt: &str) -> Vec<Diagnostic> {
    let mut out: Vec<Diagnostic> = Vec::new();
    for line in excerpt.lines() {
        let lower = line.to_lowercase();
        let found = if let Some(pos) = line.find(": error: ") {
            let file = line[..pos].split(':').next().map(relative);
            quoted_ident(&line[pos..]).map(|symbol| Diagnostic { file, symbol })
        } else if lower.contains("undefined reference to") || lower.contains("undefined!") {
            quoted_ident(line).map(|symbol| Diagnostic { file: None, symbol })
        } else {
            None
        };
        if let Some(d) = found {
            if !out.iter().any(|o| o.symbol == d.symbol) {
                out.push(d);
            }
        }
        if out.len() == 3 {
            break;
        }
    }
    out
}

/// `sym` as an extended regular expression matching it as a whole identifier.
fn word_regex(sym: &str) -> String {
    format!("(^|[^A-Za-z0-9_]){sym}([^A-Za-z0-9_]|$)")
}

/// Whether `line` mentions `sym` as a whole identifier.
fn mentions(line: &str, sym: &str) -> bool {
    line.match_indices(sym).any(|(i, _)| {
        let before = line[..i].chars().next_back().is_none_or(|c| !ident_char(c));
        let after = line[i + sym.len()..]
            .chars()
            .next()
            .is_none_or(|c| !ident_char(c));
        before && after
    })
}

/// `short subject` of a commit.
fn describe(wt: &Path, sha: &str) -> String {
    git::git_out(wt, &["log", "-n1", "--format=%h %s", sha])
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| git::short(sha).to_string())
}

/// Lines `sha`'s diff removes that mention `sym`.
fn removes(wt: &Path, sha: &str, sym: &str) -> bool {
    git::git_out(
        wt,
        &["show", "--format=", "--no-color", "--no-ext-diff", sha],
    )
    .map(|d| {
        d.lines()
            .any(|l| l.starts_with('-') && !l.starts_with("---") && mentions(&l[1..], sym))
    })
    .unwrap_or(false)
}

/// Lines in the work tree that still mention `sym`: (file, line number, text), at most `LIMIT`.
fn uses(wt: &Path, sym: &str) -> Vec<(String, String, String)> {
    let out = git::run(wt, &["grep", "-n", "-w", "-F", "-I", "-e", sym]).ok();
    let text = out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    text.unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut it = l.splitn(3, ':');
            Some((
                it.next()?.to_string(),
                it.next()?.to_string(),
                it.next()?.trim().to_string(),
            ))
        })
        .take(LIMIT)
        .collect()
}

/// The oldest commit in `range` (with pathspecs `paths`) whose diff adds or removes a line that
/// mentions `sym`.
fn first_mention(wt: &Path, range: &str, sym: &str, paths: &[&str]) -> Option<String> {
    let re = format!("-G{}", word_regex(sym));
    let mut args = vec![
        "log",
        "--no-merges",
        "--reverse",
        "--format=%H",
        &re,
        range,
        "--",
    ];
    args.extend_from_slice(paths);
    let out = git::run(wt, &args).ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines().next().map(str::to_string)
}

/// Commits in `range` whose message carries a `Fixes:` trailer naming one of `targets`
/// (12-character prefixes compared, as `Fixes:` abbreviates), at most `LIMIT`.
fn fixes_of(wt: &Path, range: &str, targets: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for t in targets {
        let short: String = t.chars().take(12).collect();
        let grep = format!("--grep=^Fixes: {short}");
        let Ok(o) = git::run(
            wt,
            &["log", "--no-merges", "-i", "--format=%H", &grep, range],
        ) else {
            continue;
        };
        for sha in String::from_utf8_lossy(&o.stdout).lines() {
            if !out.iter().any(|s: &String| s == sha) {
                out.push(sha.to_string());
            }
        }
    }
    out.truncate(LIMIT);
    out
}

/// The diagnosis of the breaker on top of the work tree `wt` (HEAD is the breaker's commit in the
/// stack), from the error `excerpt`. `upstream` is the candidate range's tip, when
/// known. Lines for a report; empty when nothing was found.
pub fn diagnose(wt: &Path, excerpt: &str, upstream: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    let head = match git::worktree_head(wt) {
        Ok(h) => h,
        Err(_) => return out,
    };
    let below = format!("{head}^");
    for d in parse(excerpt) {
        let sym = &d.symbol;
        if removes(wt, &head, sym) {
            let found = uses(wt, sym);
            if found.is_empty() {
                continue;
            }
            out.push(format!(
                "removes {sym}, still used in {} place(s):",
                found.len()
            ));
            for (file, line, text) in found {
                let by = crate::verdict::last_changed_at(wt, &below, &file, &text)
                    .map(|s| format!("  (from {})", describe(wt, &s)))
                    .unwrap_or_default();
                out.push(format!("  {file}:{line}{by}"));
            }
        } else if let Some(up) = upstream {
            let dir = d
                .file
                .as_deref()
                .and_then(|f| f.rsplit_once('/').map(|(dir, _)| format!("{dir}/")));
            let mut paths: Vec<&str> = vec!["include/"];
            if let Some(dir) = dir.as_deref() {
                paths.push(dir);
            }
            let range = format!("{head}..{up}");
            match first_mention(wt, &range, sym, &paths) {
                Some(p) => out.push(format!(
                    "uses {sym}, not provided here; upstream introduces it in {} \
                     (likely prerequisite)",
                    describe(wt, &p)
                )),
                None => out.push(format!(
                    "uses {sym}, not provided here or in the upstream range"
                )),
            }
        } else {
            out.push(format!("uses {sym}, which nothing here provides"));
        }
    }
    // Fixing forward instead of reverting.
    let msg = git::message(wt, &head).unwrap_or_default();
    if let Some((reverted, git::Direction::Revert)) = crate::pending::provenance(&msg) {
        let mut targets = vec![reverted.clone()];
        if let Ok(m) = git::message(wt, &reverted) {
            targets.extend(annotate::from_message(&m).upstream_shas);
        }
        if let Some(up) = upstream {
            let range = format!("{head}..{up}");
            let fixes = fixes_of(wt, &range, &targets);
            if !fixes.is_empty() {
                out.push("fix forward instead: upstream repairs the reverted commit in".into());
                for f in fixes {
                    out.push(format!("  {}", describe(wt, &f)));
                }
            }
        }
        let carried = fixes_of(wt, &below, &targets);
        if !carried.is_empty() {
            out.push(
                "the tree carries fixes of the reverted commit; revert them with it (r on each):"
                    .into(),
            );
            for f in carried {
                out.push(format!("  {}", describe(wt, &f)));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_compiler_linker_and_modpost_errors() {
        let ex = "/x/.git/benos-kernel-tool/squish/s/worktree/drivers/spi/spi.c:715:2: error: \
                  implicit declaration of function 'spi_cleanup' [-Werror]\n\
                  drivers/a.c:1:2: error: use of undeclared identifier 'FOO_BAR'\n\
                  ld.lld: error: undefined symbol: baz\n\
                  aarch64-linux-gnu-ld: x.o: undefined reference to `qux'\n\
                  ERROR: modpost: \"spi_cleanup\" [drivers/x.ko] undefined!";
        let d = parse(ex);
        assert_eq!(d[0].file.as_deref(), Some("drivers/spi/spi.c"));
        assert_eq!(d[0].symbol, "spi_cleanup");
        assert_eq!(d[1].symbol, "FOO_BAR");
        assert_eq!(d[2].symbol, "qux");
        assert_eq!(d.len(), 3);
    }

    #[test]
    fn mentions_whole_identifiers_only() {
        assert!(mentions("\tspi_cleanup(spi);", "spi_cleanup"));
        assert!(!mentions("spi_cleanup_all(x);", "spi_cleanup"));
        assert!(!mentions("my_spi_cleanup(x);", "spi_cleanup"));
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn a_revert_names_the_vendor_commit_that_still_uses_what_it_removes() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        git(d, &["init", "-q", "-b", "main"]);
        git(d, &["config", "user.email", "t@e"]);
        git(d, &["config", "user.name", "t"]);
        // Padding keeps the vendor addition out of the reverted hunk's context.
        let pad: String = (0..10).map(|i| format!("int pad{i};\n")).collect();
        let write = |top: &str, bottom: &str| {
            std::fs::write(d.join("spi.c"), format!("{top}{pad}{bottom}")).unwrap();
        };
        write("void release(void) {}\n", "");
        git(d, &["add", "."]);
        git(d, &["commit", "-qm", "base"]);
        let top = "static void spi_cleanup(void) {}\nvoid release(void) { spi_cleanup(); }\n";
        write(top, "");
        git(
            d,
            &["commit", "-qam", "spi: Fix spi device unregister flow"],
        );
        let fix = git(d, &["rev-parse", "HEAD"]);
        write(top, "void vendor(void) {\n\tspi_cleanup();\n}\n");
        git(d, &["commit", "-qam", "[ALPS0001] patchback"]);
        let msg = format!("Revert \"spi: Fix\"\n\nThis reverts commit {fix}.");
        git(d, &["revert", "--no-commit", &fix]);
        git(d, &["commit", "-qm", &msg]);
        let revert = git(d, &["rev-parse", "HEAD"]);
        let excerpt = "spi.c:13:2: error: implicit declaration of function 'spi_cleanup'";
        let lines = diagnose(d, excerpt, None);
        assert!(
            lines[0].starts_with("removes spi_cleanup, still used in 1"),
            "{lines:?}"
        );
        assert!(
            lines[1].contains("spi.c:13") && lines[1].contains("patchback"),
            "{lines:?}"
        );

        // An upstream branch repairs the reverted commit: offered as the fix forward.
        git(d, &["branch", "up", &fix]);
        git(d, &["checkout", "-q", "up"]);
        std::fs::write(d.join("other.c"), "int repaired;\n").unwrap();
        git(d, &["add", "."]);
        let short: String = fix.chars().take(12).collect();
        let body = format!("Fixes: {short} (\"spi: Fix spi device unregister flow\")");
        git(d, &["commit", "-qm", "spi: repair unregister", "-m", &body]);
        git(d, &["checkout", "-q", &revert]);
        let lines = diagnose(d, excerpt, Some("up"));
        let at = lines
            .iter()
            .position(|l| l.starts_with("fix forward"))
            .expect("fix forward");
        assert!(
            lines[at + 1].contains("spi: repair unregister"),
            "{lines:?}"
        );
    }
}
