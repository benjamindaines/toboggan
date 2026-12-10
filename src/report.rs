// Text report over a results file. Prints a per-status count summary and a table of candidates, until
// the browser front-end (gitomic's commit browser, reused) supersedes it. The table is grouped by
// status in triage order: conflicts and build breaks first, since those are what demand attention.

use anyhow::Result;
use std::path::Path;

use crate::catalog::{format_date, Catalog, Filter};
use crate::results::{self, Record, Status};

/// Triage order for grouping: the statuses that need a human come first.
const ORDER: &[Status] = &[
    Status::Conflict,
    Status::BuildBreaks,
    Status::BuildTimeout,
    Status::Builds,
    Status::AlreadyApplied,
    Status::Irrelevant,
    Status::Error,
];

/// Print the summary and table for `results_path`.
pub fn print(results_path: &Path) -> Result<()> {
    let records = results::load_ordered(results_path)?;
    if records.is_empty() {
        println!("no results in {}", results_path.display());
        return Ok(());
    }

    println!("summary ({} candidates):", records.len());
    for status in ORDER {
        let n = records.iter().filter(|r| &r.status == status).count();
        if n > 0 {
            println!("  {:>15}  {}", status.label(), n);
        }
    }
    let fixes_cve = records.iter().filter(|r| !r.cve_fixes.is_empty()).count();
    let introduces_cve = records
        .iter()
        .filter(|r| !r.cve_introduces.is_empty())
        .count();
    let stable_fix = records
        .iter()
        .filter(|r| r.cve_fixes.is_empty() && (r.fixes || r.cc_stable))
        .count();
    if fixes_cve > 0 || introduces_cve > 0 || stable_fix > 0 {
        println!(
            "  {:>15}  {fixes_cve} fix CVE, {introduces_cve} introduce CVE, {stable_fix} stable-fix (no CVE)",
            "security"
        );
    }
    println!();

    // Candidates that introduce a CVE come first and on their own: backporting the root cause of a
    // not-yet-fixed vulnerability is a hazard the triage must see before anything else.
    let intro_rows = sorted_by_triage(&records, |r| !r.cve_introduces.is_empty());
    if !intro_rows.is_empty() {
        println!("== INTRODUCES CVE (hazard) ==");
        for r in &intro_rows {
            // Fixed-width status and subject columns, with the variable-length CVE list last, keep
            // every row aligned.
            println!(
                "  {}  {:<15}  {:<50}  [{}]",
                r.short,
                r.status.label(),
                crate::text::fit(&r.subject, 50),
                r.cve_introduces.join(", ")
            );
        }
        println!();
    }

    // A dedicated view of candidates that fix a CVE, in triage order, so the security-relevant picks are
    // visible regardless of which status bucket they fell into.
    let fix_rows = sorted_by_triage(&records, |r| !r.cve_fixes.is_empty());
    if !fix_rows.is_empty() {
        println!("== FIXES CVE ==");
        for r in &fix_rows {
            // Fixed-width status and subject columns, with the variable-length CVE list last, keep
            // every row aligned.
            println!(
                "  {}  {:<15}  {:<50}  [{}]",
                r.short,
                r.status.label(),
                crate::text::fit(&r.subject, 50),
                r.cve_fixes.join(", ")
            );
        }
        println!();
    }

    for status in ORDER {
        let group: Vec<&Record> = records.iter().filter(|r| &r.status == status).collect();
        if group.is_empty() {
            continue;
        }
        println!("== {} ==", status.label());
        for r in group {
            print_row(r);
        }
        println!();
    }
    Ok(())
}

/// Records matching `pred`, sorted into triage order, for a dedicated security view.
fn sorted_by_triage(records: &[Record], pred: impl Fn(&&Record) -> bool) -> Vec<&Record> {
    let mut v: Vec<&Record> = records.iter().filter(|r| pred(r)).collect();
    v.sort_by_key(|r| order_index(&r.status));
    v
}

/// Position of a status in triage order, for sorting the CVE view.
fn order_index(status: &Status) -> usize {
    ORDER
        .iter()
        .position(|s| s == status)
        .unwrap_or(ORDER.len())
}

/// Display width of the subject column in report rows.
const SUBJECT_WIDTH: usize = 60;

/// A short security tag for a row: an INTRO hazard marker, the fixed CVE ids, or FIX/STABLE for the
/// cheap trailer tier. An introduced CVE is shown even alongside a fix, since it is the warning.
fn security_tag(r: &Record) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if !r.cve_introduces.is_empty() {
        parts.push(format!("INTRO {}", r.cve_introduces.join(", ")));
    }
    if !r.cve_fixes.is_empty() {
        parts.push(r.cve_fixes.join(", "));
    }
    if parts.is_empty() {
        let mut tags = Vec::new();
        if r.fixes {
            tags.push("FIX");
        }
        if r.cc_stable {
            tags.push("STABLE");
        }
        if !tags.is_empty() {
            parts.push(tags.join("+"));
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" | "))
    }
}

/// One table row; a conflict row lists the conflicted files and a build-break row shows the first line
/// of its error excerpt, so the report alone points at the next action.
fn print_row(r: &Record) {
    // The subject is padded to a fixed width so the status and security columns line up whether the
    // subject was truncated or not. Rust width padding counts chars, matching the char-based truncation.
    let mut line = format!(
        "  {}  {:<width$}",
        r.short,
        crate::text::fit(&r.subject, SUBJECT_WIDTH),
        width = SUBJECT_WIDTH
    );
    match r.status {
        Status::Builds => line.push_str(&format!("  ({}s)", r.duration_secs)),
        Status::BuildBreaks => {
            if let Some(code) = r.build_code {
                line.push_str(&format!("  (exit {code})"));
            }
        }
        _ => {}
    }
    if let Some(tag) = security_tag(r) {
        line.push_str(&format!("  [{tag}]"));
    }
    println!("{}", line.trim_end());
    if !r.conflict_files.is_empty() {
        println!("      conflicts: {}", r.conflict_files.join(", "));
    }
    if let Some(e) = &r.verdict {
        for l in e.detail() {
            println!("      {l}");
        }
    }
    if matches!(r.status, Status::BuildBreaks) && !r.error_excerpt.is_empty() {
        if let Some(first) = r.error_excerpt.lines().next() {
            println!("      {first}");
        }
    }
}

/// Print the catalog as the browser's list in text form: the filtered upstream rows nearest the base
/// (or all of them), a base separator, the first history rows, then the frontier and the notable
/// skipped commits.
pub fn print_catalog(
    cat: &Catalog,
    filter: &Filter,
    results: Option<&Path>,
    all: bool,
    above: usize,
    below: usize,
) {
    let swept = cat.rows[..cat.base_index]
        .iter()
        .filter(|r| r.record.is_some())
        .count();
    let short = |s: &str| s.chars().take(12).collect::<String>();
    println!(
        "upstream {} .. base {}: {} commits above the base, {} swept",
        short(&cat.upstream),
        short(&cat.base),
        cat.base_index,
        swept
    );
    match results {
        Some(p) => println!("results: {}", p.display()),
        None => println!("results: none (no run found; every upstream commit shows as not swept)"),
    }
    println!();

    let visible = cat.visible(filter);
    let (up, hist): (Vec<usize>, Vec<usize>) = visible.iter().partition(|&&i| i < cat.base_index);
    let up_shown: &[usize] = if all || up.len() <= above {
        &up
    } else {
        let hidden = up.len() - above;
        println!("  … {hidden} newer upstream commit(s) not shown (--above, --all)");
        &up[hidden..]
    };
    for &i in up_shown {
        print_catalog_row(cat, i);
    }
    println!("  ──── base {} ────", short(&cat.base));
    if !all {
        for &i in hist.iter().take(below) {
            print_catalog_row(cat, i);
        }
    }
    println!();

    match cat.frontier() {
        Some(i) => {
            let r = &cat.rows[i];
            println!(
                "frontier: {}  {}  ({} commit(s) from the base)",
                r.short(),
                crate::text::fit(&r.subject, SUBJECT_WIDTH),
                cat.base_index - i
            );
        }
        None => println!("frontier: none; every upstream commit has a verdict"),
    }
    let skipped = cat.skipped_notable();
    if !skipped.is_empty() {
        let cves = skipped.iter().filter(|&&i| cat.rows[i].fixes_cve()).count();
        let reverts = skipped.iter().filter(|&&i| cat.rows[i].is_revert()).count();
        println!("skipped: {cves} CVE fix(es) and {reverts} revert(s) could not be taken:");
        for &i in &skipped {
            print_catalog_row(cat, i);
        }
    }
}

/// One catalog row: sha, date, status (`-` when not swept, `in tree` below the base), subject, tags.
fn print_catalog_row(cat: &Catalog, i: usize) {
    let r = &cat.rows[i];
    let status = cat.state(i).label();
    let mut line = format!(
        "  {}  {}  {:<15}  {:<width$}",
        r.short(),
        format_date(r.when),
        status,
        crate::text::fit(&r.subject, SUBJECT_WIDTH),
        width = SUBJECT_WIDTH
    );
    let mut parts = Vec::new();
    if !r.cve_introduces.is_empty() {
        parts.push(format!("INTRO {}", r.cve_introduces.join(", ")));
    }
    if !r.cve_fixes.is_empty() {
        parts.push(r.cve_fixes.join(", "));
    }
    let tag = (!parts.is_empty()).then(|| parts.join(" | "));
    let tag = match (tag, r.is_revert()) {
        (Some(t), true) => Some(format!("{t} | REVERT")),
        (None, true) => Some("REVERT".to_string()),
        (t, false) => t,
    };
    if let Some(t) = tag {
        line.push_str(&format!("  [{t}]"));
    }
    println!("{}", line.trim_end());
}

/// The CVE census over a catalog: every CVE an in-tree commit introduces, with its state and what fixes
/// it, worst first; then CVE fixes available upstream for CVEs not introduced in the loaded rows.
pub fn print_cves(cat: &Catalog) {
    use crate::catalog::State;
    let mut rows: Vec<(State, String)> = Vec::new();
    for (cve, f) in cat.cves() {
        if f.introduced_present.is_empty() {
            continue;
        }
        let relevant: Vec<usize> = f
            .introduced_present
            .iter()
            .copied()
            .filter(|&i| !cat.rows[i].irrelevant())
            .collect();
        let intro: Vec<String> = f
            .introduced_present
            .iter()
            .map(|&i| cat.rows[i].short().to_string())
            .collect();
        let (state, how) = if relevant.is_empty() {
            (State::Irrelevant, "introducer not compiled".to_string())
        } else if let Some(&j) = f.fixed_present.first() {
            (
                State::CvePatched,
                format!("fixed in tree by {}", cat.rows[j].short()),
            )
        } else if !f.fix_available.is_empty() && cat.compiled_fixes(f).is_empty() {
            // The fixes touch no compiled file, so the vulnerable code is not built either.
            (
                State::Irrelevant,
                format!(
                    "fix upstream {} touches no compiled file: not built here",
                    cat.rows[f.fix_available[0]].short()
                ),
            )
        } else if !f.fix_available.is_empty() {
            let fixes: Vec<String> = cat
                .compiled_fixes(f)
                .iter()
                .map(|&j| format!("{} [{}]", cat.rows[j].short(), cat.state(j).label()))
                .collect();
            (
                State::CveOnTree,
                format!("fix upstream: {}", fixes.join(", ")),
            )
        } else {
            (State::CveToRevert, "no fix in range: revert".to_string())
        };
        rows.push((
            state,
            format!(
                "{:<9} {cve:<16} introduced by {}  {how}",
                state.label(),
                intro.join(",")
            ),
        ));
    }
    // Introducers deeper in the history than the rows read, found by the survey.
    for (cve, sha, state) in cat.tree_cves_open() {
        let f = cat.cve_facts(&cve);
        if f.is_some_and(|f| !f.introduced_present.is_empty()) {
            continue;
        }
        let how = match state {
            State::CveOnTree => {
                let fixes: Vec<String> = f
                    .map(|f| cat.compiled_fixes(f))
                    .unwrap_or_default()
                    .iter()
                    .map(|&j| format!("{} [{}]", cat.rows[j].short(), cat.state(j).label()))
                    .collect();
                format!("fix upstream: {}", fixes.join(", "))
            }
            _ => "no fix in range: revert".to_string(),
        };
        rows.push((
            state,
            format!(
                "{:<9} {cve:<16} introduced by {} (deep in history)  {how}",
                state.label(),
                crate::git::short(&sha)
            ),
        ));
    }
    rows.sort();
    println!("CVEs introduced by commits in the tree ({}):", rows.len());
    for (_, line) in &rows {
        println!("  {line}");
    }
    let mut open: Vec<String> = Vec::new();
    for (cve, f) in cat.cves() {
        if f.introduced_present.is_empty()
            && f.fixed_present.is_empty()
            && !f.fix_available.is_empty()
        {
            let fixes: Vec<String> = f
                .fix_available
                .iter()
                .map(|&j| format!("{} [{}]", cat.rows[j].short(), cat.state(j).label()))
                .collect();
            open.push(format!("  {cve:<16} {}", fixes.join(", ")));
        }
    }
    if !open.is_empty() {
        println!();
        println!(
            "CVE fixes upstream whose introducer is not among the loaded rows ({}):",
            open.len()
        );
        for l in &open {
            println!("{l}");
        }
    }
}
