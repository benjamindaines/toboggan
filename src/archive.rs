// The report archive.
//
// Every report a browser job produces (integrate, squish, sweep) is written to its own file in
// `<git-common-dir>/benos-kernel-tool/reports/`, named `<YYYYMMDD-HHMMSS>-<kind>.txt`, in addition to
// the fixed per-kind files that `o` used to open (those keep being written, so nothing that reads
// them changes). The first line of an archived report is a header naming the kind and the job's
// one-line outcome; the job's output follows.
//
// Readers: `O` lists the archive newest first and searches the text of every report; `o` collects
// the parts of the reports that concern the selected commit (`sections`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// One archived report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: PathBuf,
    /// `YYYYMMDD-HHMMSS` (UTC), from the file name.
    pub stamp: String,
    /// `integrate`, `squish` or `sweep`.
    pub kind: String,
    /// The header's outcome line (the job's summary).
    pub summary: String,
}

impl Entry {
    /// `YYYY-MM-DD HH:MM  kind  summary`, the picker line.
    pub fn label(&self) -> String {
        let s = &self.stamp;
        let when = if s.len() == 15 {
            format!(
                "{}-{}-{} {}:{}",
                &s[0..4],
                &s[4..6],
                &s[6..8],
                &s[9..11],
                &s[11..13]
            )
        } else {
            s.clone()
        };
        format!("{when}  {:<9}  {}", self.kind, self.summary)
    }

    /// The report's text, header line left out.
    pub fn body(&self) -> String {
        let text = std::fs::read_to_string(&self.path).unwrap_or_default();
        match text.split_once('\n') {
            Some((first, rest)) if first.starts_with(HEADER) => rest.to_string(),
            _ => text,
        }
    }
}

const HEADER: &str = "toboggan report: ";

/// The archive directory of `repo`.
pub fn dir(repo: &Path) -> Result<PathBuf> {
    Ok(crate::git::common_dir(repo)?
        .join("benos-kernel-tool")
        .join("reports"))
}

/// Archive `text` as a report of `kind` with the one-line `summary`; returns its path.
pub fn keep(repo: &Path, kind: &str, summary: &str, text: &str) -> Result<PathBuf> {
    let dir = dir(repo)?;
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let stamp = crate::export::stamped_dir(Path::new(""))
        .to_string_lossy()
        .into_owned();
    // Two reports in the same second get a numeric suffix rather than overwrite each other.
    let mut path = dir.join(format!("{stamp}-{kind}.txt"));
    let mut n = 1;
    while path.exists() {
        n += 1;
        path = dir.join(format!("{stamp}-{kind}-{n}.txt"));
    }
    let summary = summary.lines().next().unwrap_or_default();
    std::fs::write(&path, format!("{HEADER}{kind}: {summary}\n{text}"))
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

/// Every archived report, newest first.
pub fn list(repo: &Path) -> Vec<Entry> {
    let Ok(dir) = dir(repo) else {
        return Vec::new();
    };
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out: Vec<Entry> = rd
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "txt"))
        .filter_map(|path| {
            let name = path.file_stem()?.to_string_lossy().into_owned();
            // `YYYYMMDD-HHMMSS-kind[-n]`
            let stamp = name.get(..15)?.to_string();
            let kind = name.get(16..)?.split('-').next()?.to_string();
            let first = std::fs::read_to_string(&path)
                .ok()?
                .lines()
                .next()
                .unwrap_or_default()
                .to_string();
            let summary = first
                .strip_prefix(HEADER)
                .and_then(|r| r.split_once(": ").map(|(_, s)| s.to_string()))
                .unwrap_or_default();
            Some(Entry {
                path,
                stamp,
                kind,
                summary,
            })
        })
        .collect();
    out.sort_by(|a, b| b.path.cmp(&a.path));
    out
}

/// The parts of `text` that concern a commit known by any of `shas`: each line that names one of
/// them (by its first 7 characters or more), with the lines indented deeper below it (the detail
/// a report prints under a commit). Parts are separated by an empty line.
pub fn sections(text: &str, shas: &[String]) -> Vec<String> {
    let keys: Vec<&str> = shas
        .iter()
        .filter(|s| s.len() >= 7)
        .map(|s| &s[..7])
        .collect();
    if keys.is_empty() {
        return Vec::new();
    }
    let names = |line: &str| {
        line.split(|c: char| !c.is_ascii_hexdigit())
            .any(|w| w.len() >= 7 && keys.iter().any(|k| w.starts_with(k)))
    };
    let indent = |line: &str| line.len() - line.trim_start().len();
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if !names(lines[i]) {
            i += 1;
            continue;
        }
        if !out.is_empty() {
            out.push(String::new());
        }
        let depth = indent(lines[i]);
        out.push(lines[i].to_string());
        i += 1;
        while i < lines.len() && !lines[i].trim().is_empty() && indent(lines[i]) > depth {
            out.push(lines[i].to_string());
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_commits_sections_are_its_lines_and_the_detail_under_them() {
        let text = "\
replay:
  ok    1111111aaaa first
  DROP  2222222bbbb second
dropped (1), each recorded with its reason:
  2222222bbbb second  (toboggan/x): conflicts: a.c
      conflict: 0 of 1 hunks present, 1 conflict
      see 3333333cccc other
  4444444dddd fourth  (toboggan/x): conflicts: b.c
      conflict: 0 of 1 hunks present
";
        let got = sections(text, &["2222222bbbbffff".to_string()]);
        assert_eq!(
            got,
            [
                "  DROP  2222222bbbb second",
                "",
                "  2222222bbbb second  (toboggan/x): conflicts: a.c",
                "      conflict: 0 of 1 hunks present, 1 conflict",
                "      see 3333333cccc other",
            ]
        );
        // A sha seen only inside another commit's detail names that line alone.
        let got = sections(text, &["3333333cccc".to_string()]);
        assert_eq!(got, ["      see 3333333cccc other"]);
        assert!(sections(text, &["abc".to_string()]).is_empty());
    }

    #[test]
    fn kept_reports_list_newest_first_with_their_summary() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        let ok = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(repo)
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let a = keep(repo, "sweep", "done: 3 commits", "body a\n").unwrap();
        let b = keep(repo, "integrate", "OK: 2 commit(s)\nmore", "body b\n").unwrap();
        let all = list(repo);
        assert_eq!(all.len(), 2);
        // Both written in the same second: both are listed, each under its own kind.
        assert!(all.iter().any(|e| e.path == a && e.kind == "sweep"));
        let eb = all.iter().find(|e| e.path == b).unwrap();
        assert_eq!(eb.kind, "integrate");
        assert_eq!(eb.summary, "OK: 2 commit(s)");
        assert_eq!(eb.body(), "body b\n");
        assert!(eb.label().contains("integrate"));
    }
}
