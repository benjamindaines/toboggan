// The related popup (`h` at the list's left edge): what is known around the selected commit.

use super::*;

/// One line of the related popup, in section order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RelLine {
    Heading(String),
    /// Enter shows every commit of the popup, and the commit itself, in the list at once.
    ShowAll(usize),
    /// A CVE the commit fixes or introduces, as text.
    Cve(String),
    /// A related commit, by its index in `App::related`.
    Commit(usize),
    /// A saved report that mentions the commit, by its index in `App::rel_reports`.
    Report(usize),
    /// The files heading with the count; Enter expands or collapses the list.
    Files(usize),
    File(String),
}

/// What the related popup was opened on, kept while it is open.
#[derive(Debug, Default)]
pub(super) struct RelState {
    lines: Vec<RelLine>,
    reports: Vec<crate::archive::Entry>,
    /// The files section is expanded (kept while the popup is reopened on the same commit).
    files_open: bool,
    /// The commit it describes.
    sha: String,
}

impl App {
    /// `h` at the list's left edge: what is known around the selected commit, in sections. CVEs
    /// it fixes or introduces; commits related to it through those CVEs (upstream fixes, fixes in
    /// the tree, introducing commits: Enter goes to one, Space marks it); saved reports that
    /// mention it (Enter opens one, `h` there comes back); the files it touches (collapsed,
    /// Enter on the heading expands them).
    pub(super) fn open_related_picker(&mut self) {
        // The cursor starts on the first line that is not a section heading.
        let first = self.current().map(|r| r.sha.clone());
        self.open_related_at(0);
        let Some(rel) = self.rel.as_ref().filter(|r| Some(&r.sha) == first.as_ref()) else {
            return;
        };
        let at = rel
            .lines
            .iter()
            .position(|l| !matches!(l, RelLine::Heading(_)))
            .unwrap_or(0);
        if let Some(p) = self
            .picker
            .as_mut()
            .filter(|p| p.kind == PickerKind::Related)
        {
            p.cursor = at;
        }
    }

    /// `open_related_picker` with the cursor on line `cursor`.
    pub(super) fn open_related_at(&mut self, cursor: usize) {
        let Some(i) = self.current_index() else {
            return;
        };
        let row = &self.cat.rows[i];
        let sha = row.sha.clone();
        let mut cves: Vec<String> = row.cve_fixes.iter().map(|c| format!("fixes {c}")).collect();
        cves.extend(row.cve_introduces.iter().map(|c| format!("introduces {c}")));
        self.related = self.cat.related(i);
        // The commits its newest integrate diagnosis names (`why`): what still uses what a revert
        // removes, the upstream repairs to pick instead, the tree's fixes to revert with it.
        let named = self.diagnosis_commits(&sha);
        let through_cves = self.related.len();
        self.related.extend(named);
        let shas = self.report_shas(&sha);
        let reports: Vec<crate::archive::Entry> = crate::archive::list(&self.cat.repo)
            .into_iter()
            .filter(|e| !crate::archive::sections(&e.body(), &shas).is_empty())
            .collect();
        let files = crate::git::changed_paths(&self.cat.repo, &sha).unwrap_or_default();
        let files_open = self
            .rel
            .as_ref()
            .is_some_and(|r| r.sha == sha && r.files_open);
        if cves.is_empty() && self.related.is_empty() && reports.is_empty() && files.is_empty() {
            self.say(
                "nothing related: no CVE, related commit, report or file",
                false,
            );
            return;
        }
        let mut lines = Vec::new();
        if !cves.is_empty() {
            lines.push(RelLine::Heading("CVEs".into()));
            lines.extend(cves.into_iter().map(RelLine::Cve));
        }
        if !self.related.is_empty() {
            lines.push(RelLine::ShowAll(self.related.len() + 1));
        }
        if through_cves > 0 {
            lines.push(RelLine::Heading("Related commits".into()));
            lines.extend((0..through_cves).map(RelLine::Commit));
        }
        if self.related.len() > through_cves {
            lines.push(RelLine::Heading("Named by its integrate diagnosis".into()));
            lines.extend((through_cves..self.related.len()).map(RelLine::Commit));
        }
        if !reports.is_empty() {
            lines.push(RelLine::Heading("Reports that mention it".into()));
            lines.extend((0..reports.len()).map(RelLine::Report));
        }
        if !files.is_empty() {
            lines.push(RelLine::Files(files.len()));
            if files_open {
                lines.extend(files.iter().cloned().map(RelLine::File));
            }
        }
        let n = lines.len();
        let title = format!(
            " Around {}  (Enter go to / open / expand, Space mark, h or Esc close) ",
            row.short()
        );
        self.rel = Some(RelState {
            lines,
            reports,
            files_open,
            sha,
        });
        self.picker = Some(Picker {
            haystack: Vec::new(),
            kind: PickerKind::Related,
            items: vec![String::new(); n],
            checked: vec![false; n],
            filtered: (0..n).collect(),
            cursor: cursor.min(n.saturating_sub(1)),
            query: String::new(),
            title: Some(title),
        });
    }

    /// Enter or Space on line `at` of the related popup.
    pub(super) fn related_act(&mut self, at: usize, enter: bool) {
        let Some(line) = self.rel.as_ref().and_then(|r| r.lines.get(at)).cloned() else {
            return;
        };
        match line {
            RelLine::Commit(k) => {
                let Some(r) = self.related.get(k).cloned() else {
                    return;
                };
                let msg = format!("{} {}", r.why, crate::git::short(&r.sha));
                if enter {
                    self.picker = None;
                    self.go_to_sha(r.sha, msg);
                } else if let Some(i) = r.idx {
                    // Space marks the related commit in place: the list follows it so the mark
                    // lands on that row, and the popup stays open for the next one.
                    self.land_on(i, msg);
                    self.mark_current(None);
                } else {
                    self.say("not read yet: Enter goes to it, then Space marks it", false);
                }
            }
            RelLine::Report(k) if enter => {
                let Some(e) = self.rel.as_ref().and_then(|r| r.reports.get(k)).cloned() else {
                    return;
                };
                self.picker = None;
                let (view, _) = style_log(&e.body());
                let title = format!(
                    " report  (h to the list, h again back to the popup)  {} ",
                    e.label()
                );
                self.doc = Some((title, view));
                self.back_to_related = Some(at);
                self.vscroll = 0;
                self.hscroll = 0;
                self.focus = Focus::Diff;
            }
            RelLine::ShowAll(_) => self.show_related_in_list(),
            RelLine::Files(_) if enter => {
                if let Some(r) = self.rel.as_mut() {
                    r.files_open = !r.files_open;
                }
                self.open_related_at(at);
            }
            _ => {}
        }
    }

    /// One related-popup line for line `i`, by kind.
    pub(super) fn rel_line_view(&self, i: usize) -> Line<'static> {
        let Some(rel) = self.rel.as_ref() else {
            return Line::from("");
        };
        let dim = Style::new().fg(Color::DarkGray);
        match rel.lines.get(i) {
            Some(RelLine::Heading(h)) => Line::from(Span::styled(
                format!("── {h} ──"),
                Style::new().add_modifier(Modifier::BOLD),
            )),
            Some(RelLine::Cve(c)) => Line::from(format!("  {c}")),
            Some(RelLine::ShowAll(n)) => Line::from(Span::styled(
                format!("▶ show all {n} in the list (this one and every commit below; x clears)"),
                Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            )),
            Some(RelLine::Commit(k)) => match self.related.get(*k) {
                Some(r) => self.related_line(r),
                None => Line::from(""),
            },
            Some(RelLine::Report(k)) => match rel.reports.get(*k) {
                Some(e) => Line::from(format!("  {}", e.label())),
                None => Line::from(""),
            },
            Some(RelLine::Files(n)) => Line::from(Span::styled(
                format!(
                    "── Files touched ({n}) {} ──",
                    if rel.files_open {
                        "Enter collapses"
                    } else {
                        "Enter expands"
                    }
                ),
                Style::new().add_modifier(Modifier::BOLD),
            )),
            Some(RelLine::File(f)) => Line::from(Span::styled(format!("  {f}"), dim)),
            None => Line::from(""),
        }
    }

    /// One related-popup line: mark, in-tree glyph, sha, state, how it relates, subject.
    pub(super) fn related_line(&self, r: &crate::catalog::Related) -> Line<'static> {
        let mark = match self.marks.get(&r.sha) {
            Some(Direction::Pick) => "+",
            Some(Direction::Revert) => "-",
            None => " ",
        };
        match r.idx {
            Some(i) => {
                let row = &self.cat.rows[i];
                let st = self.cat.state(i);
                Line::from(vec![
                    Span::raw(format!("{mark} {} ", self.tree_cell(row))),
                    Span::styled(
                        format!("{}  {:<8} ", row.short(), st.label()),
                        state_style(st),
                    ),
                    Span::styled(format!("{:<34}", r.why), Style::new().fg(Color::Cyan)),
                    Span::raw(row.subject.clone()),
                ])
            }
            None => Line::from(vec![
                Span::raw(format!("{mark} {} ", tree_glyph(true))),
                Span::raw(format!("{}  {:<8} ", crate::git::short(&r.sha), "tree")),
                Span::styled(format!("{:<34}", r.why), Style::new().fg(Color::Cyan)),
                Span::styled(
                    "(deeper in history than read so far)",
                    Style::new().fg(Color::DarkGray),
                ),
            ]),
        }
    }

    /// The commits named in the newest integrate diagnosis of `sha` (`StackRecord::diagnosis`),
    /// each with the part of the diagnosis that names it, in the order named, once each. Short
    /// shas are matched against the rows read so far, then resolved in the repository.
    pub(super) fn diagnosis_commits(&self, sha: &str) -> Vec<crate::catalog::Related> {
        let Some(st) = self.stack.get(sha) else {
            return Vec::new();
        };
        let mut why = String::from("named by the diagnosis");
        let mut named: Vec<(String, String)> = Vec::new();
        for line in &st.diagnosis {
            if !line.starts_with(' ') {
                why = if line.starts_with("removes ") {
                    "still uses what it removes".into()
                } else if line.starts_with("fix forward") {
                    "fix forward: pick instead".into()
                } else if line.starts_with("the tree carries fixes") {
                    "tree fix of it: revert with it".into()
                } else {
                    "named by the diagnosis".into()
                };
                continue;
            }
            for word in line.split(|c: char| !c.is_ascii_hexdigit()) {
                if word.len() >= 12
                    && word.len() <= 40
                    && !named.iter().any(|(s, _)| s == word)
                    && !sha.starts_with(word)
                {
                    named.push((word.to_string(), why.clone()));
                }
            }
        }
        let shorts: Vec<String> = named.iter().map(|(s, _)| s.clone()).collect();
        let full = crate::git::resolve_shorts(&self.cat.repo, &shorts).unwrap_or_default();
        let mut out: Vec<crate::catalog::Related> = Vec::new();
        for (short, why) in named {
            let Some(full) = full.get(&short) else {
                continue;
            };
            if out.iter().any(|r| &r.sha == full) || self.related.iter().any(|r| &r.sha == full) {
                continue;
            }
            out.push(crate::catalog::Related {
                why,
                sha: full.clone(),
                idx: self.cat.rows.iter().position(|r| &r.sha == full),
            });
        }
        out
    }

    /// The popup's "show all" line: the list shows only the selected commit and every commit the
    /// popup lists (`Filter::only`, cleared by `x`), history read down to the ones not read yet,
    /// so they can be marked side by side. A finished job view beside the list stays open.
    pub(super) fn show_related_in_list(&mut self) {
        let Some(rel) = self.rel.as_ref() else {
            return;
        };
        let own = rel.sha.clone();
        let mut set: std::collections::BTreeSet<String> =
            self.related.iter().map(|r| r.sha.clone()).collect();
        set.insert(own.clone());
        let mut missing = 0;
        for sha in &set {
            if !self.cat.rows.iter().any(|r| &r.sha == sha)
                && !matches!(self.cat.load_until(sha), Ok(Some(_)))
            {
                missing += 1;
            }
        }
        self.picker = None;
        let n = set.len() - missing;
        self.filter.only = Some(set);
        let keep = self.cat.rows.iter().position(|r| r.sha == own);
        self.refilter(keep);
        self.center();
        self.focus = Focus::List;
        let note = if missing > 0 {
            format!("; {missing} not found in the history")
        } else {
            String::new()
        };
        self.say(
            format!("showing {n} related commit(s){note}: Space marks, x shows everything again"),
            false,
        );
    }
}
