// Reports: the saved output of integrates, squishes and sweeps, and the views that open them.

use super::*;

impl App {
    /// The newest integrate, squish or sweep report on disk (the fixed per-kind files, written
    /// before the archive existed and still written beside it).
    pub(super) fn newest_report(&self) -> Option<PathBuf> {
        let mut found: Vec<PathBuf> = Vec::new();
        if let Ok(d) = self.integrate_dir() {
            found.push(d.join("report.txt"));
        }
        if let Ok(p) = self.squish_report_path() {
            found.push(p);
        }
        if let Some(d) = self.cat.results_path().and_then(Path::parent) {
            found.push(d.join("sweep-report.txt"));
        }
        found
            .into_iter()
            .filter_map(|p| Some((std::fs::metadata(&p).ok()?.modified().ok()?, p)))
            .max_by_key(|(t, _)| *t)
            .map(|(_, p)| p)
    }

    /// `o`: show the parts of every saved report that concern the selected commit (its own lines
    /// and the detail under them, `archive::sections`), newest report first, or close the report
    /// shown. A commit is found by its own sha and by the shas of the copies an integrate stacked
    /// for it. Reports from before the archive are searched when the archive mentions nothing.
    pub(super) fn toggle_report(&mut self) {
        if self.secure_view.is_some() || self.doc.is_some() {
            self.close_doc();
            return;
        }
        let Some(row) = self.current() else {
            self.say("no commit selected; O lists every report", false);
            return;
        };
        let shas = self.report_shas(&row.sha);
        let short = crate::git::short(&row.sha).to_string();
        let mut text = String::new();
        for e in crate::archive::list(&self.cat.repo) {
            let part = crate::archive::sections(&e.body(), &shas);
            if !part.is_empty() {
                text.push_str(&format!("── {} ──\n{}\n\n", e.label(), part.join("\n")));
            }
        }
        if text.is_empty() {
            if let Some(path) = self.newest_report() {
                let body = std::fs::read_to_string(&path).unwrap_or_default();
                let part = crate::archive::sections(&body, &shas);
                if !part.is_empty() {
                    text = format!("── {} ──\n{}\n", path.display(), part.join("\n"));
                }
            }
        }
        if text.is_empty() {
            self.say(
                format!("no saved report mentions {short}; O lists every report"),
                false,
            );
            return;
        }
        let (view, _) = style_log(&text);
        self.doc = Some((
            format!(" reports on {short}  (o closes, O every report) "),
            view,
        ));
        self.vscroll = 0;
        self.hscroll = 0;
        self.focus = Focus::Diff;
    }

    /// The shas a report may name a commit by: its own and those of the copies integrates stacked
    /// for it (`o`, and the related popup's reports).
    pub(super) fn report_shas(&self, sha: &str) -> Vec<String> {
        let mut shas = vec![sha.to_string()];
        shas.extend(self.stack_copies.get(sha).cloned().unwrap_or_default());
        shas
    }

    /// `O`: every archived report, newest first, in a picker. Typing filters by the label and by
    /// the text inside each report (a sha, a CVE id, a file name); Enter opens one in the right
    /// pane, and leaving it (`h`, Esc, `o`) comes back to the picker with the same search.
    pub(super) fn open_reports_picker(&mut self, query: String, cursor: usize) {
        let entries = crate::archive::list(&self.cat.repo);
        if entries.is_empty() {
            self.say(
                "no saved reports yet: each integrate (I), squish (B) and sweep (S) keeps one",
                false,
            );
            return;
        }
        let items = entries.iter().map(|e| e.label()).collect();
        let haystack = entries.iter().map(|e| e.body().to_lowercase()).collect();
        let mut p = Picker {
            kind: PickerKind::Reports,
            filtered: Vec::new(),
            items,
            checked: Vec::new(),
            cursor,
            query,
            title: None,
            haystack,
        };
        p.refilter();
        self.reports = entries;
        self.picker = Some(p);
    }

    /// Open the report chosen in the `O` picker; leaving it returns to the picker.
    pub(super) fn open_archived(&mut self, i: usize, query: String, cursor: usize) {
        let Some(e) = self.reports.get(i).cloned() else {
            return;
        };
        let (view, _) = style_log(&e.body());
        let title = format!(
            " report  (h to the list, h again back to the reports)  {} ",
            e.label()
        );
        self.doc = Some((title, view));
        self.back_to_reports = Some((query, cursor));
        self.vscroll = 0;
        self.hscroll = 0;
        self.focus = Focus::Diff;
    }

    /// Where the output of the last squish started from the browser is kept (for `o`).
    pub(super) fn squish_report_path(&self) -> Result<PathBuf> {
        Ok(crate::git::common_dir(&self.cat.repo)?
            .join("benos-kernel-tool")
            .join("squish")
            .join("browser-report.txt"))
    }

    /// Close the report shown in the right pane; closing the secure report also lifts its list
    /// filter.
    pub(super) fn close_doc(&mut self) {
        self.doc = None;
        if let Some((query, cursor)) = self.back_to_reports.take() {
            self.open_reports_picker(query, cursor);
        }
        if let Some(at) = self.back_to_related.take() {
            self.open_related_at(at);
        }
        self.vscroll = 0;
        self.focus = Focus::List;
        if self.secure_view.take().is_some() {
            self.filter.only = None;
            let keep = self.current_index();
            self.refilter(keep);
            self.center();
        }
    }
}
