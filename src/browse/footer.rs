// The bottom bar's key hints: the colour of each key by what it can do now.

use super::*;

impl App {
    /// The colour of key hint `key` in the bottom bar: a pulse while its job runs, the toggle
    /// colours for `W`, `V` lit while integrated work waits to be merged (`finalize_due`), grey
    /// when unavailable, else white.
    pub(super) fn key_style(&self, key: &str) -> Style {
        if key == "W" {
            return self.daemon_key_style();
        }
        if key == "V" && self.finalize_due() {
            return Style::new()
                .fg(Color::LightGreen)
                .add_modifier(Modifier::BOLD);
        }
        if self.key_running(key) {
            return Style::new().fg(pulse_colour(pulse_level(now_ms())));
        }
        if self.key_unavailable(key) {
            Style::new().fg(Color::DarkGray)
        } else {
            Style::new().fg(Color::White)
        }
    }

    /// Whether the list's base carries integrated work the checked-out branch does not hold yet:
    /// the base is a descendant of HEAD, as after an integrate that kept working on its result
    /// (`K`, automatic after a green `I`). The overview (`V`) is where that work is merged, so its
    /// key is lit. Read from git at most every few seconds and whenever the base changes.
    pub(super) fn finalize_due(&self) -> bool {
        let mut cache = self.finalize.borrow_mut();
        let fresh = cache
            .0
            .is_some_and(|at| at.elapsed() < Duration::from_secs(3));
        if fresh && cache.1 == self.cat.base {
            return cache.2;
        }
        let repo = &self.cat.repo;
        let due = crate::git::head(repo).is_ok_and(|head| {
            head != self.cat.base
                && crate::git::is_ancestor(repo, &head, &self.cat.base).unwrap_or(false)
        });
        *cache = (Some(Instant::now()), self.cat.base.clone(), due);
        due
    }

    /// Whether the job behind key hint `key` is running now (its hint pulses, as the secure
    /// worker's does).
    pub(super) fn key_running(&self, key: &str) -> bool {
        if matches!(key, "S" | "J") && self.sweep_running() {
            return true;
        }
        let Some(job) = self.job.as_ref().filter(|j| j.status.is_none()) else {
            return false;
        };
        matches!(
            (key, job.kind),
            ("S", JobKind::Sweep)
                | ("I", JobKind::Squish { integrate: true })
                | ("B", JobKind::Squish { integrate: false })
        )
    }

    /// Whether the key hint `key` has nothing it can act on now (drawn grey in the bottom bar).
    /// Every other hint is drawn white: available is the default. Only a real precondition
    /// greys a key (no row, no marks, no report, no build command, no branch to act on); a key
    /// that merely has nothing new behind it stays white.
    pub(super) fn key_unavailable(&self, key: &str) -> bool {
        let no_row = self.current().is_none();
        match key {
            "l" | "space" | "r" => no_row,
            "v" => !self.current_has_log() && !self.log_shown(),
            "X" => !self.current_conflicts(),
            "o" => self.current().is_none() && self.doc.is_none(),
            "O" => crate::archive::list(&self.cat.repo).is_empty(),
            "f" => self.cat.frontier().is_none(),
            "p" => self.cat.last_processed().is_none(),
            "n/N" => self.skipped.is_empty(),
            "t/T" => self.cat.tree_cves_open().is_empty(),
            "h" => self
                .current_index()
                .is_none_or(|i| self.cat.related(i).is_empty()),
            "w" => {
                self.secure_view.is_none()
                    && !crate::secure::dir(&self.cat.repo)
                        .is_ok_and(|d| d.join("report.txt").exists())
            }
            "c" => !self.cat.has_cves() && !self.filter.cve_only,
            "R" => !self.cat.has_compiled(),
            "x" => self.filter_label().is_empty(),
            "u" => self
                .current()
                .is_none_or(|r| !self.marks.contains_key(&r.sha)),
            "U" => self.mark_undo.is_empty(),
            "P" | "E" => self.marks.is_empty(),
            "I" => {
                self.build_cmd.is_none()
                    || (self.marks.is_empty() && self.secure_offer().is_empty())
            }
            "S" => self.build_cmd.is_none(),
            // M merges a result or integrates batches first (docs/verbs.md M1, M2).
            "M" => !self.has_side_branches() && !self.chain.as_ref().is_some_and(|(_, n)| *n > 0),
            "B" => !self.has_side_branches(),
            "J" => self.sweep.is_none(),
            _ => false,
        }
    }

    /// Whether any batch exists (what `B` squishes, docs/verbs.md S1). Read from git at most
    /// every few seconds, since the bottom bar is drawn several times a second while something
    /// pulses.
    pub(super) fn has_side_branches(&self) -> bool {
        let (at, known) = self.side_branches.get();
        if let (Some(at), Some(known)) = (at, known) {
            if at.elapsed() < Duration::from_secs(3) {
                return known;
            }
        }
        let any = crate::git::for_each_ref(
            &self.cat.repo,
            "%(refname:short)",
            &[crate::gate::ns::full(crate::gate::ns::BRANCH_PREFIX).trim_end_matches('/')],
        )
        .is_ok_and(|refs| refs.iter().any(|r| crate::gate::ns::is_batch(r)));
        self.side_branches.set((Some(Instant::now()), Some(any)));
        any
    }
}
