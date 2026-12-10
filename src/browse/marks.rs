// Marks: which commits the next export, integrate or squish picks or reverts, and the keys that set
// them.

use super::*;

impl App {
    /// Mark the selected commit and step on in the direction the cursor last moved (`mark_step`).
    /// Without a forced direction (Space) the commit is marked for the change it does not have
    /// yet: a commit not in the tree as a pick, a commit in
    /// the tree as a revert. A commit already marked keeps its mark, so holding Space over a
    /// stretch that holds marks extends the selection without inverting it; `u` unmarks the
    /// selected commit and `U` takes back the last change, where a run of Space presses (key
    /// repeat, `SPACE_RUN` apart at most) counts as one change. A forced direction (`r`) re-marks
    /// a commit marked the other way.
    pub(super) fn mark_current(&mut self, force: Option<Direction>) {
        let Some(r) = self.current() else { return };
        let sha = r.sha.clone();
        let present = r.present();
        let idx = self.current_index();
        // Whether this press continues a run of Space presses whose marks are the newest change.
        let joins = force.is_none()
            && self.space_run.is_some_and(|(at, depth)| {
                at.elapsed() <= SPACE_RUN && depth == self.mark_undo.len()
            });
        let dir = match force {
            Some(d) => d,
            None if self.marks.contains_key(&sha) => {
                if joins || self.space_run.is_none() {
                    self.space_run = Some((Instant::now(), self.mark_undo.len()));
                }
                self.step(self.mark_step);
                return;
            }
            None if present => Direction::Revert,
            None => Direction::Pick,
        };
        if self.set_marks(vec![(sha, Some(dir))]) > 0 {
            if joins && self.mark_undo.len() >= 2 {
                let last = self.mark_undo.pop().unwrap_or_default();
                if let Some(run) = self.mark_undo.last_mut() {
                    run.extend(last);
                }
            }
            if idx.and_then(|i| self.cat.resolve_relevance(i)) == Some(false) {
                self.say(
                    "marked, but it touches no file this build compiles (no effect on the device)",
                    true,
                );
            } else if dir == Direction::Revert {
                self.say("marked to REVERT: it is in the tree and comes out", false);
            }
        }
        self.space_run = force
            .is_none()
            .then(|| (Instant::now(), self.mark_undo.len()));
        self.step(self.mark_step);
    }

    /// `u`: unmark the selected commit and step on the way the cursor last moved.
    pub(super) fn unmark_current(&mut self) {
        let Some(sha) = self.current().map(|r| r.sha.clone()) else {
            return;
        };
        self.set_marks(vec![(sha, None)]);
        self.step(self.mark_step);
    }

    /// Apply `changes` (each commit and its new mark, `None` to unmark) to the mark set as one
    /// change `U` can undo; returns how many marks actually changed. Every key that edits the
    /// marks goes through here.
    pub(super) fn set_marks(&mut self, changes: Vec<(String, Option<Direction>)>) -> usize {
        let mut undo = Vec::new();
        for (sha, dir) in changes {
            let before = self.marks.get(&sha).copied();
            if before == dir {
                continue;
            }
            match dir {
                Some(d) => self.marks.insert(sha.clone(), d),
                None => self.marks.remove(&sha),
            };
            undo.push((sha, before));
        }
        let n = undo.len();
        if n > 0 {
            self.mark_undo.push(undo);
            self.after_mark_change();
        }
        n
    }

    /// `U`: undo the last mark change (one run of Space presses, one `r` or `u`, or an accepted
    /// secure offer), and put the cursor on the first commit it concerned.
    pub(super) fn undo_marks(&mut self) {
        let Some(undo) = self.mark_undo.pop() else {
            self.say("no mark change to undo", false);
            return;
        };
        let n = undo.len();
        let first = undo.first().map(|(sha, _)| sha.clone());
        for (sha, before) in undo {
            match before {
                Some(d) => self.marks.insert(sha, d),
                None => self.marks.remove(&sha),
            };
        }
        self.after_mark_change();
        if let Some(i) = first.and_then(|sha| self.cat.rows.iter().position(|r| r.sha == sha)) {
            self.land_on(i, String::new());
        }
        self.say(
            format!("undid {n} mark change(s); {} marked", self.marks.len()),
            false,
        );
    }

    /// The marked commits.
    pub fn marks(&self) -> &HashMap<String, Direction> {
        &self.marks
    }

    /// Redraw what shows the marks outside the list: the secure report's mark column.
    pub(super) fn after_mark_change(&mut self) {
        let Some(r) = &self.secure_view else { return };
        let shas = r.shas();
        let marked = shas.iter().filter(|s| self.marks.contains_key(*s)).count();
        let body = r.text_with(|e| {
            match self.marks.get(&e.sha) {
                Some(Direction::Pick) => "[+]",
                Some(Direction::Revert) => "[-]",
                None => "[ ]",
            }
            .to_string()
        });
        let text = format!(
            "marked {marked} of {} commit(s): [+] pick, [-] revert, [ ] not marked\n{body}",
            shas.len()
        );
        let (view, _) = style_log(&text);
        self.doc = Some((" secure report  (w closes) ".to_string(), view));
    }
}
