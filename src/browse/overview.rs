// The overview (`V`): the score of the work, the attic, the integrate waves, and the branches
// waiting to be finalized, with the actions that finish them. The branch and attic data come from
// `crate::overview::gather`, which `toboggan overview` prints as well; the score and the waves come
// from the browser's integrate history (`integrate::load_all_records`) and the list's CVE census.
//
// Top to bottom: the score line; the attic as cells in as many columns as the width allows, each
// with the disk its run directory holds; one row per integrate wave; one row per live `toboggan/*`
// branch; and, last, the newest squish result, which carries everything before it. `▲` is a pick,
// `▼` a revert; long rows compress to counts. Selection holds one kind at a time (attic cells or
// branches) until it is cleared.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

use super::*;

/// Waves shown at most; older ones are counted on one line.
const WAVES_SHOWN: usize = 6;

/// The overview popup.
pub(super) struct OverviewView {
    data: crate::overview::Overview,
    score: Score,
    /// Integrate passes, oldest first.
    waves: Vec<Wave>,
    /// Indices into `data.branches` in screen order (oldest first); `bottom` is drawn last.
    rows: Vec<usize>,
    bottom: Option<usize>,
    /// What `j`/`k` move over, in screen order: attic cells, then branch rows, then the bottom.
    items: Vec<Item>,
    cursor: usize,
    /// Selected positions in `items`, all of one kind.
    selected: BTreeSet<usize>,
    confirm: Option<Confirm>,
    /// Upstream commits that fix a CVE, by sha, with the CVEs they fix (for colour and the score).
    cve_fix: HashMap<String, Vec<String>>,
    /// Each attic entry's size once measured, and the measurement still running.
    sizes: RefCell<(Vec<Option<u64>>, Option<Receiver<Vec<u64>>>)>,
    /// Attic columns of the last drawing (for moving through the grid).
    cols: Cell<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Item {
    Attic(usize),
    Branch(usize),
}

impl Item {
    fn is_attic(self) -> bool {
        matches!(self, Item::Attic(_))
    }
}

/// What `M` (docs/verbs.md, Merge) will do once `y` confirms it.
#[derive(Clone, Debug)]
pub(super) enum MergeAction {
    /// M1: the newest result is built, holds every batch and descends from the work branch.
    Result(String),
    /// M2: integrate strictly first, then merge the result if it builds.
    IntegrateFirst,
}

/// An overview action that asks first.
#[derive(Clone)]
enum Confirm {
    Merge(MergeAction),
    Retire(String),
    Reclaim(Vec<crate::overview::Attic>),
}

/// The counts on the score line.
#[derive(Default)]
struct Score {
    /// Distinct CVEs fixed by commits an integrate built.
    cves_fixed: usize,
    /// CVEs open in the tree (`Catalog::tree_cves_open`); `None` without a CVE index.
    cves_open: Option<usize>,
    reverts: usize,
    /// Commits whose newest integrate outcome is a drop.
    breaks: usize,
    conflicts: usize,
}

/// One integrate pass: the base it replayed onto and the commits it built, in order.
struct Wave {
    base: String,
    built: Vec<(Option<String>, Direction)>,
}

/// Split the integrate history (oldest first, passes appended one after another) into passes: a
/// pass ends where the base changes or a commit comes round again.
fn waves(records: &[crate::integrate::StackRecord]) -> Vec<Wave> {
    use crate::integrate::Outcome;
    let mut out: Vec<Wave> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for r in records {
        let key = r.source.clone().unwrap_or_else(|| r.commit.clone());
        let fresh = out.last().is_some_and(|w| w.base == r.base) && !seen.contains(&key);
        if !fresh {
            seen.clear();
            out.push(Wave {
                base: r.base.clone(),
                built: Vec::new(),
            });
        }
        seen.insert(key);
        if r.outcome == Outcome::Built {
            let w = out.last_mut().expect("pushed above");
            w.built
                .push((r.source.clone(), r.direction.unwrap_or(Direction::Pick)));
        }
    }
    out
}

/// The score from the integrate history: CVEs fixed by built commits, reverts built, and the
/// commits whose newest outcome is a drop.
fn score(
    records: &[crate::integrate::StackRecord],
    cve_fix: &HashMap<String, Vec<String>>,
) -> Score {
    use crate::integrate::Outcome;
    let mut newest: HashMap<String, Outcome> = HashMap::new();
    let mut cves: HashSet<&str> = HashSet::new();
    let mut reverts: HashSet<&str> = HashSet::new();
    for r in records {
        let key = r.source.clone().unwrap_or_else(|| r.commit.clone());
        newest.insert(key, r.outcome);
        if r.outcome != Outcome::Built {
            continue;
        }
        let Some(src) = r.source.as_deref() else {
            continue;
        };
        match r.direction {
            Some(Direction::Revert) => {
                reverts.insert(src);
            }
            _ => cves.extend(cve_fix.get(src).into_iter().flatten().map(String::as_str)),
        }
    }
    let count = |o: Outcome| newest.values().filter(|&&v| v == o).count();
    Score {
        cves_fixed: cves.len(),
        cves_open: None,
        reverts: reverts.len(),
        breaks: count(Outcome::Breaks),
        conflicts: count(Outcome::Conflict),
    }
}

/// The colour of one triangle: a pick fixing a CVE as the list shows CVE fixes, other picks green,
/// reverts magenta.
fn tri_style(m: &(Option<String>, Direction), cve_fix: &HashMap<String, Vec<String>>) -> Style {
    match m.1 {
        Direction::Revert => Style::new().fg(Color::Magenta),
        Direction::Pick if m.0.as_ref().is_some_and(|s| cve_fix.contains_key(s)) => {
            state_style(State::CveFix)
        }
        Direction::Pick => Style::new().fg(Color::Green),
    }
}

/// `marks` as triangles in at most `width` columns: one each when they fit, otherwise one count
/// per colour (`▲×37`).
fn triangles(
    marks: &[(Option<String>, Direction)],
    width: usize,
    cve_fix: &HashMap<String, Vec<String>>,
) -> Vec<Span<'static>> {
    if marks.len() <= width {
        return marks
            .iter()
            .map(|m| {
                let t = if m.1 == Direction::Revert {
                    "▼"
                } else {
                    "▲"
                };
                Span::styled(t, tri_style(m, cve_fix))
            })
            .collect();
    }
    let cve = marks
        .iter()
        .filter(|m| m.1 == Direction::Pick && m.0.as_ref().is_some_and(|s| cve_fix.contains_key(s)))
        .count();
    let reverts = marks.iter().filter(|m| m.1 == Direction::Revert).count();
    let picks = marks.len() - cve - reverts;
    let mut out = Vec::new();
    for (n, glyph, style) in [
        (cve, "▲", state_style(State::CveFix)),
        (picks, "▲", Style::new().fg(Color::Green)),
        (reverts, "▼", Style::new().fg(Color::Magenta)),
    ] {
        if n > 0 {
            if !out.is_empty() {
                out.push(Span::raw(" "));
            }
            out.push(Span::styled(format!("{glyph}×{n}"), style));
        }
    }
    out
}

/// A section rule: `── title ──────` across `width` columns.
fn rule(title: &str, hint: &str, width: usize) -> Line<'static> {
    let dim = Style::new().fg(Color::DarkGray);
    let mut text = format!("── {title} ");
    if !hint.is_empty() {
        text.push_str(&format!("── {hint} "));
    }
    let used = text.chars().count();
    text.push_str(&"─".repeat(width.saturating_sub(used)));
    Line::from(Span::styled(text, dim))
}

/// The starting point as written, a full sha shortened.
fn origin_name(origin: &str) -> String {
    if origin.len() == 40 && origin.bytes().all(|b| b.is_ascii_hexdigit()) {
        crate::git::short(origin).to_string()
    } else {
        origin.to_string()
    }
}

/// `n` as `+n`.
fn plus(n: usize) -> String {
    format!("+{n}")
}

impl App {
    /// `V`: gather the state and open the overview (again, after an action, on the same item).
    pub(super) fn open_overview(&mut self) {
        let cursor = self.overview.as_ref().map_or(0, |v| v.cursor);
        let data = match crate::overview::gather(&self.cat.repo, self.origin.as_deref()) {
            Ok(d) => d,
            Err(e) => {
                self.say(format!("could not read the state of the work: {e:#}"), true);
                return;
            }
        };
        let cve_fix: HashMap<String, Vec<String>> = self
            .cat
            .rows
            .iter()
            .filter(|r| r.fixes_cve())
            .map(|r| (r.sha.clone(), r.cve_fixes.clone()))
            .collect();
        let records = self
            .integrate_dir()
            .map(|d| crate::integrate::load_all_records(&d))
            .unwrap_or_default();
        let mut score = score(&records, &cve_fix);
        if self.cat.has_cves() {
            score.cves_open = Some(self.cat.tree_cves_open().len());
        }
        let waves = waves(&records);
        // The bottom line is the newest squish result (each one carries those before it); the
        // integrated chain only marks where the list works, so it is shown there when no squish
        // result is live.
        let chain = crate::gate::ns::CHAIN;
        let bottom = data
            .branches
            .iter()
            .position(|b| crate::gate::ns::is_result(&b.name))
            .or_else(|| data.branches.iter().position(|b| b.name == chain));
        let rows: Vec<usize> = (0..data.branches.len())
            .rev()
            .filter(|&i| Some(i) != bottom && data.branches[i].name != chain)
            .collect();
        let mut items: Vec<Item> = (0..data.attic.len()).map(Item::Attic).collect();
        items.extend(rows.iter().map(|&i| Item::Branch(i)));
        items.extend(bottom.map(Item::Branch));
        let dirs: Vec<Option<PathBuf>> = data.attic.iter().map(|a| a.dir.clone()).collect();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let sizes = dirs
                .iter()
                .map(|d| d.as_deref().map_or(0, crate::reset::du))
                .collect();
            let _ = tx.send(sizes);
        });
        let n_attic = data.attic.len();
        // Reopened after an action: the cursor stays where it was, the selection is cleared.
        let cursor = if self.overview.is_some() {
            cursor.min(items.len().saturating_sub(1))
        } else {
            // First opened: on the bottom line, the branch most likely to be merged.
            items.len().saturating_sub(1)
        };
        self.overview = Some(OverviewView {
            data,
            score,
            waves,
            rows,
            bottom,
            items,
            cursor,
            selected: BTreeSet::new(),
            confirm: None,
            cve_fix,
            sizes: RefCell::new((vec![None; n_attic], Some(rx))),
            cols: Cell::new(1),
        });
    }

    /// Whether the overview is still measuring the attic (the screen redraws while it does).
    pub(super) fn overview_sizing(&self) -> bool {
        self.overview
            .as_ref()
            .is_some_and(|v| v.sizes.borrow().1.is_some())
    }

    /// The branch under the cursor.
    fn overview_branch(&self) -> Option<String> {
        let v = self.overview.as_ref()?;
        match v.items.get(v.cursor)? {
            Item::Branch(i) => Some(v.data.branches[*i].name.clone()),
            Item::Attic(_) => None,
        }
    }

    /// The selected items of one kind, or the item under the cursor when none is selected.
    fn overview_chosen(&self, attic: bool) -> Vec<Item> {
        let Some(v) = self.overview.as_ref() else {
            return Vec::new();
        };
        let chosen: Vec<Item> = if v.selected.is_empty() {
            v.items.get(v.cursor).copied().into_iter().collect()
        } else {
            v.selected.iter().map(|&i| v.items[i]).collect()
        };
        chosen
            .into_iter()
            .filter(|it| it.is_attic() == attic)
            .collect()
    }

    /// The branch names `I` and `B` act on, in name order (the squish picker's layer order).
    fn overview_branches(&self) -> Vec<String> {
        let Some(v) = self.overview.as_ref() else {
            return Vec::new();
        };
        let mut names: Vec<String> = self
            .overview_chosen(false)
            .into_iter()
            .filter_map(|it| match it {
                Item::Branch(i) => Some(v.data.branches[i].name.clone()),
                Item::Attic(_) => None,
            })
            .collect();
        names.sort();
        names
    }

    /// Keys while the overview is open: j/k (h/l across the attic) move, Space selects (one kind
    /// at a time), I integrates the chosen branches, B squishes them (the squish picker when none
    /// is selected), M merges the branch under the cursor into the checked-out branch, D retires
    /// it, G reclaims the chosen attic entries, r reads the state again, Esc / V / q close. M, D
    /// and G ask `y / n` first.
    pub(super) fn overview_key(&mut self, key: KeyEvent) -> Outcome {
        let Some(v) = self.overview.as_mut() else {
            return Outcome::Continue;
        };
        if let Some(c) = v.confirm.take() {
            if key.code != KeyCode::Char('y') {
                self.say("nothing done", false);
                return Outcome::Continue;
            }
            match c {
                Confirm::Merge(action) => {
                    self.overview = None;
                    self.do_merge(action);
                    if self.job.is_some() {
                        return Outcome::Continue;
                    }
                }
                Confirm::Retire(branch) => self.retire(&branch),
                Confirm::Reclaim(entries) => self.reclaim(&entries),
            }
            self.open_overview();
            return Outcome::Continue;
        }
        let n = v.items.len();
        let n_attic = v.data.attic.len();
        let cols = v.cols.get().max(1);
        let at = v.items.get(v.cursor).copied();
        match key.code {
            KeyCode::Esc | KeyCode::Char('V') | KeyCode::Char('q') => self.overview = None,
            KeyCode::Char('j') | KeyCode::Down => {
                v.cursor = match at {
                    Some(Item::Attic(i)) if i + cols < n_attic => i + cols,
                    Some(Item::Attic(_)) => n_attic.min(n.saturating_sub(1)),
                    _ => (v.cursor + 1).min(n.saturating_sub(1)),
                }
            }
            KeyCode::Char('k') | KeyCode::Up => {
                v.cursor = match at {
                    Some(Item::Attic(i)) => i.checked_sub(cols).unwrap_or(i),
                    _ => v.cursor.saturating_sub(1),
                }
            }
            KeyCode::Char('l') | KeyCode::Right => {
                if let Some(Item::Attic(i)) = at {
                    v.cursor = (i + 1).min(n_attic - 1);
                }
            }
            KeyCode::Char('h') | KeyCode::Left => match at {
                Some(Item::Attic(i)) => v.cursor = i.saturating_sub(1),
                // Off the attic, h goes back, as it does from the other popups.
                _ => self.overview = None,
            },
            KeyCode::Char(' ') => {
                let Some(it) = at else {
                    return Outcome::Continue;
                };
                let other = v
                    .selected
                    .iter()
                    .any(|&i| v.items[i].is_attic() != it.is_attic());
                if other {
                    let (have, want) = if it.is_attic() {
                        ("branches", "attic entries")
                    } else {
                        ("attic entries", "branches")
                    };
                    self.say(
                        format!(
                            "{have} are selected: Space on them again to clear them before \
                             selecting {want}"
                        ),
                        true,
                    );
                } else {
                    if !v.selected.remove(&v.cursor) {
                        v.selected.insert(v.cursor);
                    }
                    v.cursor = (v.cursor + 1).min(n.saturating_sub(1));
                }
            }
            KeyCode::Char('r') => {
                self.open_overview();
                self.say("state read again", false);
            }
            KeyCode::Char('I') => self.overview_squish(true),
            KeyCode::Char('B') => {
                if self
                    .overview
                    .as_ref()
                    .is_some_and(|v| v.selected.is_empty())
                {
                    self.overview = None;
                    self.open_squish_picker();
                } else {
                    self.overview_squish(false);
                }
            }
            KeyCode::Char('M') => {
                if let Some(action) = self.merge_plan() {
                    if let Some(v) = self.overview.as_mut() {
                        v.confirm = Some(Confirm::Merge(action));
                    }
                }
            }
            KeyCode::Char('D') => {
                let Some(branch) = self.overview_branch() else {
                    return Outcome::Continue;
                };
                if let Some(v) = self.overview.as_mut() {
                    v.confirm = Some(Confirm::Retire(branch.clone()));
                }
                self.say(
                    format!(
                        "retire {branch} to the attic (refs/toboggan/attic/, nothing deleted)? y / n"
                    ),
                    false,
                );
            }
            KeyCode::Char('G') => self.ask_reclaim(),
            _ => {}
        }
        Outcome::Continue
    }

    /// `I` (`keep_going`) or `B` on the chosen branches: the same replay the list's `I` and the
    /// squish picker start, onto the checked-out branch.
    fn overview_squish(&mut self, keep_going: bool) {
        let names = self.overview_branches();
        let key = if keep_going { "I" } else { "B" };
        if names.is_empty() {
            self.say(
                format!("{key} acts on branches: move to a branch row or select some with Space"),
                true,
            );
            return;
        }
        if self.job_running() {
            self.say("a job is running: wait for it, or stop it, first", true);
            return;
        }
        if keep_going && self.build_cmd.is_none() {
            self.say(
                "no build command: set BKT_BUILD_CMD or pass --build-cmd",
                true,
            );
            return;
        }
        self.overview = None;
        let mode = if keep_going {
            super::integrate::Combine::Integrate
        } else {
            super::integrate::Combine::Squish
        };
        if let Err(e) = self.start_squish_with(&names, mode) {
            self.say(format!("could not start: {e:#}"), true);
        }
    }

    /// `G`: ask before reclaiming the chosen attic entries.
    fn ask_reclaim(&mut self) {
        let Some(v) = self.overview.as_ref() else {
            return;
        };
        let chosen: Vec<usize> = self
            .overview_chosen(true)
            .into_iter()
            .filter_map(|it| match it {
                Item::Attic(i) => Some(i),
                Item::Branch(_) => None,
            })
            .collect();
        if chosen.is_empty() {
            self.say(
                "G reclaims attic entries: move to one or select some with Space",
                true,
            );
            return;
        }
        let sizes = v.sizes.borrow();
        let known: Option<u64> = chosen.iter().map(|&i| sizes.0[i]).sum();
        drop(sizes);
        let entries: Vec<crate::overview::Attic> =
            chosen.iter().map(|&i| v.data.attic[i].clone()).collect();
        let size = known.map_or("size still being measured".to_string(), |b| {
            format!("{} on disk", crate::text::bytes(b))
        });
        let msg = format!(
            "reclaim {} attic entr{} ({size}): delete the attic ref and its run directory (report, \
             build logs, old build trees); v has no log for those commits afterwards; no git gc? \
             y / n",
            entries.len(),
            if entries.len() == 1 { "y" } else { "ies" },
        );
        if let Some(v) = self.overview.as_mut() {
            v.confirm = Some(Confirm::Reclaim(entries));
        }
        self.say(msg, false);
    }

    /// Delete the attic refs of `entries` and their run directories. A run directory is kept
    /// while its branch is live again, while another attic ref of the same branch remains, or
    /// while a running job holds a work tree in it. Objects are left to git's own maintenance:
    /// `git gc` needs free disk before it frees any.
    fn reclaim(&mut self, entries: &[crate::overview::Attic]) {
        let repo = self.cat.repo.clone();
        let mut deleted = 0usize;
        let mut freed = 0u64;
        let mut kept: Vec<String> = Vec::new();
        for a in entries {
            match crate::gate::delete_tool_ref(&repo, &a.ref_name, &a.tip) {
                Ok(crate::gate::Outcome::Refused { reason, .. }) => {
                    kept.push(format!("{}: {reason}", a.leaf()))
                }
                Ok(_) => deleted += 1,
                Err(e) => kept.push(format!("{}: {e:#}", a.leaf())),
            }
        }
        let remaining = crate::overview::attic(&repo);
        let active = crate::active::list(&repo).unwrap_or_default();
        let mut removed_dirs = false;
        let mut done: HashSet<PathBuf> = HashSet::new();
        for a in entries {
            let Some(dir) = a.dir.as_ref() else {
                continue;
            };
            if !done.insert(dir.clone()) || dir.file_name().is_some_and(|n| n == "shared") {
                continue;
            }
            let live = crate::git::resolve(&repo, &format!("refs/heads/{}", a.branch)).is_ok();
            let still = remaining.iter().any(|r| r.branch == a.branch);
            let held = active.iter().any(|j| j.worktree.starts_with(dir));
            if live || still || held {
                continue;
            }
            let size = crate::reset::du(dir);
            match std::fs::remove_dir_all(dir) {
                Ok(()) => {
                    freed += size;
                    removed_dirs = true;
                }
                Err(e) => kept.push(format!("{}: {e}", dir.display())),
            }
        }
        if removed_dirs {
            // Old per-run work trees were registered with git; drop the records of those whose
            // folders are gone (as `toboggan reset` does).
            let _ = crate::gate::prune_worktrees(&repo);
        }
        let mut msg = format!(
            "reclaimed {deleted} attic entr{}, freed {} (objects stay until git's own maintenance)",
            if deleted == 1 { "y" } else { "ies" },
            crate::text::bytes(freed)
        );
        if !kept.is_empty() {
            msg.push_str(&format!("; kept: {}", kept.join("; ")));
        }
        self.say(msg, !kept.is_empty());
    }

    /// Move `branch` to the attic through the gate (refused for a checked-out branch).
    fn retire(&mut self, branch: &str) {
        let stamp = crate::export::stamped_dir(Path::new(""))
            .to_string_lossy()
            .into_owned();
        match crate::gate::retire_branch(&self.cat.repo, branch, &stamp) {
            Ok(crate::gate::Outcome::Refused { reason, .. }) => {
                self.say(format!("{branch} kept: {reason}"), true)
            }
            Ok(_) => self.say(
                format!(
                    "{branch} retired, kept as {}",
                    crate::gate::ns::attic(branch, &stamp)
                ),
                false,
            ),
            Err(e) => self.say(format!("could not retire {branch}: {e:#}"), true),
        }
    }

    /// The score line.
    fn score_line(&self, v: &OverviewView) -> Line<'static> {
        let dim = Style::new().fg(Color::DarkGray);
        let sep = || Span::styled(" · ", dim);
        let s = &v.score;
        let mut spans = vec![
            Span::styled(" SCORE ", Style::new().add_modifier(Modifier::BOLD)),
            Span::raw(" "),
            Span::styled(
                format!("CVEs fixed {}", s.cves_fixed),
                state_style(State::CveFix),
            ),
        ];
        if let Some(open) = s.cves_open {
            spans.push(Span::styled(
                format!(", {open} open"),
                if open > 0 {
                    state_style(State::CveOnTree)
                } else {
                    dim
                },
            ));
        }
        spans.push(sep());
        spans.push(Span::styled(
            format!("reverts {}", s.reverts),
            Style::new().fg(Color::Magenta),
        ));
        spans.push(sep());
        spans.push(Span::raw(format!("waves {}", v.waves.len())));
        spans.push(sep());
        let dropped = s.breaks + s.conflicts;
        spans.push(Span::styled(
            format!(
                "dropped {dropped} ({} break, {} conflict)",
                s.breaks, s.conflicts
            ),
            if dropped > 0 {
                Style::new().fg(Color::LightRed)
            } else {
                dim
            },
        ));
        if let Some(c) = &v.data.carried {
            spans.push(sep());
            spans.push(Span::raw(format!(
                "+{} since {}",
                c.commits,
                origin_name(&c.origin)
            )));
        }
        if let Some(f) = v.data.free {
            spans.push(sep());
            spans.push(Span::raw(format!("{} free", crate::text::bytes(f))));
        }
        Line::from(spans)
    }

    /// One branch line: cursor and selection marks, `▶` where the list works, name, triangles,
    /// count and whether it was built on HEAD.
    fn branch_line(
        &self,
        v: &OverviewView,
        bi: usize,
        name_w: usize,
        tri_w: usize,
        item: usize,
    ) -> Line<'static> {
        let b = &v.data.branches[bi];
        let dim = Style::new().fg(Color::DarkGray);
        let here = b.tip == self.cat.base;
        let sel = if v.selected.contains(&item) {
            "●"
        } else {
            " "
        };
        let built = match b.on_head {
            Some(true) => ("built on HEAD", Style::new().fg(Color::Green)),
            Some(false) => ("HEAD moved since", Style::new().fg(Color::Yellow)),
            None => ("no build on record", dim),
        };
        let count = plus(b.unmerged);
        let tris = triangles(&b.marks, tri_w, &v.cve_fix);
        let tri_len: usize = tris.iter().map(|s| s.content.chars().count()).sum();
        let mut spans = vec![
            Span::styled(sel.to_string(), Style::new().fg(Color::Yellow)),
            Span::styled(
                if here { "▶" } else { " " },
                Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            Span::styled(
                format!("{:<name_w$}", b.name),
                Style::new().add_modifier(Modifier::BOLD),
            ),
            Span::raw("  "),
        ];
        spans.extend(tris);
        spans.push(Span::raw(" ".repeat(tri_w.saturating_sub(tri_len) + 2)));
        spans.push(Span::raw(format!("{count:<6}")));
        spans.push(Span::raw("  "));
        spans.push(Span::styled(built.0, built.1));
        Line::from(spans)
    }

    pub(super) fn render_overview(&self, frame: &mut Frame, area: Rect) {
        let Some(v) = self.overview.as_ref() else {
            return;
        };
        {
            let mut sizes = v.sizes.borrow_mut();
            if let Some(got) = sizes.1.as_ref().and_then(|rx| rx.try_recv().ok()) {
                sizes.0 = got.into_iter().map(Some).collect();
                sizes.1 = None;
            }
        }
        let w = (area.width * 9 / 10).clamp(60.min(area.width), area.width);
        let inner_w = w.saturating_sub(2) as usize;
        let dim = Style::new().fg(Color::DarkGray);
        let cur = Style::new().add_modifier(Modifier::REVERSED);
        let mut lines: Vec<Line> = Vec::new();
        // The screen line of the cursor, so the body scrolls to it.
        let mut cursor_line = 0usize;

        // Attic: cells of equal width, as many columns as fit.
        lines.push(rule("attic", "Space selects · G reclaims", inner_w));
        let attic = &v.data.attic;
        if attic.is_empty() {
            lines.push(Line::from(Span::styled("  (empty)", dim)));
        } else {
            let leaf_w = attic.iter().map(|a| a.leaf().len()).max().unwrap_or(0);
            let cell_w = 2 + leaf_w + 2 + 6 + 3;
            let cols = (inner_w.saturating_sub(1) / cell_w).max(1);
            v.cols.set(cols);
            let sizes = v.sizes.borrow();
            for (r, chunk) in attic.chunks(cols).enumerate() {
                let mut spans = vec![Span::raw(" ")];
                for (c, a) in chunk.iter().enumerate() {
                    let i = r * cols + c;
                    let sel = if v.selected.contains(&i) { "●" } else { " " };
                    let (size, size_style) = match sizes.0.get(i).copied().flatten() {
                        _ if a.dir.is_none() => ("-".to_string(), dim),
                        Some(b) if b >= 1 << 30 => {
                            (crate::text::bytes(b), Style::new().fg(Color::Yellow))
                        }
                        Some(b) => (crate::text::bytes(b), dim),
                        None => ("…".to_string(), dim),
                    };
                    let on = v.cursor == i;
                    let st = |s: Style| if on { s.patch(cur) } else { s };
                    spans.push(Span::styled(
                        sel.to_string(),
                        Style::new().fg(Color::Yellow),
                    ));
                    spans.push(Span::styled(
                        format!(" {:<leaf_w$}  ", a.leaf()),
                        st(Style::new()),
                    ));
                    spans.push(Span::styled(format!("{size:>6}"), st(size_style)));
                    spans.push(Span::raw("   "));
                    if on {
                        cursor_line = lines.len();
                    }
                }
                lines.push(Line::from(spans));
            }
        }

        // Waves: the integrate history, one row per pass, built commits only.
        if !v.waves.is_empty() {
            lines.push(rule("waves", "each I, oldest first", inner_w));
            let skip = v.waves.len().saturating_sub(WAVES_SHOWN);
            if skip > 0 {
                lines.push(Line::from(Span::styled(
                    format!("  … {skip} earlier wave(s)"),
                    dim,
                )));
            }
            for (n, wave) in v.waves.iter().enumerate().skip(skip) {
                let label = format!(
                    "   wave {:<3} on {}  ",
                    n + 1,
                    crate::git::short(&wave.base)
                );
                let tri_w = inner_w.saturating_sub(label.len() + 8).max(8);
                let mut spans = vec![Span::styled(label, dim)];
                spans.extend(triangles(&wave.built, tri_w, &v.cve_fix));
                spans.push(Span::styled(format!("  {}", plus(wave.built.len())), dim));
                lines.push(Line::from(spans));
            }
        }

        // Branches, then the bottom line.
        lines.push(rule(
            "branches",
            "Space selects · I integrates · B squishes · M merges · D retires",
            inner_w,
        ));
        let name_w = v
            .data
            .branches
            .iter()
            .map(|b| b.name.len())
            .max()
            .unwrap_or(0);
        let n_attic = attic.len();
        // The triangle column is as wide as the longest row needs, up to what the line leaves.
        let room = inner_w
            .saturating_sub(2 + 1 + name_w + 2 + 2 + 6 + 2 + 18)
            .max(8);
        let tri_w = v
            .rows
            .iter()
            .chain(v.bottom.iter())
            .map(|&bi| v.data.branches[bi].marks.len())
            .max()
            .unwrap_or(0)
            .clamp(4, room);
        if v.rows.is_empty() && v.bottom.is_none() {
            lines.push(Line::from(Span::styled(
                "  no toboggan/* branches: nothing waiting to be merged",
                dim,
            )));
        }
        for (k, &bi) in v.rows.iter().enumerate() {
            let item = n_attic + k;
            let mut line = self.branch_line(v, bi, name_w, tri_w, item);
            if v.cursor == item {
                line = line.patch_style(cur);
                cursor_line = lines.len();
            }
            lines.push(line);
        }
        if let Some(bi) = v.bottom {
            let item = n_attic + v.rows.len();
            let into = format!(
                " into {} {}{} ",
                v.data.head_branch.as_deref().unwrap_or("(detached HEAD)"),
                crate::git::short(&v.data.head),
                v.data
                    .carried
                    .as_ref()
                    .map(|c| format!(" · +{} since {}", c.commits, origin_name(&c.origin)))
                    .unwrap_or_default()
            );
            let heavy = Style::new().fg(Color::White).add_modifier(Modifier::BOLD);
            let text = format!("══{into}");
            lines.push(Line::from(vec![
                Span::styled(text.clone(), heavy),
                Span::styled(
                    "═".repeat(inner_w.saturating_sub(text.chars().count())),
                    heavy,
                ),
            ]));
            let mut line = self.branch_line(v, bi, name_w, tri_w, item);
            if v.cursor == item {
                line = line.patch_style(cur);
                cursor_line = lines.len();
            }
            lines.push(line);
        }

        // Newest reports, for reference.
        if !v.data.reports.is_empty() {
            lines.push(rule("reports", "O opens them from the list", inner_w));
            for r in &v.data.reports {
                lines.push(Line::from(Span::styled(format!("  {r}"), dim)));
            }
        }

        let body_h = lines.len() as u16;
        let h = (body_h + 3).min(area.height);
        let popup = Rect {
            x: area.x + (area.width - w) / 2,
            y: area.y + (area.height - h) / 2,
            width: w,
            height: h,
        };
        frame.render_widget(ratatui::widgets::Clear, popup);
        let sel = v.selected.len();
        let title = if sel > 0 {
            format!(" Overview  ({sel} selected) ")
        } else {
            " Overview ".to_string()
        };
        let block = Block::bordered()
            .title(title)
            .title_bottom(" j/k h/l move · Space select · I B M D G act · r refresh · Esc close ");
        let inner = block.inner(popup);
        frame.render_widget(block, popup);
        let [top, body] =
            Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(inner);
        frame.render_widget(Paragraph::new(self.score_line(v)), top);
        let visible = body.height as usize;
        let scroll = (cursor_line + 1).saturating_sub(visible);
        frame.render_widget(Paragraph::new(lines).scroll((scroll as u16, 0)), body);
    }

    /// `M` from the list: ask, then merge (`do_merge`).
    pub(super) fn request_merge(&mut self) {
        if let Some(action) = self.merge_plan() {
            self.confirm_merge = Some(action);
        }
    }

    /// What `M` would do now (docs/verbs.md M1, M2), with its `y / n` question shown; `None`
    /// (and the reason shown) when there is nothing to merge or a merge cannot go ahead.
    pub(super) fn merge_plan(&mut self) -> Option<MergeAction> {
        let repo = self.cat.repo.clone();
        match crate::merge::blocker(&repo) {
            Ok(Some(why)) => {
                self.say(format!("cannot merge: {why}"), true);
                return None;
            }
            Err(e) => {
                self.say(format!("cannot merge: {e:#}"), true);
                return None;
            }
            Ok(None) => {}
        }
        if self.job_running() {
            self.say("a job is running: wait for it, or stop it, first", true);
            return None;
        }
        let into = crate::merge::current_branch(&repo).unwrap_or_default();
        let head = crate::git::head(&repo).unwrap_or_default();
        let newest = crate::merge::newest_result(&repo).ok().flatten();
        let ready = newest.as_ref().and_then(|(b, tip)| {
            let open = crate::merge::unintegrated(&repo, tip).ok()?;
            let on_head = crate::git::is_ancestor(&repo, &head, tip).ok()?;
            (open == 0 && on_head && *tip != head).then(|| b.clone())
        });
        if let Some(branch) = ready {
            self.say(
                format!(
                    "merge {branch} (built, holds every batch) into {into} as a merge commit? \
                     y / n"
                ),
                false,
            );
            return Some(MergeAction::Result(branch));
        }
        let batches = crate::git::branches_under(&repo, crate::gate::ns::BRANCH_PREFIX)
            .unwrap_or_default()
            .into_iter()
            .filter(|b| crate::gate::ns::is_batch(b))
            .count();
        let carried = newest
            .as_ref()
            .is_some_and(|(_, tip)| !crate::git::is_ancestor(&repo, tip, &head).unwrap_or(true));
        if batches == 0 && !carried {
            self.say(format!("nothing to merge: {into} holds every batch"), true);
            return None;
        }
        if self.build_cmd.is_none() {
            self.say(
                "the batches need integrating before a merge, and there is no build command: \
                 set BKT_BUILD_CMD or pass --build-cmd",
                true,
            );
            return None;
        }
        self.say(
            format!(
                "not everything staged is integrated and built on {into}: integrate strictly \
                 (any conflict or break stops it, nothing merged), then merge if it builds? y / n"
            ),
            false,
        );
        Some(MergeAction::IntegrateFirst)
    }

    /// Carry out a confirmed `M`.
    pub(super) fn do_merge(&mut self, action: MergeAction) {
        match action {
            MergeAction::Result(branch) => {
                self.merge_branch(&branch);
            }
            MergeAction::IntegrateFirst => {
                if let Err(e) = self.start_squish_with(&[], super::integrate::Combine::Merge) {
                    self.say(format!("could not start the integrate: {e:#}"), true);
                }
            }
        }
    }

    /// Merge `branch`, a built result, into the checked-out branch (docs/verbs.md M1, M3-M5);
    /// returns whether it merged. What the checked-out branch now holds is retired to the attic.
    pub(super) fn merge_branch(&mut self, branch: &str) -> bool {
        // The list follows the merge only when it was on the checked-out branch (`follow_head`).
        // A list kept working on an integrated branch stays there: the merge holds the same tree,
        // and the verdicts swept against it are kept.
        let follows = crate::git::head(&self.cat.repo).is_ok_and(|h| h == self.cat.base);
        // The lit `V` is read again after the merge.
        self.finalize.replace((None, String::new(), false));
        match crate::merge::merge(&self.cat.repo, branch, false) {
            Ok(m) => {
                let next = if follows {
                    "the list follows it".to_string()
                } else {
                    format!(
                        "the list stays on {}, where it was working",
                        crate::git::short(&self.cat.base)
                    )
                };
                let retired = if m.retired.is_empty() {
                    String::new()
                } else {
                    format!(
                        "; {} branch(es) it holds retired to the attic",
                        m.retired.len()
                    )
                };
                self.load_chain();
                self.say(
                    format!(
                        "merged {branch} into {} ({} commit(s), merge {}){}{retired}; nothing \
                         pushed, undo with git reset --hard ORIG_HEAD.  {next}",
                        m.into,
                        m.commits,
                        crate::git::short(&m.head),
                        m.edits_note().map(|n| format!("; {n}")).unwrap_or_default()
                    ),
                    false,
                );
                true
            }
            Err(e) => {
                self.say(format!("{e:#}"), true);
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(base: &str, src: &str, dir: &str, outcome: &str) -> crate::integrate::StackRecord {
        serde_json::from_str(&format!(
            r#"{{"base":"{base}","commit":"c-{src}","source":"{src}","direction":"{dir}",
                "short":"x","subject":"x","outcome":"{outcome}"}}"#
        ))
        .unwrap()
    }

    #[test]
    fn history_splits_into_waves_and_scores_newest_outcomes() {
        let recs = vec![
            rec("b1", "u1", "pick", "built"),
            rec("b1", "u2", "pick", "breaks"),
            rec("b1", "t1", "revert", "built"),
            // The next pass on the same base replays u1 again: a new wave.
            rec("b1", "u1", "pick", "built"),
            rec("b1", "u2", "pick", "built"),
            // A pass on another base.
            rec("b2", "u3", "pick", "conflict"),
            rec("b2", "u4", "pick", "built"),
        ];
        let w = waves(&recs);
        assert_eq!(w.len(), 3);
        assert_eq!(w[0].built.len(), 2);
        assert_eq!(w[1].built.len(), 2);
        assert_eq!(w[2].base, "b2");
        let cve: HashMap<String, Vec<String>> = [
            ("u1".to_string(), vec!["CVE-1".to_string()]),
            (
                "u4".to_string(),
                vec!["CVE-1".to_string(), "CVE-2".to_string()],
            ),
        ]
        .into();
        let s = score(&recs, &cve);
        assert_eq!(s.cves_fixed, 2);
        assert_eq!(s.reverts, 1);
        // u2 broke once and built later: its newest outcome counts, so only u3 is dropped.
        assert_eq!((s.breaks, s.conflicts), (0, 1));
    }

    #[test]
    fn long_rows_compress_to_counts_per_colour() {
        let cve: HashMap<String, Vec<String>> = [("a".to_string(), vec![])].into();
        let marks = vec![
            (Some("a".to_string()), Direction::Pick),
            (Some("b".to_string()), Direction::Pick),
            (Some("c".to_string()), Direction::Pick),
            (Some("d".to_string()), Direction::Revert),
        ];
        let text = |w| -> String {
            triangles(&marks, w, &cve)
                .iter()
                .map(|s| s.content.to_string())
                .collect()
        };
        assert_eq!(text(4), "▲▲▲▼");
        assert_eq!(text(3), "▲×1 ▲×2 ▼×1");
    }
}
