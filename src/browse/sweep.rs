// Sweeps started from the browser: the `S` picker, the commit set of each entry, and the child
// `run` that classifies them.

use super::*;

impl App {
    /// The upstream commits a sweep of `scope` covers, oldest first. With `redo` an entry that
    /// takes unprocessed commits takes recorded ones as well (the sweep then classifies them
    /// again); entries with a fixed redo setting (`SweepScope::fixed_redo`) ignore it.
    pub(super) fn sweep_set(&self, scope: SweepScope, redo: bool) -> Vec<String> {
        let upstream = 0..self.cat.base_index;
        let open = |i: usize| redo || self.cat.state(i) == State::Unprocessed;
        let mut v: Vec<usize> = match scope {
            SweepScope::Backlog if redo => match self.cat.high_water() {
                Some(hw) => (hw + 1..self.cat.base_index).collect(),
                None => Vec::new(),
            },
            SweepScope::Backlog => self.cat.backlog(),
            SweepScope::Cves => upstream
                .filter(|&i| {
                    (redo || self.cat.rows[i].record.is_none())
                        && self.cat.state(i) == State::CveFix
                })
                .collect(),
            SweepScope::Marked => upstream
                .filter(|&i| self.marks.get(&self.cat.rows[i].sha) == Some(&Direction::Pick))
                .collect(),
            SweepScope::ToCursor => {
                let from = self.current_index().unwrap_or(self.cat.base_index);
                upstream.filter(|&i| i >= from && open(i)).collect()
            }
            SweepScope::Unprocessed => upstream.filter(|&i| open(i)).collect(),
            SweepScope::Redo => upstream.collect(),
            // A stopped config change resumes over the list it was started with (kept in the run
            // directory): the joined run may hold only the part of it recorded so far.
            SweepScope::Reconfig if self.reconfig_list().is_some() => {
                let list = self.reconfig_list().unwrap_or_default();
                let at: HashMap<&str, usize> = self
                    .cat
                    .rows
                    .iter()
                    .enumerate()
                    .map(|(i, r)| (r.sha.as_str(), i))
                    .collect();
                let mut v: Vec<usize> = list
                    .iter()
                    .filter_map(|sha| at.get(sha.as_str()).copied())
                    .filter(|&i| i < self.cat.base_index)
                    .collect();
                v.sort_unstable();
                v
            }
            SweepScope::Reconfig => upstream
                .filter(|&i| self.cat.rows[i].record.is_some())
                .collect(),
            SweepScope::Breaks => upstream
                .filter(|&i| {
                    matches!(
                        self.cat.rows[i].status(),
                        Some(
                            crate::results::Status::BuildBreaks
                                | crate::results::Status::BuildTimeout
                        )
                    )
                })
                .collect(),
            SweepScope::Next(n) => {
                let mut v: Vec<usize> = upstream.rev().filter(|&i| open(i)).take(n).collect();
                v.reverse();
                v
            }
            SweepScope::NextAsk => upstream.filter(|&i| open(i)).collect(),
            // Picks only: a sweep classifies upstream commits; the reverts a branch carries are
            // left to `export --list` with the `toboggan pending` file.
            SweepScope::Pending => match &self.pending_picks {
                Some((_, picks)) => upstream
                    .filter(|&i| picks.contains(&self.cat.rows[i].sha))
                    .collect(),
                None => Vec::new(),
            },
        };
        v.reverse();
        v.into_iter()
            .map(|i| self.cat.rows[i].sha.clone())
            .collect()
    }

    /// The commits whose newest integrate outcome is a build break and that the breaks entry's
    /// sweep does not build again, each with the direction it was integrated in: reverts (which a
    /// sweep never builds) and picks a sweep found building that broke on the stack. Retesting
    /// them takes an integrate, as finding them did.
    pub(super) fn integrate_breaks(&self) -> Vec<(String, Direction)> {
        let swept: HashSet<String> = self
            .sweep_set(SweepScope::Breaks, true)
            .into_iter()
            .collect();
        self.cat
            .rows
            .iter()
            .filter(|r| !swept.contains(&r.sha))
            .filter_map(|r| {
                let st = self.stack.get(&r.sha)?;
                (st.outcome == crate::integrate::Outcome::Breaks).then(|| {
                    let dir = st.direction.unwrap_or(if r.present() {
                        Direction::Revert
                    } else {
                        Direction::Pick
                    });
                    (r.sha.clone(), dir)
                })
            })
            .collect()
    }

    /// The redo setting of entry `at` of the open sweep picker: the entry's fixed one, else its
    /// checkbox.
    pub(super) fn picker_redo(&self, at: usize) -> bool {
        let scope = SweepScope::ALL[at.min(SweepScope::ALL.len() - 1)];
        scope.fixed_redo().unwrap_or_else(|| {
            self.picker
                .as_ref()
                .filter(|p| p.kind == PickerKind::Sweep)
                .and_then(|p| p.checked.get(at).copied())
                .unwrap_or(false)
        })
    }

    /// Space on the sweep picker: flip the redo checkbox of the selected entry, where the entry has
    /// one, and recount.
    pub(super) fn toggle_sweep_redo(&mut self) {
        let Some(p) = self.picker.as_mut() else {
            return;
        };
        let at = p.cursor.min(SweepScope::ALL.len() - 1);
        if let Some(fixed) = SweepScope::ALL[at].fixed_redo() {
            let msg = if fixed {
                "this entry always classifies again"
            } else {
                "a config change re-filters recorded verdicts; redo all upstream rebuilds them"
            };
            self.say(msg, false);
            return;
        }
        p.checked[at] = !p.checked[at];
        let (title, cursor) = (p.title.clone(), p.cursor);
        self.open_sweep_picker_with(title, cursor);
    }

    /// One row of the sweep picker, in columns: the entry, its commit count, and the redo checkbox
    /// (`[x]` set, `[ ]` clear, dimmed `[x]` where the entry always redoes, blank where it never
    /// does). `width` is the inner width of the popup.
    pub(super) fn sweep_row(&self, p: &Picker, i: usize, width: usize) -> Line<'static> {
        const COUNT: usize = 6;
        const REDO: usize = 8;
        let (label, count) = p.items[i].split_once('\t').unwrap_or((&p.items[i], ""));
        let widest = p
            .items
            .iter()
            .map(|t| t.split('\t').next().unwrap_or("").chars().count())
            .max()
            .unwrap_or(0);
        let room = width.saturating_sub(COUNT + REDO + 4);
        let w = widest.min(room);
        let label: String = if label.chars().count() > w {
            let mut t: String = label.chars().take(w.saturating_sub(1)).collect();
            t.push('…');
            t
        } else {
            label.to_string()
        };
        let scope = SweepScope::ALL[i.min(SweepScope::ALL.len() - 1)];
        let (boxed, style) = match scope.fixed_redo() {
            Some(true) => ("[x] redo", Style::new().fg(Color::DarkGray)),
            Some(false) => ("", Style::new()),
            None if p.checked[i] => ("[x] redo", Style::new().fg(Color::Yellow)),
            None => ("[ ] redo", Style::new()),
        };
        Line::from(vec![
            Span::raw(format!(" {label:<w$}  {count:>COUNT$}  ")),
            Span::styled(boxed.to_string(), style),
        ])
    }

    /// The warning shown before a sweep of every upstream commit: how many builds, roughly how
    /// long at this run's recorded build times, and that the verdicts last only until the base
    /// moves (the next integrate and `K`).
    pub(super) fn whole_sweep_warning(&self, scope: SweepScope, redo: bool) -> String {
        let set: HashSet<String> = self.sweep_set(scope, redo).into_iter().collect();
        // Rows known to be in the tree or outside the compiled set cost no build.
        let builds = (0..self.cat.base_index)
            .filter(|&i| {
                let r = &self.cat.rows[i];
                set.contains(&r.sha) && !r.present() && !r.irrelevant()
            })
            .count();
        let timed: Vec<u64> = self
            .cat
            .rows
            .iter()
            .filter_map(|r| r.record.as_ref())
            .filter(|r| {
                matches!(
                    r.status,
                    crate::results::Status::Builds | crate::results::Status::BuildBreaks
                )
            })
            .map(|r| r.duration_secs)
            .collect();
        let avg = if timed.is_empty() {
            20
        } else {
            timed.iter().sum::<u64>() / timed.len() as u64
        };
        let secs = avg * builds as u64;
        format!(
            "{} commits, ~{builds} builds, roughly {} at {avg}s each. The verdicts hold only for \
             this base and are discarded at the next integrate + K; 'CVE fixes not swept yet' \
             covers what matters.  y sweeps anyway, any other key cancels",
            set.len(),
            short_duration(Duration::from_secs(secs))
        )
    }

    /// Open the sweep picker: what to sweep, with counts.
    /// Opens on the backlog while it holds anything, else on the CVE fixes.
    pub(super) fn open_sweep_picker(&mut self) {
        let at = if self.cat.backlog().is_empty() { 1 } else { 0 };
        // Over a sweep that runs or was stopped, the picker starts on its entry: Enter there
        // resumes a stopped one (recorded commits are skipped), or replaces a running one.
        let last = self
            .sweep
            .as_ref()
            .filter(|j| j.status.is_none() || j.stopping)
            .and_then(|j| j.scope)
            .and_then(|(scope, _)| SweepScope::ALL.iter().position(|&s| s == scope));
        if let Some(job) = self.sweep.as_ref().filter(|j| j.status.is_none()) {
            let at_now = job
                .progress
                .map(|(i, n)| format!(" ({i}/{n})"))
                .unwrap_or_default();
            self.open_sweep_picker_with(
                Some(format!(
                    " A sweep runs{at_now}: Enter replaces it with the entry, x stops it, Esc \
                     keeps it "
                )),
                last.unwrap_or(at),
            );
            return;
        }
        self.open_sweep_picker_with(None, last.unwrap_or(at));
    }

    /// `x` in the sweep picker: stop the background sweep (its verdicts are kept; `S` and Enter on
    /// its entry resume it).
    pub(super) fn stop_sweep(&mut self) {
        let Some(job) = self.sweep.as_mut().filter(|j| j.status.is_none()) else {
            self.say("no sweep is running", true);
            return;
        };
        let again = job.stopping;
        job.stopping = true;
        if job.signal(libc::SIGINT) {
            job.stop_sent = Some(Instant::now());
        }
        self.next_sweep = None;
        self.picker = None;
        self.say(
            if again {
                "stop sent again; the sweep ends after its current step"
            } else {
                "stopping the sweep: it ends after its current step (x in S sends the stop again)"
            },
            false,
        );
    }

    /// The sweep picker with another title and a starting entry.
    pub(super) fn open_sweep_picker_with(&mut self, title: Option<String>, cursor: usize) {
        if self.build_cmd.is_none() {
            self.say(
                "no build command: set BKT_BUILD_CMD or pass --build-cmd",
                true,
            );
            return;
        }
        // The redo checkboxes stay as they were when the picker is reopened over itself (a toggle,
        // or the unmerged-picks count arriving).
        let redo: Vec<bool> = match &self.picker {
            Some(p) if p.kind == PickerKind::Sweep => p.checked.clone(),
            _ => vec![false; SweepScope::ALL.len()],
        };
        // Each item is the entry and its count, tab-separated; `sweep_row` lays them out in
        // columns at the popup's width.
        let items = SweepScope::ALL
            .iter()
            .enumerate()
            .map(|(at, &s)| {
                let redo = s.fixed_redo().unwrap_or(redo[at]);
                let pending = s == SweepScope::Reconfig
                    && self
                        .sweep_run_dir()
                        .is_ok_and(|d| d.join(RECONFIG_MARKER).exists());
                let set = self.sweep_set(s, redo);
                if s == SweepScope::Pending && !self.pending_ready() {
                    return format!("{}\t…", s.describe());
                }
                let label = if pending {
                    let recorded: HashSet<&str> = self
                        .cat
                        .rows
                        .iter()
                        .filter(|r| r.record.is_some())
                        .map(|r| r.sha.as_str())
                        .collect();
                    let left = set
                        .iter()
                        .filter(|sha| !recorded.contains(sha.as_str()))
                        .count();
                    format!("config changed: RESUME the stopped sweep ({left} left of)")
                } else {
                    s.describe()
                };
                let n = match s {
                    SweepScope::Breaks => set.len() + self.integrate_breaks().len(),
                    _ => set.len(),
                };
                format!("{label}\t{n}")
            })
            .collect::<Vec<_>>();
        self.picker = Some(Picker {
            haystack: Vec::new(),
            kind: PickerKind::Sweep,
            filtered: (0..items.len()).collect(),
            checked: redo,
            items,
            cursor,
            query: String::new(),
            title,
        });
    }

    /// Start `run` on the commits of `scope` as a child, into the run whose results the browser shows
    /// (a run named `default` when none is joined), with the entry's fixed redo setting, else none.
    pub fn start_sweep(&mut self, scope: SweepScope) -> Result<()> {
        self.start_sweep_with(scope, scope.fixed_redo().unwrap_or(false))
    }

    /// `start_sweep` with the redo setting given: `redo` takes recorded commits into the set and
    /// passes `--redo`, so they are classified again. The breaks entry also marks the integrate
    /// breaks (`integrate_breaks`) for the next integrate and has it rebuild remembered breaks;
    /// with no sweep breaks besides, that integrate starts at once.
    pub fn start_sweep_with(&mut self, scope: SweepScope, redo: bool) -> Result<()> {
        let redo = scope.fixed_redo().unwrap_or(redo);
        // A sweep chosen while another runs (`S` over the running one) replaces it: the running
        // sweep is told to stop (its verdicts so far are kept) and this one starts when it ends.
        if let Some(job) = self.sweep.as_mut().filter(|j| j.status.is_none()) {
            if !job.stopping {
                job.stopping = true;
                if job.signal(libc::SIGINT) {
                    job.stop_sent = Some(Instant::now());
                }
            }
            self.next_sweep = Some((scope, redo));
            self.say(
                format!(
                    "stopping the running sweep (its verdicts are kept); the sweep of {} starts \
                     when it ends",
                    scope.describe()
                ),
                false,
            );
            return Ok(());
        }
        let mut retest = String::new();
        if scope == SweepScope::Breaks {
            let breaks = self.integrate_breaks();
            if !breaks.is_empty() {
                let n = breaks.len();
                self.set_marks(breaks.into_iter().map(|(sha, d)| (sha, Some(d))).collect());
                self.retry_known = true;
                if self.sweep_set(scope, redo).is_empty() {
                    self.say(
                        format!("{n} integrate break(s) marked to build again (U unmarks)"),
                        false,
                    );
                    self.request_integrate();
                    return Ok(());
                }
                retest = format!(
                    "; {n} integrate break(s) marked: I builds them again once this ends (U \
                     unmarks)"
                );
            }
        }
        if scope == SweepScope::Pending && !self.pending_ready() {
            self.say(
                "still reading the unmerged toboggan/* branch picks; the count shows when done",
                true,
            );
            return Ok(());
        }
        let set = self.sweep_set(scope, redo);
        if set.is_empty() {
            self.say(format!("nothing to sweep: {}", scope.describe()), true);
            return Ok(());
        }
        self.yield_shared_tree()?;
        // A run holds verdicts for one base. When the joined run was made against another
        // base (the branch moved, or was reset), its verdicts do not hold here and the spine
        // would refuse to resume it; every scope but redo goes to the run for this base
        // instead, which is joined from now on. Nothing in the old run is touched.
        let stale = self
            .cat
            .rows
            .iter()
            .filter_map(|r| r.record.as_ref())
            .find(|rec| rec.base != self.cat.base)
            .map(|rec| rec.base.clone());
        let mut moved_to = None;
        if let (Some(old), true) = (&stale, scope != SweepScope::Redo) {
            let name = crate::merge::run_name_for(&self.cat.base);
            let results = crate::git::common_dir(&self.cat.repo)?
                .join("benos-kernel-tool")
                .join("runs")
                .join(&name)
                .join("results.jsonl");
            let keep = self.current().map(|r| r.sha.clone());
            let base = self.cat.base.clone();
            self.cat.set_base(&base, Some(&results))?;
            self.cat.load_history(crate::catalog::HISTORY_CHUNK)?;
            self.skipped = self.cat.skipped_notable();
            self.run_label = name.clone();
            let keep = keep.and_then(|sha| self.cat.rows.iter().position(|r| r.sha == sha));
            self.refilter(keep);
            self.follow_run_compiled();
            moved_to = Some(format!(
                "joined run was for base {}, now {}: sweeping into run {name}",
                crate::git::short(old),
                crate::git::short(&base)
            ));
        }
        let run_dir = self.sweep_run_dir()?;
        // The secure worker's first scan sweeps this run in the run's own work tree: two sweeps
        // there would reset each other's tree.
        let wt = crate::spine::shared_dir(&run_dir).join("worktree");
        if let Some(other) = crate::active::list(&self.cat.repo)
            .unwrap_or_default()
            .into_iter()
            .find(|a| a.worktree == wt && a.pid != std::process::id())
        {
            self.say(
                format!(
                    "the background worker (pid {}) is sweeping this run (first scan); its \
                     verdicts show as they land. W stops it",
                    other.pid
                ),
                true,
            );
            return Ok(());
        }
        if self.compiled_in_run {
            self.compiled_set = Some(run_dir.join("compiled.txt"));
        }
        // A config-change sweep leaves a marker until it finishes, so one that was stopped (or
        // whose browser was closed) resumes on the new configuration's build output instead of
        // removing it again and rebuilding the baseline.
        let marker = run_dir.join(RECONFIG_MARKER);
        let resuming = scope == SweepScope::Reconfig && marker.exists();
        if scope == SweepScope::Reconfig && !resuming {
            // Objects and `.cmd` files of the old configuration would otherwise be reused by an
            // incremental build and read back as the compiled set.
            let out = crate::spine::shared_dir(&run_dir).join("out");
            let _ = std::fs::remove_file(crate::spine::baseline_marker(&run_dir));
            if out.is_dir() {
                std::fs::remove_dir_all(&out)
                    .map_err(|e| anyhow::anyhow!("removing {}: {e}", out.display()))?;
            }
            let compiled = self
                .compiled_set
                .get_or_insert_with(|| run_dir.join("compiled.txt"))
                .clone();
            if compiled.exists() {
                std::fs::remove_file(&compiled)
                    .map_err(|e| anyhow::anyhow!("removing {}: {e}", compiled.display()))?;
            }
            self.cat.clear_compiled();
            self.refilter(self.current_index());
            std::fs::write(&marker, "")
                .map_err(|e| anyhow::anyhow!("writing {}: {e}", marker.display()))?;
        }
        std::fs::create_dir_all(run_dir.join("logs"))?;
        let list = run_dir.join("browser-candidates.txt");
        std::fs::write(&list, set.join("\n") + "\n")?;
        let mut cmd = Command::new(&self.exe);
        cmd.arg("run")
            .arg("--repo")
            .arg(&self.cat.repo)
            .args(["--base", &self.cat.base])
            .arg("--candidates")
            .arg(&list)
            .arg("--run-dir")
            .arg(&run_dir)
            .args(["--build-cmd", self.build_cmd.as_deref().unwrap_or("false")]);
        if let Some(d) = &self.build_dir {
            cmd.arg("--build-dir").arg(d);
        }
        // The child filters against the browser's compiled set and, when the file is missing or
        // empty, generates it from the run's build output (as `run --compiled-set`). With none
        // configured, the run directory's own `compiled.txt` is used once `<run-dir>/out` exists:
        // generation reads that directory, and a build that never writes it would otherwise fail
        // every sweep.
        if self.compiled_set.is_none() && crate::spine::shared_dir(&run_dir).join("out").is_dir() {
            self.compiled_set = Some(run_dir.join("compiled.txt"));
        }
        if let Some(compiled) = &self.compiled_set {
            cmd.arg("--compiled-set").arg(compiled);
        }
        // The run's own file is generated from the run's build output, which a build command
        // may not write; then the sweep goes on unfiltered rather than failing.
        if self.compiled_in_run {
            cmd.arg("--compiled-set-optional");
        }
        // Redo ignores the recorded verdicts of the commits in the list; for the breaks and pending
        // scopes the list holds only the recorded breaks or the unmerged branch picks, so only
        // those are built again.
        if redo {
            cmd.arg("--redo");
        }
        // A warm build directory from an earlier pass makes the baseline build redundant. A config
        // change stopped before its compiled set was written was stopped in the baseline, whose
        // output is incomplete; the baseline runs again (incrementally) in that case.
        let baseline_done = !resuming
            || self
                .compiled_set
                .as_deref()
                .is_some_and(crate::candidates::compiled_set_present);
        if crate::spine::baseline_ok(&run_dir, &self.cat.base) && baseline_done {
            cmd.arg("--skip-baseline");
        }
        // The sweep runs detached from the browser: the list stays live while it works, its
        // verdicts are read in as they land, and it carries on if the browser is closed.
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let wt = crate::spine::shared_dir(&run_dir).join("worktree");
        let (child, detached) =
            spawn_detached_child(&self.cat.repo, &self.exe, &args, &run_dir, &wt)?;
        let label = format!("{} commit(s)", set.len());
        let _ = std::fs::create_dir_all(crate::spine::shared_dir(&run_dir));
        let _ = std::fs::write(
            crate::spine::shared_dir(&run_dir).join(SWEEP_RECORD),
            format!("{}\n{label}\n", run_dir.display()),
        );
        let mut job = Job::sweep(child, detached, label, &run_dir);
        job.marker = (scope == SweepScope::Reconfig).then(|| marker.clone());
        job.scope = Some((scope, redo));
        self.sweep = Some(job);
        self.sweep_view = false;
        self.sweep_unseen = false;
        let keys = "in the background (J shows it, S replaces or stops it)";
        self.say(
            match moved_to {
                _ if resuming => format!(
                    "resuming the config-change sweep ({} commit(s), recorded ones skipped) \
                     {keys}",
                    set.len()
                ),
                Some(why) => format!("{why}, {} commit(s) {keys}{retest}", set.len()),
                None => format!("sweeping {} commit(s) {keys}{retest}", set.len()),
            },
            false,
        );
        Ok(())
    }

    /// Follow a background sweep that a browser started before this one, when it still runs
    /// (`SWEEP_RECORD` names its run; the active registry its pid). Called once at start.
    pub(super) fn adopt_sweep(&mut self) {
        if self.sweep.is_some() {
            return;
        }
        let Ok(common) = crate::git::common_dir(&self.cat.repo) else {
            return;
        };
        let shared = common.join("benos-kernel-tool").join("runs").join("shared");
        let record = shared.join(SWEEP_RECORD);
        let Ok(text) = std::fs::read_to_string(&record) else {
            return;
        };
        let mut lines = text.lines();
        let (Some(run_dir), label) = (lines.next(), lines.next().unwrap_or("sweep")) else {
            return;
        };
        let run_dir = PathBuf::from(run_dir);
        let detached = Detached {
            repo: self.cat.repo.clone(),
            worktree: shared.join("worktree"),
            events_path: run_dir.join("sweep.events"),
            log_path: run_dir.join("sweep.log"),
            offsets: (0, 0),
            partial: (String::new(), String::new()),
            launcher_only: true,
            grew: Instant::now(),
        };
        if detached.pid().is_none() {
            // It ended while no browser followed it; its verdicts are in its run.
            let _ = std::fs::remove_file(&record);
            return;
        }
        self.sweep = Some(Job::sweep(None, detached, label.to_string(), &run_dir));
        self.say(
            "a sweep started earlier still runs in the background: J shows it, S replaces or \
             stops it",
            false,
        );
    }
}
