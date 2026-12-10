// Browser jobs (sweep, integrate, squish): the job's progress and end, its view's keys and hints.

use super::*;

impl App {
    /// Advance the jobs: the foreground job (integrate, squish) and the background sweep. Returns
    /// whether either is still running.
    pub fn tick(&mut self) -> bool {
        // The foreground job first: a green integrate that ends here starts the sweep, which
        // then counts as running in this same tick.
        let fg = self.tick_job();
        let sweep = self.tick_sweep();
        sweep || fg
    }

    /// Read a job's new output and events and note when it was last heard from.
    fn poll(job: &mut Job) {
        if let Some(d) = job.detached.as_mut() {
            d.drain(&job.output, &job.events);
        }
        job.tail.poll();
        let n = lock(&job.output).len();
        let last = job.tail.lines.back().cloned();
        if n != job.heard.1 || last != job.heard.2 {
            job.heard = (Instant::now(), n, last);
        }
    }

    /// The exit status of a job's process once it has ended. A detached child has ended when its
    /// `finished` event is in, or when nothing of it runs any more (no registered pid, the
    /// process or launcher gone) and its files have been quiet for a while.
    fn exited(job: &mut Job) -> Option<std::process::ExitStatus> {
        use std::os::unix::process::ExitStatusExt;
        let Some(d) = job.detached.as_ref() else {
            return job.child.as_mut()?.try_wait().ok().flatten();
        };
        if let Some((outcome, _, _)) = job.finished_event() {
            let code = if outcome == crate::events::Outcome::Failed {
                1
            } else {
                0
            };
            return Some(std::process::ExitStatus::from_raw(code << 8));
        }
        let launcher_only = d.launcher_only;
        let quiet = d.grew.elapsed() >= DETACHED_QUIET && job.started.elapsed() >= DETACHED_QUIET;
        let pid = d.pid();
        let own = match job.child.as_mut() {
            Some(c) => c.try_wait().ok().flatten(),
            None => Some(std::process::ExitStatus::from_raw(0)),
        };
        match own {
            // The process itself ended (not a launcher): its own status.
            Some(st) if !launcher_only && job.child.is_some() && pid.is_none() => Some(st),
            Some(_) if pid.is_none() && quiet => Some(std::process::ExitStatus::from_raw(1 << 8)),
            _ => None,
        }
    }

    /// The outcome a finished job reported, and the text kept as its report: saved where its
    /// kind keeps it and archived for `o` and `O`.
    fn finish_report(
        &self,
        job: &Job,
        st: std::process::ExitStatus,
    ) -> (crate::events::Outcome, Option<String>, String) {
        let report: Vec<String> = lock(&job.output).clone();
        // The outcome as the child reported it; a child that died without reporting one failed.
        let (outcome, reason, summary) = job.finished_event().unwrap_or((
            crate::events::Outcome::Failed,
            None,
            format!("{} exited ({st}) without reporting an outcome", job.label),
        ));
        // The child's report outlives the job view (closed by Esc, replaced by the next job, or
        // cleared by K): it is kept as a file that `o` opens.
        let kind = match job.kind {
            JobKind::Squish { integrate: true } => "integrate",
            JobKind::Squish { integrate: false } => "squish",
            JobKind::Sweep => "sweep",
        };
        let saved = match job.kind {
            JobKind::Squish { integrate: true } => {
                self.integrate_dir().ok().map(|d| d.join("report.txt"))
            }
            JobKind::Squish { integrate: false } => self.squish_report_path().ok(),
            JobKind::Sweep => job
                .results
                .as_deref()
                .and_then(Path::parent)
                .map(|d| d.join("sweep-report.txt")),
        };
        let text = report.join("\n") + "\n";
        if let Some(path) = saved {
            let _ = std::fs::write(&path, &text);
        }
        let _ = crate::archive::keep(&self.cat.repo, kind, &summary, &text);
        (outcome, reason, summary)
    }

    /// Advance the background sweep: follow its progress into the list, read new verdicts in,
    /// deliver a stop not delivered yet, and notice its end. Returns whether it is still running.
    fn tick_sweep(&mut self) -> bool {
        let Some(job) = self.sweep.as_mut() else {
            return false;
        };
        if job.status.is_some() {
            return false;
        }
        Self::poll(job);
        // The commit in progress and the sweep's position (1-based), from the latest `progress`
        // event.
        if let Some((done, total, sha, _)) = job.progress_event() {
            if total > 0 {
                job.progress = Some(((done + 1).min(total), total));
            }
            job.current = sha.map(|s| crate::git::short(&s).to_string());
        }
        // A stop asked for before the detached child had registered is sent once it has, and
        // sent again every few seconds while it runs on: a step that ignores one (a checkout)
        // takes the next.
        let resend = job
            .stop_sent
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(3));
        if job.stopping && resend && job.signal(libc::SIGINT) {
            job.stop_sent = Some(Instant::now());
        }
        // New verdicts mean new records in the results file.
        let n = lock(&job.events).len();
        let reload = n != job.reloaded.1 && job.reloaded.0.elapsed() >= Duration::from_secs(1);
        if reload {
            job.reloaded = (Instant::now(), n);
        }
        let Some(st) = Self::exited(job) else {
            if reload {
                self.reload_results();
            }
            return true;
        };
        job.status = Some(st);
        job.current = None;
        job.tail.poll();
        job.tail.record_count();
        if job.detached.is_none() {
            // The reader threads may still be draining the pipes; give them a moment.
            thread::sleep(Duration::from_millis(50));
        }
        let Some(job) = self.sweep.take() else {
            return false;
        };
        let (outcome, reason, summary) = self.finish_report(&job, st);
        let reported_ok = st.success() && outcome == crate::events::Outcome::Ok;
        let label = job.label.clone();
        let stopped = job.stopping || outcome == crate::events::Outcome::Stopped;
        if st.success() && !stopped {
            if let Some(m) = job.marker.clone() {
                let _ = std::fs::remove_file(m);
            }
        }
        if let Some(run) = job.results.as_deref().and_then(Path::parent) {
            let _ = std::fs::remove_file(crate::spine::shared_dir(run).join(SWEEP_RECORD));
        }
        self.sweep = Some(job);
        self.reload_results();
        // Stopped to make way for the sweep chosen from `S` while it ran (`start_sweep_with`).
        if let Some((scope, redo)) = self.next_sweep.take() {
            self.sweep = None;
            if let Err(e) = self.start_sweep_with(scope, redo) {
                self.say(format!("sweep failed to start: {e:#}"), true);
            }
            return self.sweep.as_ref().is_some_and(|j| j.status.is_none());
        }
        // The spine refuses to resume a run made against another base; a redo proceeds.
        let base_moved =
            outcome == crate::events::Outcome::Refused && reason.as_deref() == Some("base_moved");
        let msg = if stopped {
            "sweep STOPPED; verdicts so far are kept.  S resumes it (same entry), J shows it"
                .to_string()
        } else if reported_ok {
            format!("sweep finished ({label}); list updated.  J shows its report, O all reports")
        } else if base_moved {
            "sweep refused: this run was made against another base. S, then redo, re-sweeps it \
             against the current base"
                .to_string()
        } else {
            format!("sweep failed ({st}): {summary}  J shows it, S runs it again")
        };
        // Closing the job view in front shows the sweep's report (`close_job_view`).
        self.sweep_unseen = !self.sweep_view;
        // A finished foreground job's verdict stays on the status line while its view is open.
        if self.job.as_ref().is_none_or(|j| j.status.is_none()) {
            self.say(msg, !reported_ok && !stopped);
        }
        false
    }

    /// Advance the foreground job: read new output and notice the child's exit. Returns whether
    /// it is still running.
    fn tick_job(&mut self) -> bool {
        let Some(job) = self.job.as_mut() else {
            return false;
        };
        if job.status.is_some() {
            return false;
        }
        Self::poll(job);
        let Some(st) = Self::exited(job) else {
            return true;
        };
        job.status = Some(st);
        job.current = None;
        job.tail.poll();
        job.tail.record_count();
        // The reader threads may still be draining the pipes; give them a moment.
        thread::sleep(Duration::from_millis(50));
        let Some(job) = self.job.take() else {
            return false;
        };
        let (outcome, _, summary) = self.finish_report(&job, st);
        self.job = Some(job);
        let reported_ok = st.success() && outcome == crate::events::Outcome::Ok;
        let Some(job) = self.job.as_mut() else {
            return false;
        };
        let label = job.label.clone();
        let JobKind::Squish { integrate } = job.kind else {
            return false;
        };
        if integrate {
            self.load_stack();
        }
        let Some(job) = self.job.as_mut() else {
            return false;
        };
        let verdict = summary.clone();
        let ok = reported_ok;
        job.ok = ok;
        // A merge's integrate (docs/verbs.md M2) merges its result once it builds; a green
        // integrate is kept working on at once (I3): the base moves onto its branch and the next
        // sweep starts in the background, while this view keeps the integrate's report. A squish
        // (`B`) only leaves the preview to check out (S8).
        let branch_ref = format!("refs/heads/{label}");
        let written = crate::git::resolve(&self.cat.repo, &branch_ref).is_ok();
        let merge_after = job.merge_after;
        if ok && merge_after && written {
            job.kept = true;
            self.merge_branch(&label);
            return false;
        }
        if ok && integrate && written {
            job.kept = true;
            self.keep_working(&label, Some(verdict));
            return false;
        }
        if ok && !integrate {
            self.say(
                format!(
                    "{verdict}  [{label}]  check it out to build and boot it outside the tool; \
                     nothing was built or merged.  Esc leaves"
                ),
                false,
            );
        } else if merge_after {
            self.say(
                format!(
                    "{verdict}  [{label}]  nothing merged: fix or drop the commits named in the \
                     report, then M again  (o shows the report)"
                ),
                true,
            );
        } else {
            self.say(
                format!("{verdict}  [{label}]  (o shows the report)  Esc closes"),
                true,
            );
        }
        false
    }

    /// The job shown in the right pane: the foreground job's view, else the background sweep's
    /// when shown (`J`).
    pub(super) fn shown_job(&self) -> Option<&Job> {
        self.job
            .as_ref()
            .or_else(|| self.sweep.as_ref().filter(|_| self.sweep_view))
    }

    /// `J`: show or hide the background sweep in the right pane. The list keeps the keys.
    pub(super) fn toggle_sweep_view(&mut self) {
        if self.sweep.is_none() {
            self.say("no sweep has run in this session: S starts one", true);
            return;
        }
        self.sweep_view = !self.sweep_view;
        self.sweep_unseen = false;
    }

    /// Hide the sweep's view; an ended sweep is let go of.
    pub(super) fn close_sweep_view(&mut self) {
        self.sweep_view = false;
        if self.sweep.as_ref().is_some_and(|j| j.status.is_some()) {
            self.sweep = None;
        }
    }

    /// Close the foreground job's view. A background sweep that ended unseen is shown in its
    /// place, so its report is read next (Esc closes that too).
    pub(super) fn close_job_view(&mut self) {
        self.job = None;
        self.status.clear();
        if self.sweep_unseen && self.sweep.is_some() {
            self.sweep_unseen = false;
            self.sweep_view = true;
            self.say("the sweep's report: J or Esc closes it", false);
        }
    }

    /// Keys while a job view is up: Esc / q stop a running job (SIGINT to the child, which forwards it
    /// to its build) or close a finished one.
    pub(super) fn job_key(&mut self, key: KeyEvent) -> Outcome {
        let Some(job) = self.job.as_mut() else {
            return Outcome::Continue;
        };
        if matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) {
            if job.status.is_none() {
                // Every Esc sends the stop again: the child forwards each one to the build it is
                // running, and a step that ignored the first (a checkout) takes the next.
                job.signal(libc::SIGINT);
                let again = job.stopping;
                job.stopping = true;
                job.stop_sent = Some(Instant::now());
                self.say(
                    if again {
                        "stop sent again; the job ends after its current step"
                    } else {
                        "stopping: the job ends after its current step (Esc sends the stop again)"
                    },
                    false,
                );
            } else {
                self.close_job_view();
            }
            return Outcome::Continue;
        }
        if job.scroll_key(&key) {
            return Outcome::Continue;
        }
        if job.status.is_some() {
            // A finished job's view stays until it is left on purpose (Esc, h, left arrow), so
            // its report can be read and scrolled. Other keys still reach the list beside it
            // (marking, unmarking, the next job) with the view kept open; a key that starts
            // another job replaces it.
            // `h` opens the related popup on the selected row with the view kept, so the commits
            // a report names can be picked while it is read; Left (and Esc) leave the view.
            if key.code == KeyCode::Left {
                self.close_job_view();
                return Outcome::Continue;
            }
            if key.code == KeyCode::Char('h') {
                self.open_related_picker();
                return Outcome::Continue;
            }
            let kept = self.job.take();
            let out = self.handle_key(key);
            if self.job.is_none() && self.pending.is_none() {
                self.job = kept;
            }
            return out;
        }
        self.say(
            "a job is running: j/k scroll its output, Esc stops it; the list is back when it ends",
            false,
        );
        Outcome::Continue
    }

    /// Key hints for the job view on the right, shown ahead of the list's: what the job view
    /// takes now. Each is `(key, label, available)`.
    pub(super) fn job_hints(&self) -> Vec<(&'static str, &'static str, bool)> {
        let Some(job) = &self.job else {
            return Vec::new();
        };
        if job.status.is_none() {
            return vec![("Esc", "stop", true), ("j/k", "scroll", true)];
        }
        let mut v = Vec::new();
        v.push(("j/k", "scroll", true));
        if job.status.is_some() {
            v.push(("h", "related", true));
        }
        v.push(("Esc", "back", true));
        v
    }

    /// The short sha the running sweep is working on, if any.
    pub(super) fn sweeping(&self) -> Option<&str> {
        self.sweep
            .as_ref()
            .filter(|j| j.status.is_none())
            .and_then(|j| j.current.as_deref())
    }

    /// The border colour of the job pane: cyan while running, yellow when silent, then green or
    /// red by the outcome.
    pub(super) fn job_border(&self, job: &Job) -> Style {
        match job.status {
            None if job.heard.0.elapsed() >= QUIET_AFTER => Style::new().fg(Color::Yellow),
            None => Style::new().fg(Color::Cyan),
            Some(_) if self.status_is_error => Style::new().fg(Color::Red),
            Some(_) => Style::new().fg(Color::Green),
        }
    }

    pub(super) fn render_job(&self, job: &Job, frame: &mut Frame, area: Rect) {
        let output: Vec<String> = lock(&job.output).clone();
        // A squish or integrate child's overall position, from its latest `progress` event.
        let overall = job
            .progress_event()
            .map(|(k, n, _, label)| (k, n, label.unwrap_or_default()));
        let quiet = job.heard.0.elapsed();
        let state = match job.status {
            None if job.stopping => format!(
                "stopping {} (Esc sends the stop again)",
                short_duration(job.stop_sent.map_or(Duration::ZERO, |t| t.elapsed()))
            ),
            None if quiet >= QUIET_AFTER => format!(
                "running {}, NO OUTPUT for {} (Esc stops)",
                short_duration(job.started.elapsed()),
                short_duration(quiet)
            ),
            None => format!("running {}", short_duration(job.started.elapsed())),
            Some(_) if job.stopping => "STOPPED  (r resumes, Esc back)".to_string(),
            Some(_) if !self.status_is_error => "done".to_string(),
            Some(st) => format!("failed ({st})"),
        };
        let border = self.job_border(job);
        let log_lines = |rows: usize, width: usize| -> Vec<Line> {
            let skip = job.tail.lines.len().saturating_sub(rows);
            job.tail
                .lines
                .iter()
                .skip(skip)
                .map(|l| {
                    let style = if l.contains("error") {
                        Style::new().fg(Color::Red)
                    } else if l.contains("warning") {
                        Style::new().fg(Color::Yellow)
                    } else if crate::progress::kbuild_stage(l).is_some() {
                        Style::new().fg(Color::DarkGray)
                    } else {
                        Style::new()
                    };
                    Line::from(Span::styled(crate::text::clip(l, width), style))
                })
                .collect()
        };
        let text_lines = |lines: &[String], rows: usize, width: usize, color: bool| -> Vec<Line> {
            job.text_rows.set(rows);
            let end = lines.len().saturating_sub(rows);
            let skip = job.scroll.map_or(end, |s| s.min(end));
            lines
                .iter()
                .skip(skip)
                .map(|l| {
                    let style = if !color {
                        Style::new()
                    } else if l.contains("— builds") || l.contains("-> builds") {
                        Style::new().fg(Color::Green)
                    } else if l.contains("conflict") || l.contains("build-breaks") {
                        Style::new().fg(Color::Red)
                    } else if l.contains("irrelevant") || l.contains("already-applied") {
                        Style::new().fg(Color::DarkGray)
                    } else if l.contains("building") {
                        Style::new().fg(Color::Yellow)
                    } else {
                        Style::new()
                    };
                    Line::from(Span::styled(crate::text::clip(l, width), style))
                })
                .collect()
        };
        match job.kind {
            JobKind::Squish { integrate } => {
                // Once the job has ended its report is what is left to read: it takes most of the
                // pane, the build log keeps a few rows.
                let cap = if job.status.is_some() {
                    (area.height * 3 / 4).max(3)
                } else {
                    (area.height / 2).max(3)
                };
                let report_h = (output.len() as u16 + 2).clamp(3, cap);
                // Log box, overall bar, report box: the bar sits between the two boxes so the log
                // box's top border lines up with the list's.
                let rows3 = Layout::vertical([
                    Constraint::Min(3),
                    Constraint::Length(1),
                    Constraint::Length(report_h),
                ])
                .split(area);
                // Overall bar: commits settled out of those chosen, with the phase; before the
                // first progress event it reads as starting.
                let (k, n, phase) = overall.unwrap_or((0, 1, "starting".to_string()));
                let done = if job.status.is_some() && job.ok { n } else { k };
                let text = format!(" overall {done}/{n} commits settled  {phase}");
                let style = Style::new().fg(Color::Cyan);
                frame.render_widget(
                    Paragraph::new(bar_line(&text, area.width as usize, done, n, style)),
                    rows3[1],
                );
                let parts = [rows3[0], rows3[2]];
                let width = parts[0].width.saturating_sub(2) as usize;
                let rows = parts[0].height.saturating_sub(2) as usize;
                let what = if integrate {
                    "integrate"
                } else {
                    "squish into"
                };
                let title = format!(" {what} {}  {state}  {} ", job.label, job.tail.headline());
                frame.render_widget(
                    Paragraph::new(log_lines(rows, width))
                        .block(Block::bordered().title(title).border_style(border)),
                    parts[0],
                );
                let rows = report_h.saturating_sub(2) as usize;
                let report_title = match (job.status.is_some(), output.len() > rows) {
                    (true, true) => " report  (j/k scroll, Esc back) ",
                    (true, false) => " report  (Esc back) ",
                    _ => " report ",
                };
                frame.render_widget(
                    Paragraph::new(text_lines(&output, rows, width, false)).block(
                        Block::bordered()
                            .title(report_title)
                            .border_style(Style::new().fg(Color::DarkGray)),
                    ),
                    parts[1],
                );
            }
            JobKind::Sweep => {
                let log_h = 10.min(area.height / 3).max(3);
                let parts =
                    Layout::vertical([Constraint::Min(3), Constraint::Length(log_h)]).split(area);
                let width = parts[0].width.saturating_sub(2) as usize;
                let rows = parts[0].height.saturating_sub(2) as usize;
                let title = format!(" sweep {}  {state} ", job.label);
                frame.render_widget(
                    Paragraph::new(text_lines(&output, rows, width, true))
                        .block(Block::bordered().title(title).border_style(border)),
                    parts[0],
                );
                let rows = log_h.saturating_sub(2) as usize;
                // Until this sweep writes its first build log there is nothing to follow; the
                // candidate's log name (its short sha) titles the pane once there is.
                let (lines, title) = match job.tail.current() {
                    Some(p) => (
                        log_lines(rows, width),
                        format!(
                            " build {}  {} ",
                            p.file_stem()
                                .map(|s| s.to_string_lossy())
                                .unwrap_or_default(),
                            job.tail.headline()
                        ),
                    ),
                    None => (
                        vec![Line::from(Span::styled(
                            "waiting for this sweep's first build",
                            Style::new().fg(Color::DarkGray),
                        ))],
                        " build ".to_string(),
                    ),
                };
                frame.render_widget(
                    Paragraph::new(lines).block(
                        Block::bordered()
                            .title(title)
                            .border_style(Style::new().fg(Color::DarkGray)),
                    ),
                    parts[1],
                );
            }
        }
    }

    /// Send `command` (`pause`, `resume`, `stop`) to the background worker over its control
    /// socket (`control.rs`). A worker that does not answer is not running.
    pub(super) fn control_bg(&self, command: &str) {
        let _ = crate::control::send(&self.cat.repo, command);
    }

    /// Keep the background secure worker in step with the browser: pause it while a job of the
    /// browser's own runs and resume it after, stop one left running for another base, and start
    /// one for this base when idle (once per base, when enabled with BKT_BG_CORES or `W`).
    pub(super) fn pump_background(&mut self) {
        if let Some(c) = self.bg_child.as_mut() {
            if !matches!(c.try_wait(), Ok(None)) {
                self.bg_child = None;
            }
        }
        // The background sweep counts as a job of the browser's own: the worker pauses for it.
        let sweeping = self.sweep.as_ref().is_some_and(|j| j.status.is_none());
        let foreground = self.job.as_ref().is_some_and(|j| j.status.is_none()) || sweeping;
        if let Some(st) = crate::control::status(&self.cat.repo) {
            let base = st.base.clone();
            if !self.bg_base_ok(&base) {
                // Its stack was for another base: stopped; one for this base starts next.
                self.control_bg("stop");
                self.bg_paused = false;
                return;
            }
            if sweeping && st.in_shared_tree {
                // A foreground sweep shares the worker's work tree and build output. A paused
                // worker would resume onto a tree the sweep reset under it and record a verdict
                // for the wrong tree, so it is stopped instead; its sweep resumes where it
                // stopped. One the browser started comes back after the sweep (bg_for cleared).
                self.control_bg("stop");
                self.bg_paused = false;
                self.bg_for = None;
                if !self.bg_enabled {
                    self.say(
                        "secure worker stopped: it shares the sweep's work tree (W starts it again)",
                        false,
                    );
                }
                return;
            }
            self.bg_for = Some(self.cat.base.clone());
            if foreground && !self.bg_paused {
                self.control_bg("pause");
                self.bg_paused = true;
            } else if !foreground && self.bg_paused {
                self.control_bg("resume");
                self.bg_paused = false;
            }
            return;
        }
        self.bg_paused = false;
        if !self.bg_enabled || foreground || self.bg_for.as_deref() == Some(self.cat.base.as_str())
        {
            return;
        }
        let (Some(vulns), Some(cmd)) = (self.vulns_dir.clone(), self.build_cmd.clone()) else {
            return;
        };
        self.bg_for = Some(self.cat.base.clone());
        let mut args = vec![
            "--repo".to_string(),
            self.cat.repo.to_string_lossy().into_owned(),
        ];
        args.extend(crate::cli::secure_args(
            &self.cat.base,
            &self.cat.upstream,
            &vulns,
            self.compiled_set.as_deref(),
            &cmd,
            self.build_dir.as_deref(),
            self.bg_cores,
            self.bg_follow.as_deref(),
        ));
        match crate::secure::spawn_detached(&self.exe, &self.cat.repo, &args) {
            Ok((child, _)) => self.bg_child = Some(child),
            Err(e) => self.say(format!("secure worker did not start: {e:#}"), true),
        }
    }

    /// Re-read the sweep's results into the catalog, keeping the selection.
    pub(super) fn reload_results(&mut self) {
        let Some(path) = self.sweep.as_ref().and_then(|j| j.results.clone()) else {
            return;
        };
        self.load_compiled_if_ready();
        if self.cat.reload_records(&path).is_ok() {
            self.skipped = self.cat.skipped_notable();
            let keep = self.current_index();
            self.refilter(keep);
        }
    }

    /// Whether a job is running: the foreground job or the background sweep.
    pub fn job_running(&self) -> bool {
        self.job.as_ref().is_some_and(|j| j.status.is_none()) || self.sweep_running()
    }

    /// Whether the background sweep is running.
    pub fn sweep_running(&self) -> bool {
        self.sweep.as_ref().is_some_and(|j| j.status.is_none())
    }

    /// The job child's printed lines so far: the foreground job's, else the background sweep's.
    pub fn job_output(&self) -> Vec<String> {
        self.job
            .as_ref()
            .or(self.sweep.as_ref())
            .map(|j| lock(&j.output).clone())
            .unwrap_or_default()
    }

    /// Whether a background read (relevance, survey, the overview's attic sizes) is still
    /// running; the screen redraws while one is.
    pub fn background_busy(&self) -> bool {
        self.relevance_scan.is_some()
            || self.survey_scan.is_some()
            || self.pending_scan.is_some()
            || self.tree_seek.is_some()
            || self.overview_sizing()
    }
}
