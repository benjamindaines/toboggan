// Integrate and squish jobs started from the browser (`I`, `B`): the child `squish` run and its
// options.

use super::*;

/// Which verb runs the squish engine (docs/verbs.md).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Combine {
    /// `B`: into the preview, no build, halts at the first conflict.
    Squish,
    /// `I`: into a new result, built, conflicts and breakers dropped.
    Integrate,
    /// `M` when integrate has to run first: into a new result, built, strict; merged when green.
    Merge,
}

impl App {
    /// `I`: integrate the marks, after the checks the key makes (marks, a build command, and the
    /// secure worker's verified CVE commits offered first).
    pub(super) fn request_integrate(&mut self) {
        if self.marks.is_empty() {
            self.say("nothing marked: Space marks a pick, r a revert", true);
        } else if self.build_cmd.is_none() {
            self.say(
                "no build command: set BKT_BUILD_CMD or pass --build-cmd",
                true,
            );
        } else if !self.secure_offer().is_empty() {
            let n = self.secure_offer().len();
            self.confirm_secure_offer = true;
            self.say(
                format!(
                    "{n} CVE commit(s) the secure worker verified on this base are \
                     not marked: y adds them, n integrates the marks alone, Esc cancels"
                ),
                false,
            );
        } else {
            self.pending = Some(Pending::Integrate);
            self.say(
                format!("exporting {} commit(s) for integrate...", self.marks.len()),
                false,
            );
        }
    }

    /// Export the marks as a stacked branch and start `integrate --stack` on it as a child process.
    /// `I`: export the marks (at most `config::batch()`, oldest first) as a side branch, then
    /// replay every pending `toboggan/*` branch, that one included, onto the checked-out branch with
    /// `squish --continue` and build it: conflicts and breakers are dropped and listed, and the
    /// result (`toboggan/squish-<stamp>`) reflects everything pending, not the marks alone.
    pub(super) fn start_integrate(&mut self) -> Result<()> {
        let batch = crate::config::batch();
        let left_over = self.marks.len().saturating_sub(batch);
        let e = self.export_marks(false, Some(batch))?;
        let settled = self.record_export(&e, false);
        let Some(branch) = e.branch.clone() else {
            let conflicts: Vec<String> = e
                .steps
                .iter()
                .filter_map(|s| match &s.outcome {
                    export::Outcome::Conflict(files) => {
                        Some(format!("{} ({})", s.short, files.join(", ")))
                    }
                    _ => None,
                })
                .collect();
            // A revert that changed nothing is not "on the base": the tree holds no copy of the
            // change in the form reversed. It stays marked and is named, apart from the picks.
            let empty_reverts: Vec<String> = e
                .steps
                .iter()
                .filter(|s| {
                    s.item.direction == Direction::Revert && s.outcome == export::Outcome::Empty
                })
                .map(|s| s.short.clone())
                .collect();
            if !empty_reverts.is_empty() {
                let picks = if settled > 0 {
                    format!("; {settled} pick(s) already on the base, recorded and unmarked")
                } else {
                    String::new()
                };
                let picks = if conflicts.is_empty() {
                    picks
                } else {
                    format!("{picks}; conflicts with the base: {}", conflicts.join("; "))
                };
                self.say(
                    format!(
                        "nothing to integrate: reverting {} changes nothing on this base (the tree \
                         does not hold that change as written; check h for its copy in the tree){picks}",
                        empty_reverts.join(", ")
                    ),
                    true,
                );
            } else if conflicts.is_empty() {
                self.say(
                    format!(
                        "nothing to integrate: all {settled} marked commit(s) are already on the base; \
                         recorded as on tree and unmarked"
                    ),
                    false,
                );
            } else {
                self.say(
                    format!(
                        "nothing to integrate: conflicts with the base: {}; recorded, Space unmarks",
                        conflicts.join("; ")
                    ),
                    true,
                );
            }
            return Ok(());
        };
        let _ = branch;
        self.start_squish_with(&[], Combine::Integrate)?;
        if left_over > 0 {
            self.say(
                format!(
                    "integrating the oldest {batch} marks with everything pending ({left_over} \
                     still marked for the next batch; BKT_BATCH sets the size); Esc stops it"
                ),
                false,
            );
        }
        Ok(())
    }

    /// `B`: squish `branches` (layer order; none: every batch) into `toboggan/squish-preview`,
    /// without building (docs/verbs.md S6-S9).
    pub(super) fn start_squish(&mut self, branches: &[String]) -> Result<()> {
        self.start_squish_with(branches, Combine::Squish)
    }

    /// Run the squish engine (`toboggan squish`) as a child for one of the verbs (docs/verbs.md):
    /// `Squish` into the preview with no build, strict; `Integrate` into a new
    /// `toboggan/squish-<stamp>`, dropping conflicts and breakers; `Merge` into a new result,
    /// strict, built, leaving out the newest integrate's approved drops, merged once green.
    /// Every mode starts where `merge::combine_base` says: the newest built result when the
    /// checked-out branch is an ancestor of it, else the checked-out branch.
    pub(super) fn start_squish_with(&mut self, branches: &[String], mode: Combine) -> Result<()> {
        let repo = self.cat.repo.clone();
        let into = match mode {
            Combine::Squish => crate::gate::ns::PREVIEW.to_string(),
            Combine::Integrate | Combine::Merge => {
                let stamp = crate::export::stamped_dir(Path::new(""));
                crate::gate::ns::branch(&format!("squish-{}", stamp.display()))
            }
        };
        let (base, extra) = crate::merge::combine_base(&repo)?;
        let mut names: Vec<String> = branches.to_vec();
        if let Some(r) = extra {
            // The work branch moved past the newest result's start: the result (approved state)
            // is replayed first, then the batches.
            if names.is_empty() {
                names = crate::git::branches_under(&repo, crate::gate::ns::BRANCH_PREFIX)?
                    .into_iter()
                    .filter(|b| crate::gate::ns::is_batch(b))
                    .collect();
            }
            names.insert(0, r);
        }
        let dir = crate::squish::run_dir(&repo, &into)?;
        let logs = dir.join("logs");
        std::fs::create_dir_all(&logs)?;
        let mut cmd = Command::new(&self.exe);
        cmd.arg("squish")
            .arg("--repo")
            .arg(&repo)
            .args(["--into", &into, "--base", &base])
            .args(&names);
        if self.squish_rtl {
            cmd.arg("--right-to-left");
        }
        if mode != Combine::Squish {
            // Integrate and a merge's integrate leave per-commit records where the list reads an
            // integrate's outcomes.
            let records = self.integrate_dir()?;
            std::fs::create_dir_all(&records)?;
            let _ = std::fs::remove_file(crate::integrate::records_path(&records));
            cmd.arg("--records").arg(records);
        }
        match mode {
            Combine::Integrate => {
                cmd.arg("--continue");
                // A retest of integrate breaks (the sweep picker's breaks entry) rebuilds them
                // instead of recalling the remembered break; the setting lasts for this one
                // integrate.
                if std::mem::take(&mut self.retry_known) {
                    cmd.env(crate::config::key::RETRY_KNOWN, "true");
                }
            }
            Combine::Merge => {
                cmd.arg("--skip-approved");
            }
            Combine::Squish => {}
        }
        match (&self.build_cmd, mode) {
            (Some(b), Combine::Integrate | Combine::Merge) => {
                cmd.args(["--build-cmd", b]);
            }
            _ => {
                cmd.arg("--no-build");
            }
        }
        if let Some(d) = &self.build_dir {
            cmd.arg("--build-dir").arg(d);
        }
        let (child, output, events) = spawn_child(cmd)?;
        self.job = Some(Job {
            kind: JobKind::Squish {
                integrate: mode != Combine::Squish,
            },
            child: Some(child),
            detached: None,
            label: into.clone(),
            tail: crate::progress::LogTail::new(&logs, 200),
            output,
            events,
            status: None,
            stopping: false,
            results: None,
            reloaded: (Instant::now(), 0),
            current: None,
            progress: None,
            marker: None,
            stop_sent: None,
            scope: None,
            started: Instant::now(),
            heard: (Instant::now(), 0, None),
            ok: false,
            merge_after: mode == Combine::Merge,
            kept: false,
            scroll: None,
            text_rows: std::cell::Cell::new(1),
        });
        let what = match mode {
            Combine::Squish => "squish (no build)",
            Combine::Integrate => "integrate",
            Combine::Merge => "integrate before merging (strict)",
        };
        let n = if names.is_empty() {
            "every batch".to_string()
        } else {
            format!("{} branch(es)", names.len())
        };
        self.say(
            format!(
                "{what} of {n} onto {} into {into}; Esc stops it",
                crate::git::short(&base)
            ),
            false,
        );
        Ok(())
    }

    /// Move the base to `target` (the integrated branch, or the merge made from it) and carry on: the
    /// list is read again for the new base, its verdicts go to a run of their own (a verdict holds
    /// only for the base it was built on), and a sweep of the next `AUTO_SWEEP` unprocessed
    /// commits starts against it. `lead` opens the message (the integrate's verdict, when this
    /// follows a green `I` on its own).
    pub(super) fn keep_working(&mut self, target: &str, lead: Option<String>) {
        let repo = self.cat.repo.clone();
        let was = self.current().map(|r| r.sha.clone());
        let moved = crate::git::resolve(&repo, target).and_then(|sha| {
            // The chain branch follows the base, so every later batch stacks on this one and a
            // restart picks the chain up again.
            crate::merge::set_chain(&repo, &sha)?;
            let name = self.move_base(&sha)?;
            Ok((sha, name))
        });
        match moved {
            Ok((sha, name)) => {
                // An automatic keep-working (after a green `I`) keeps the integrate's view up
                // with its report; the sweep runs behind it.
                if lead.is_none() {
                    self.job = None;
                }
                self.marks.clear();
                let reused = self.reuse_integrate_build(target, &sha);
                self.after_base_moved(was);
                let filt = self.filter_label();
                let lead = lead.map(|l| format!("{l}  ")).unwrap_or_default();
                let filters = if filt.is_empty() {
                    String::new()
                } else {
                    format!("  filters kept [{filt}], x clears")
                };
                let base_msg = format!(
                    "{lead}base is now {} ({target}); verdicts for it go to run {name}{}",
                    crate::git::short(&sha),
                    if reused {
                        " (its integrate build stands in for the baseline)"
                    } else {
                        ""
                    }
                );
                self.say(format!("{base_msg}.  S sweeps{filters}"), false);
                // Every verdict belonged to the old base: the next commits are swept against the
                // new one at once. `S` replaces this sweep with another; `V` merges the stack
                // once the work on it is done.
                if self.build_cmd.is_none() {
                    return;
                }
                if let Err(e) = self.start_sweep_with(SweepScope::Next(AUTO_SWEEP), false) {
                    self.say(format!("{base_msg}; the sweep did not start: {e:#}"), true);
                    return;
                }
                let started = self.sweep.as_ref().is_some_and(|j| j.status.is_none());
                if !started {
                    // Nothing to sweep (or a sweep that could not start): its reason follows the
                    // base move instead of replacing it.
                    let why = self.status.clone();
                    let error = self.status_is_error;
                    self.say(format!("{base_msg}.  {why}"), error);
                } else {
                    let n = self
                        .sweep
                        .as_ref()
                        .map(|j| j.label.clone())
                        .unwrap_or_default();
                    self.say(
                        format!(
                            "{lead}Base moved onto it; sweeping the next {n} against it \
                             in the background{}. J shows it, S replaces or stops it; V merges \
                             the stack when you are done{filters}",
                            if reused {
                                " (no baseline build: the integrate built this tree)"
                            } else {
                                ""
                            }
                        ),
                        false,
                    );
                }
            }
            Err(e) => self.say(format!("could not move the base: {e:#}"), true),
        }
    }

    /// When the squish or integrate that wrote `branch` built exactly the tree of the new base
    /// `sha`, that build stands in for the sweep's baseline in the new base's run: the base is
    /// known to build, so the run's baseline marker is written and the sweep skips its baseline
    /// build. The run's own compiled set (when the browser keeps one per run) is generated from the
    /// integrate's build output, which holds that tree. The sweep's shared build output, still on
    /// the old base, catches up incrementally in the first candidate's build. Returns whether the
    /// build was reused; on any doubt nothing is written and the baseline runs as before.
    pub(super) fn reuse_integrate_build(&mut self, branch: &str, sha: &str) -> bool {
        let repo = self.cat.repo.clone();
        let Some(built) = crate::squish::built_head(&repo, branch) else {
            return false;
        };
        let same_tree = match (
            crate::git::tree(&repo, &built),
            crate::git::tree(&repo, sha),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        let Ok(run_dir) = self.sweep_run_dir() else {
            return false;
        };
        if !same_tree || !crate::spine::shared_dir(&run_dir).join("out").is_dir() {
            return false;
        }
        if std::fs::create_dir_all(&run_dir).is_err() {
            return false;
        }
        if self.compiled_in_run {
            let dest = run_dir.join("compiled.txt");
            if !crate::candidates::compiled_set_present(&dest) {
                let Ok(dir) = crate::squish::shared_build_dir(&repo) else {
                    return false;
                };
                let paths = match crate::compiled::generate(&dir.join("worktree"), &dir.join("out"))
                {
                    Ok(p) if !p.is_empty() => p,
                    _ => return false,
                };
                if std::fs::write(&dest, format!("{}\n", paths.join("\n"))).is_err() {
                    return false;
                }
            }
        }
        std::fs::write(crate::spine::baseline_marker(&run_dir), format!("{sha}\n")).is_ok()
    }

    /// Open the squish picker (`B`): every batch branch with the commits it carries that the
    /// checked-out branch does not hold; those with any are selected.
    pub(super) fn open_squish_picker(&mut self) {
        let repo = &self.cat.repo;
        let scan = crate::git::head(repo)
            .and_then(|head| crate::pending::scan(repo, &head, &[]).map(|p| (head, p)));
        let (_, p) = match scan {
            Ok(x) => x,
            Err(e) => {
                self.say(
                    format!("could not read the toboggan/* branches: {e:#}"),
                    true,
                );
                return;
            }
        };
        // Squish combines batches (docs/verbs.md S1); results, the preview and the chain are not
        // offered.
        let branches: Vec<(String, usize)> = p
            .branches
            .into_iter()
            .filter(|(b, _)| crate::gate::ns::is_batch(b))
            .collect();
        if branches.is_empty() {
            self.say(
                "no batch branches to squish: P or I exports marks as one",
                true,
            );
            return;
        }
        let width = branches.iter().map(|(b, _)| b.len()).max().unwrap_or(0);
        self.squish_names = branches.iter().map(|(b, _)| b.clone()).collect();
        let items = branches
            .iter()
            .map(|(b, n)| format!("{b:<width$}  {n:>4} unmerged"))
            .collect::<Vec<_>>();
        let checked = branches.iter().map(|(_, n)| *n > 0).collect();
        self.picker = Some(Picker {
            haystack: Vec::new(),
            kind: PickerKind::Squish,
            filtered: (0..items.len()).collect(),
            items,
            checked,
            cursor: 0,
            query: String::new(),
            title: Some(squish_title(self.squish_rtl)),
        });
    }

    /// The run directory of integrate passes started from the browser.
    pub(super) fn integrate_dir(&self) -> Result<PathBuf> {
        crate::integrate::browser_dir(&self.cat.repo)
    }
}
