# Verbs: squish, integrate, merge

This file is the contract for the three verbs that turn picked commits into work-branch history.
Squish is the mechanism; integrate and merge do not combine branches any other way: their content
is what squish gives them. The original design of squish is issue #2.
Every other description (README, `?` help, footer hints, wiki, issue comments) links here instead
of restating it. A change to any rule below changes this file and its contract test in the same
commit; a receipt states "verb contract: unchanged" or names the rule that changed.

Terms:

- **Work branch**: the branch checked out in the repository (`main`, `lineage-23.2`, ...).
- **Batch**: one `toboggan/<stamp>` branch written by exporting marks (`P`, or the first step of
  `I`). Batches are the user's staged choices.
- **Combined result**: one branch holding every live batch replayed onto the work branch
  (`toboggan/squish-<stamp>`).
- **Base**: the tree the list sweeps against. After a green integrate it is the newest combined
  result (`toboggan/integrated` points at it).

## Squish (`B`, `toboggan squish`): the mechanism

> Essentially the merge process of integrate without the build, so the user can use that
> constructed branch externally: build the kernel and put it in a ROM to make sure it boots and
> runs. Squish should do it correctly, since it is the mechanism that integrate and merge use; they
> do not re-implement something else, their content is given to them via squish. The delicate part
> is that nothing gets clobbered or re-conflicted. (Ben, issues #2 and #33)

Must:

- S1. Replay every unique commit of the given batches (default: every batch) as its own commit
  (author, message, provenance trailer kept; never flattened into one commit), in chronological
  order, each batch in its own order. The base is the newest built result when the work branch is
  an ancestor of it, else the work branch, with that result as a first layer when the work branch
  does not hold it (`merge::combine_base`). A commit whose source the base already carries is not
  replayed.
- S2. De-duplicate: a commit carried by several batches (same sha, same provenance, or same
  patch-id) is replayed once, at its first position.
- S3. Direction decides collisions: left to right, the later batch's version of a duplicate wins;
  right to left, the earlier one's. The losing version is named in the report.
- S4. Replay recorded conflict resolutions (rerere) so a conflict settled once is not met again.
- S5. Exclude batches that diverge from the work branch beyond the limit (an android12-5.10-sized
  gap) unless asked explicitly.
- S6. Report every commit: replayed, duplicate (and which copy won), conflict, or dropped. Nothing
  is lost silently.
- S7. Write one new branch and nothing else; strict mode (the default) halts at the first conflict
  and writes nothing; continue mode (used by integrate) leaves the conflicting commit out and
  reports it.
- S8. The result of a plain squish is `toboggan/squish-preview`, a branch that can be checked out,
  moved on every squish.

Must never:

- S9. Build. (`B` passes no build command; the engine builds only when integrate or merge
  hands it one.)
- S10. Move, rewrite, retire or delete a source branch; move the base; merge into the work branch;
  push.

## Integrate (`I`): squish + build

> Takes all the staged batches, which are their own little branches, combines them all together
> properly and does the build process, but leaves the individual branches unmerged. It advances the
> base and keeps that state to build against next round. (Ben, issue #33)

Must:

- I1. Get its content from squish (continue mode) over every live batch, on the base S1 names:
  no other combine step.
- I2. Build the squish result once; on a break, find the breaker, drop it, and build again. Every
  drop is listed in the report.
- I3. On green: move the base (and `toboggan/integrated`) to the result and sweep the next round
  against it. A green result, drops included, is approved state for merge.
- I4. Retire superseded integrate results to the attic (`refs/toboggan/attic/`).

Must never:

- I5. Merge into the work branch.
- I6. Retire, delete or rewrite a batch branch.

## Merge (`M`, `toboggan merge`): the final export

> The final export. If a merge is run without the integrate step first, it runs integrate as part
> of the process; with no errors or conflicts it merges, otherwise the user explicitly drops
> commits or fixes the issues, so they are to blame for what gets merged. Post-integrated state is
> approved. (Ben, issue #33)

Must:

- M1. When the newest built result holds every live batch's commits (but the newest integrate's
  approved drops) and the work branch is an ancestor of it, merge it without building again.
- M2. Otherwise run integrate first with squish in strict mode: any conflict or break stops the
  merge with nothing merged, and names the commits for the user to fix or drop.
- M3. Merge as one merge commit on the work branch (`Merge toboggan/squish-<stamp> into <work
  branch>`, listing the commits), keeping uncommitted edits.
- M4. After the merge, retire the merged batches to the attic.

Must never:

- M5. Push, or merge a tree that no build has passed.

## Where each rule lives

| rule | code | test |
|---|---|---|
| S1 | `squish::plan` (batches by `gate::ns::is_batch`; `carried` filter), `merge::combine_base` | `tests/squish.rs` `continue_keeps_the_integrated_chain`, `integrate_builds_on_the_last_result_and_retires_what_it_supersedes` |
| S2, S3 | `squish::plan` | `default_set_folds_duplicates_and_writes_a_new_branch`, `differing_duplicate_keeps_the_winning_layer` |
| S4 | `git::stack_commit_with` (rerere) | `src/resolve.rs` `a_hand_resolution_is_replayed_by_later_stacks_and_can_be_forgotten` |
| S5 | `squish::plan` | `divergent_branch_is_excluded_by_default` |
| S6, S7 | `squish::run`, `squish::render` | `conflict_halts_and_names_the_earlier_commit`, `skipped_commits_are_left_out_and_reported` |
| S8 | `squish::run` (`PREVIEW`) | `the_preview_is_moved_on_every_squish`, `tests/merge.rs` `browser_squish_writes_the_preview_and_m_integrates_then_merges` |
| S9, S10 | `browse/integrate.rs` `start_squish_with` (`Combine::Squish`: `--no-build`) | `browser_squish_writes_the_preview_and_m_integrates_then_merges` |
| I1-I3 | `start_squish_with` (`Combine::Integrate`), `browse/job.rs` `tick_job`, `keep_working` | `keep_working_chains_batches_and_m_merges_the_whole_chain` |
| I4, I6 | `squish::retire_superseded` | `integrate_builds_on_the_last_result_and_retires_what_it_supersedes`, `continue_drops_the_conflict_and_the_breaker_and_writes_the_rest` |
| I5 | integrate never calls `merge::merge` | `keep_working_chains_batches_and_m_merges_the_whole_chain` |
| M1 | `browse/overview.rs` `merge_plan`, `merge::newest_result`, `merge::unintegrated` | `keep_working_chains_batches_and_m_merges_the_whole_chain` |
| M2 | `merge_plan`, `Combine::Merge` (`--skip-approved`), `tick_job` | `browser_squish_writes_the_preview_and_m_integrates_then_merges`, `skipped_commits_are_left_out_and_reported` |
| M3 | `gate::merge_into_head` | `merge_guards_then_merges_with_a_merge_commit`, `merge_keeps_uncommitted_edits_the_merge_does_not_touch` |
| M4 | `merge::retire_merged` | `merge_guards_then_merges_with_a_merge_commit`, `the_overview_lists_a_green_integrate_merges_it_and_retires_it` |
| M5 | `merge::merge` (`tested`) | `merge_refuses_a_tree_no_build_has_passed` |

## Housekeeping (not a verb)

- `G` in `V` and `toboggan reset` reclaim the attic and old build trees; neither runs `git gc`.
- (Proposed, not decided) One toboggan instance per repository at a time: a second browser on the
  same repository opens read-only or refuses.
- `h` functions as a directional key, moving the cursor. some items exist off the side of the screen until they are summoned with `h`. the h context menu for commits is an exmaple of this. 
- escape is the only "back" key 
- search must always be summoned with `/` and should never be the default state that they keyboard enters into. 
- All picks must be run, never blocked by a remembered failure. If they are to be blocked by memeory, it must be smart enough to know whether it will break in the current configuration (packages may have been reverted that allow it to build clean), not simply that it has broken in the past. 
