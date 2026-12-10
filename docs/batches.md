# Batches: how picks get built

Design: issue #2, comments "Design: build against the real branch…" and "Design addendum: builds
happen in batches…".

## The rule

Builds are expensive and are thrown away whenever the base moves; apply checks are cheap. So the
tool checks continuously and builds in batches:

| step | builds? | who |
|---|---|---|
| find relevant CVE fixes, and introducers to revert where no fix exists | no | worker |
| apply-check candidates against the base (`applies`, or `conflict`) | no | worker, `run --apply-only` |
| build a batch: your marks plus everything pending, on the real branch | yes | `I` / `squish --continue` |
| build candidates in idle time (CVE stacking) | yes, until a failure streak | worker |

## States

`applies`: cherry-picks cleanly onto the base, not built: a build candidate. It sorts with the
actionable states. A run that builds (a plain `run`, or a batch) settles it as builds, breaks or
conflict.

## `I` in the browser

1. Your marks, at most `BKT_BATCH` (25), oldest upstream first, are exported as a side branch. Any
   more stay marked for the next batch.
2. Every batch (`toboggan/*` exports; not results, the preview or the chain), that one
   included, is replayed with `squish --continue` onto the newest built result when the checked-out
   branch is an ancestor of it (the base the last `I` advanced to), else onto the checked-out
   branch; commits whose source the base already carries are not replayed again. The result is
   built:
   - a commit that conflicts is dropped;
   - a breaker is found by bisection and dropped (`stack::build_dropping_breakers`, the same
     code the `integrate` command uses);
   - the rest is rebuilt.
3. On success the result is written as `toboggan/squish-<stamp>`; the results it supersedes (those
   it descends from) are retired to `refs/toboggan/attic/`. The batches stay live until a merge
   holds them ([verbs.md](verbs.md) I4, I6).
4. The base moves onto the result and the next sweep starts in the background; the finished view
   stays up with its report scrollable (`j`/`k`) until `Esc`. The list marks each commit's outcome,
   and the report (under `o`) lists every drop with its reason.
5. `M` merges the newest result into your branch when it holds every batch, else integrates
   strictly first ([verbs.md](verbs.md) M1, M2).

The contract for `I`, `B` and `M` is [verbs.md](verbs.md).

## Worker

- **Main job, no builds:** CVE fixes, introducers to revert, apply checks.
- **Pool:** the first scan apply-checks the backlog until `BKT_CANDIDATES` (50) build candidates stand
  for the base. A moved base discards at most that many one-second checks.
- **Streak:** the CVE stacking (its builds) stops on a base after `BKT_FAIL_STREAK` (5) failures in a
  row. A break or a conflict counts; irrelevant and already-present commits are neither success nor
  failure. A new base starts fresh.

## Settings

`BKT_BATCH`, `BKT_CANDIDATES`, `BKT_FAIL_STREAK` (see `toboggan -h`, `docs/configuration.md`).

## Not done yet

- The worker's apply-checked pool is shown in the list (`applies`) but is not yet offered
  automatically for the next batch beyond the existing "CVE commits the worker verified" offer.

## History

Before this, `I` exported the marks and ran `integrate` on the current base. After `K` that base
was the integrated chain (`toboggan/integrated`), so every batch stacked on the previous one, and
the chain carried old attempts forward. Three things went wrong with that:

- a commit already in the chain re-applied as empty and failed the export;
- a commit that conflicted only because of another mark was never recorded;
- the first scan built every backlog commit (thousands of builds), and those were discarded on the
  next base move.

The chain is still there behind `--chain`.

2026-12-10 (issue #33): integrate builds on the newest result again (Ben's definition: integrate
advances the base and builds against it next round), and keeps the batches live. The two problems
above that came from stacking are covered differently now: commits whose source the base already
carries are filtered out of the replay, and continue mode records every conflict and breaker.
