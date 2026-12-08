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
2. Every pending `toboggan/*` branch, that one included, is replayed onto the checked-out branch
   with `squish --continue`, and built:
   - a commit that conflicts is dropped;
   - a breaker is found by bisection and dropped (`stack::build_dropping_breakers`, the same
     code the `integrate` command uses);
   - the rest is rebuilt.
3. On success the result is written as `toboggan/squish-<stamp>`, and the branches it replayed are
   retired to `refs/toboggan/attic/` (kept, not deleted). The result supersedes them, so the next
   batch does not meet a dropped commit again.
4. The finished view stays up with its report scrollable (`j`/`k`) until `Esc`; list keys still
   work beside it. The list marks each commit's outcome (`!` and stack BREAKS for a breaker,
   stack ok for one in the result), and the report (under `o`) lists every drop with its reason.
5. `M` merges the result into your branch. `K` keeps working on it.

A batch therefore always reflects everything queued, built on the real branch, never stacked on an
older attempt.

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
