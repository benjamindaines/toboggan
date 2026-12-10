# The git gate

Modelled on gitomic's write gate (`ben/gitomic`, `src/gate.rs`, README "Write gate"), sized for
toboggan, which writes much less: refs, one merge, and commits in its own scratch work trees.

## Layers

| module | may |
|---|---|
| `src/git.rs` | build git processes (`git::cmd`, `git_out`, `run`), read anything, and work inside the tool's own scratch work trees (cherry-pick, revert, reset, commit) |
| `src/gate.rs` | change the user's repository: move or delete refs, merge into the checked-out branch, prune work-tree records, pull the vulns checkout |
| everything else | call the two above; never spawn git or name a write verb itself |

`ci/git-gate-check.sh` counts, outside `git.rs` and `gate.rs`, every `Command::new("git")`, every
argument list that leads with a write verb (`["update-ref", …]`, `["merge", …]`, `["commit", …]`,
…) and every literal of the tool's ref namespace. The baseline is 0 and the build fails if it rises.

## Rules

- **Compare-and-swap.** Every ref write is `git update-ref <name> <new> <old>`. A ref that moved
  between the read and the write is refused (`Outcome::Refused`), not overwritten.
- **Namespace.** `gate::ns` owns the tool's refs: branches under `toboggan/`, `toboggan-secure`, and
  private refs under `refs/toboggan/`. Inside the namespace the tool may move a ref anywhere and
  delete it. Outside it, a branch may only be created or fast-forwarded (`place_branch`), so
  `integrate --branch main` or `export --branch main` can no longer drop commits from `main`.
- **Create-only.** `squish --into` uses `create_branch`, which refuses an existing branch.
- **Deliberate rewinds** (integrate moving `--stack` back to the part that builds) use
  `move_tool_ref` with the old tip as the expected value, and print that tip.
- **The checked-out branch** changes only through `merge_into_head`: refused on a detached HEAD or
  an operation in progress. The merge is computed from commits alone (`git merge-tree`,
  `git commit-tree`), so uncommitted edits play no part in it; the checkout is then moved onto the
  merge as `git checkout` moves it, keeping the edits. Edits to files the merge also changes are
  stashed, carried across and re-applied, and stay in the stash only if they no longer apply. A
  conflicting merge changes nothing. Needs git 2.38 or later.
- **Refusals are safe.** `Outcome::ok()` turns a refusal into an error carrying its reason and
  recovery; nothing was written.

## Authorship

Commits the tool creates keep the source commit's author and author date: `git::stack_commit`
commits with `-C <source>` and then amends only the message. Every path that builds a stack uses
it: `export`, `integrate` (before issue #3 it committed `bkt-stack <sha>` under the runner's
identity, and those commits reached the tree through the integrated chain), `squish` and `secure`.
Export, integrate and secure take the message from `export::commit_message`: the original
message plus `(cherry picked from commit <sha>)`, and a CVE note when one applies. Squish replays
commits those paths already made and keeps their message as it is.

The merge commit carries the identity and date of whoever runs `merge`. Its message:

```
Merge toboggan/20261207-120000 into Zinwa_Q25_kernel_mt6789

3 commits merged:

0123456789ab net: fix a thing
    https://android.googlesource.com/kernel/common/+/<upstream sha>
89abcdef0123 mm: a subject longer than one hundred characters is cut at one hundred and ends in...
    https://lore.kernel.org/r/<message-id>
```

Commits are listed oldest first as `<12-char sha> <subject>`, with the subject cut at 100 characters
plus `...` (`text::subject_line`). Under each, the link to the change's write-up: the commit's own
`Link:` trailer (the mailing-list post) when it has one, else the upstream commit it was picked from
(`BKT_UPSTREAM_URL`, default the AOSP gitiles view of ACK). Forgejo also renders each short sha as a
link to that commit in the repository.

## Not gated

The tool's scratch work trees (`<git-common-dir>/benos-kernel-tool/…/worktree`) are reset,
cherry-picked into and committed to by `git.rs` directly. They hold nothing the user wrote and are
recreated at will. Their branch tips reach the user's refs only through the gate.
