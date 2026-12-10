
![terminal ui of toboggan Linux Kernel management tool](https://github.com/benjamindaines/toboggan/blob/main/screenshots/Screenshot_20261208_210934.png)

![terminal ui of toboggan Linux Kernel management tool](https://github.com/benjamindaines/toboggan/blob/main/screenshots/Screenshot_20261208_211025.png)

![terminal ui of toboggan Linux Kernel management tool](https://github.com/benjamindaines/toboggan/blob/main/screenshots/Screenshot_20261208_211412.png)

![terminal ui of toboggan Linux Kernel management tool](https://github.com/benjamindaines/toboggan/blob/main/screenshots/Screenshot_20261208_212118.png)

![terminal ui of toboggan Linux Kernel management tool](https://github.com/benjamindaines/toboggan/blob/main/screenshots/Screenshot_20261208_213034.png)

![terminal ui of toboggan Linux Kernel management tool](https://github.com/benjamindaines/toboggan/blob/main/tobo_.jpg?raw=true)

# toboggan

Backport triage for Android ACK fixes into downstream kernels. Does cumlative recursive builds, while minimizing storage consumption as much. as possible. Scans commits to identify those which are irrelevant, introduce published CVEs, fix published CVEs, as well as those which conflict or break the build. When a stack of commits doesn't build, the stack is bisected to identify which commit breaks it. Breakage is identified on a file / line level. A/B choices are remembered and applied in future conflicts. Additionally, a reference / upstream or sibling repo can be used to see how the conflict / breakage has been solved by repos. 

Background processing of incoming CVEs, a report and list of potential patches will be ready to greet you when opening the app (after an initial scan of your tree). CVE introduction commits are highlighted as well as their fixes. Revert commits with no fixes, patch those that can be patched. 

Test stacks are built as branches, tools are included to "squish" these side branches into a unified stack for externally building and testing on hardware, once validated, merge into your main tree and reclaim your drive space. 

Trivially triage and apply hundreds of commits in a single day. 

Fully scriptable and hookable. It is possible to completely automate the process or even to build a whole new or custom UI of any kind; the background daemon connects via socket or ooga-booga it with bash commands and json outputs. 

Zero systemd dependency. OpenRC and Systemd service / unit files included. Or start it with cron for all it cares. 

Repeat after me, everything is a file and anything else is an abomination. 

Couldn't possibly be easier to install. Download install.sh from the releases page, run it, answer a few questions and that's it (rust toolchain required... but you should be able to handle installing cargo if you're building a kernel). 

run toboggan self-update to check and update at any time. that's it. really. 

## Classification

| status           | meaning                                                            |
|------------------|--------------------------------------------------------------------|
| `builds`         | applied cleanly and the build command succeeded                    |
| `build_breaks`   | applied cleanly but the build command failed                       |
| `build_timeout`  | applied cleanly but the build exceeded `--timeout`                 |
| `conflict`       | did not apply; a hand merge is required                            |
| `already_applied`| the change is already present on base (empty cherry-pick)          |
| `irrelevant`     | touched no compiled path, or only `--ignore-paths` prefixes         |

## Usage

```
Apply, build, classify ACK 5.10 backport candidates.

With no subcommand the interactive browser opens (the browse options below apply); the subcommands run unattended.

Usage: toboggan [OPTIONS]
       toboggan <COMMAND>

Commands:
  browse         Open the interactive browser (the default when no subcommand is given)
  run            Apply, build, and classify candidates onto a base
  report         Print a summary table over a results file
  list           List the commits around the base, upstream above and history below, joined with a sweep's results; the text form of the browser's list
  revert-impact  Report what else a revert would implicate: reverse Fixes links, moot CVE fixes, path overlap, and whether the combined revert applies cleanly
  compiled-set   Emit the set of kernel-tree files that went into a build, from its Kbuild `.cmd` files, for use as the sweep's `--compiled-set` relevance filter
  integrate      Stack a chosen candidate set onto a base in upstream order and build it once, to check the whole selection applies and builds together; on a conflict or break, suggest commits that touch the affected files
  export         Write a patch series that carries chosen commits onto the base: reverts of commits in the base and picks of upstream commits, each as its own patch. Nothing is built
  cves           CVE triage of the tree: every CVE an in-tree commit introduces, worst first (to revert, open with a fix upstream, patched), and the fixes on offer upstream
  pending        List the upstream commits that the toboggan/* side branches carry and the checked-out branch does not hold yet, as a candidate list: `run --candidates <file> --redo` sweeps them again, `export --list <file>` rebuilds the stack (reverts included)
  squish         Flatten several side branches (by default every toboggan/* branch) into one new branch on the base: every distinct commit replayed once, in each branch's own order, branch by branch. Halts with a report at the first conflict or build failure; writes only a new branch
  merge          Merge a tested side branch (an export or integrate branch) into the checked-out branch with `git merge --no-ff`, keeping each commit's author and message. Refuses a detached HEAD, an operation in progress, and uncommitted changes to tracked files; never pushes
  build-safe     Exit 0 when nothing toboggan is running in the repository holds state that a reset, clean or checkout of it could destroy; otherwise list the running jobs and exit 1. For build scripts to call before they reset the tree. Called from a job's own build (BKT_WORKTREE set), that job is not counted
  secure         Secure every open CVE in the build on one stack (branch toboggan-secure): upstream CVE fixes picked below and above the high-water mark in alternating batches, introducers with no fix reverted, each batch built once and bisected on a break. Resumes per base; SIGUSR1 pauses, SIGUSR2 resumes. Report in <git-common-dir>/benos-kernel-tool/secure/report.txt
  reset          Clear toboggan's state in the repository, asking before each step: stop the secure worker, move <git-common-dir>/benos-kernel-tool aside (benos-kernel-tool.old-<time>), prune git's work tree registry, delete each toboggan ref (shas listed in refs.txt)
  worker         Query or steer the running secure worker over its control socket: `status` (prints its status as JSON), `pause`, `resume`, `stop`. Exit 1 when no worker answers
  help           Print this message or the help of the given subcommand(s)

Options:
      --repo <REPO>
          Repository to operate in
          
          [env: BKT_REPO=/home/ben/cdn/git/theFuture/BenOS-tools/kernel/src/android_kernel_xelex_mt6789]
          [default: .]

      --base <BASE>
          Base revision: the commit the work starts on (the list's centre, the stack's foot)
          
          [env: BKT_BASE=Zinwa_Q25_kernel_mt6789]
          [default: HEAD]

      --upstream <UPSTREAM>
          Upstream tip; `base..upstream` holds the candidates and fixes on offer
          
          [env: BKT_UPSTREAM=]
          [default: android12-5.10]

      --results <RESULTS>
          Results file to join. When omitted it is resolved as `report` resolves it; with no run at all, every upstream commit shows as not swept

      --run-dir <RUN_DIR>
          Run directory whose results are joined. Overrides --name

      --name <NAME>
          Run name under <git-common-dir>/benos-kernel-tool/runs/

      --patch-dir <PATCH_DIR>
          Parent directory for exported patch series; each export gets a timestamped directory here
          
          [env: BKT_PATCH_DIR=]
          [default: toboggan-patches]

      --vulns-dir <VULNS_DIR>
          Local kernel.org vulns checkout: CVE identifiers for the commits involved
          
          [env: BKT_VULNS_DIR=/home/ben/cdn/git/theFuture/BenOS-tools/kernel/.untracked/tool-test/vulns]

      --compiled-set <COMPILED_SET>
          Compiled-set file: commits touching none of its paths are treated as not compiled
          
          [env: BKT_COMPILED=/home/ben/cdn/git/theFuture/BenOS-tools/kernel/.compiled.txt]

      --build-cmd <BUILD_CMD>
          Build command, run via `sh -c` with the BKT_* build variables exported (see docs/configuration.md). Runs in the work tree unless --build-dir is given
          
          [env: BKT_BUILD_CMD=kbuild run-test]

      --build-dir <BUILD_DIR>
          Working directory for the build command (for a wrapper that resolves its toolchain relative to where it runs); the work tree is still passed as BKT_WORKTREE. Default: the work tree
          
          [env: BKT_BUILD_DIR=/home/ben/cdn/git/theFuture/BenOS-tools/kernel]

      --chain
          Start on the integrated chain's tip (`toboggan/integrated`, moved by `K`) when it is ahead of --base. Without this flag the browser starts on --base itself: integrate replays every pending side branch onto it, so the chain is no longer needed to build on earlier work

  -d, --daemon
          Start only the background secure worker (see `secure`), detached, and exit. The browser attaches to a running worker when it opens

      --bg-cores <BG_CORES>
          Cores the background secure worker's builds may use (pinned with taskset, run at nice 19, exported as BKT_JOBS). Unset or 0: the browser starts no worker of its own
          
          [env: BKT_BG_CORES=20]

      --start-filter <START_FILTER>
          View the list opens with: `compiled` hides rows that touch no compiled file (as `R`) once a compiled set is loaded; `all` shows every row
          
          [env: BKT_START_FILTER=]
          [default: compiled]
          [possible values: compiled, all]

  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version

Environment (also read from the settings file; a flag outranks its variable; empty = unset):
  BKT_CONFIG         settings file to read (default ~/.config/toboggan/config.env); none: no file
  BKT_REPO           kernel repository (--repo; default .)
  BKT_BASE           base revision (--base; default HEAD)
  BKT_UPSTREAM       upstream tip (--upstream; default android12-5.10)
  BKT_UPSTREAM_URL   web link for an upstream commit in merge messages; {sha} is replaced
  BKT_BUILD_CMD      build command (--build-cmd)
  BKT_BUILD_DIR      directory the build command runs in (--build-dir; default the work tree)
  BKT_VULNS_DIR      kernel.org vulns checkout (--vulns-dir)
  BKT_COMPILED       compiled-set file (--compiled-set)
  BKT_PREFIX         path prefixes treated as irrelevant, comma-separated (--ignore-paths)
  BKT_PATCH_DIR      parent of exported patch series (--patch-dir; default toboggan-patches)
  BKT_CORES          cores for work you start (default all)
  BKT_BG_CORES       cores for the background secure worker (--bg-cores; default all)
  BKT_DISK_MIN       free disk space (e.g. 20G) at or below which the worker waits (--disk-min)
  BKT_NO_FIRST_SCAN  worker skips its first scan (--no-first-scan)
  BKT_VULNS_PULL     seconds between vulns pulls while the worker idles; 0 never (--vulns-pull)
  BKT_START_FILTER   list view the browser opens with: compiled or all (--start-filter)
  BKT_DETACH         how the worker detaches: auto, systemd or plain
  BKT_BATCH          commits per integrate batch (default 25)
  BKT_CANDIDATES     apply-checked build candidates the worker keeps per base (default 50)
  BKT_FAIL_STREAK    background builds failing in a row before the worker stops building (default 5)
  BKT_EVENTS         JSON event stream: - (stdout), fd:N or a path

Exported to the build command:
  BKT_WORKTREE       the work tree to build
  BKT_BASE           resolved base sha
  BKT_CANDIDATE      candidate sha (a stack's head for integrate, squish, secure)
  BKT_RUNDIR         run directory, for out-of-tree output
  BKT_JOBS           cores for this build (BKT_CORES, or BKT_BG_CORES in the worker)

Full reference: docs/configuration.md
```
### Documentation that needs to be updated:
(may not still be accurate)
```
benos-kt run --repo <kernel> --base <target-tip> \
    ( --range <ack-tip | A..B> | --candidates <file> | --stdin ) \
    --build-cmd '<command>' [--run-dir <dir>] [--timeout <secs>] \
    [--compiled-set <paths-file>] [--ignore-paths <prefix,...>] [--redo] [--skip-baseline]

benos-kt report [<results.jsonl>] [--repo <dir>] [--name <label>] [--run-dir <dir>]
```

`report` with no arguments resolves the results from the run directory, the same place `run` writes: the `default` run under the repository, or the most recent run when runs are labelled with `--name`. Pass a file, `--run-dir`, or `--name` to pick a specific one.

`--range` takes either a bare ref or a range expression. A bare `TIP` means `base..TIP` — every upstream
commit past the apply base. A range `A..B` (or `A...B`) is passed to `git rev-list` verbatim, so an
arbitrary slice of upstream can be tested independently of the base, for example
`--range android12-5.10~1888..android12-5.10~1842`. The candidates are still applied onto `--base`.

The `--build-cmd` string is run via `sh -c` with these variables exported; it maps them onto the build
system's own, so this tool holds no build-system or credential specifics:

| variable        | value                                   |
|-----------------|-----------------------------------------|
| `BKT_WORKTREE`  | the work tree to build (`KERNEL_DIR`)   |
| `BKT_BASE`      | the resolved base sha                    |
| `BKT_CANDIDATE` | the candidate sha being classified       |
| `BKT_RUNDIR`    | the run directory (for an out-of-tree `O=`) |

By default the command runs in the candidate's work tree. A build wrapper that locates its toolchain
relative to its own directory must instead run from that directory; pass `--build-dir` for that, and the
work tree is still handed over as `BKT_WORKTREE`.

BenOS-tools `build.sh` (not posted yet) provides a `run-test` subcommand that consumes this contract (stock `defconfig` +
`build`, no features, device tree excluded, exit status as the verdict), so the wiring is:

```
benos-kt run --repo <kernel> --base <target-tip> --range <ack-tip> \
    --build-dir /path/to/BenOS-tools/kernel \
    --build-cmd './build.sh run-test'
```

`run-test` reads `BKT_WORKTREE` and `BKT_RUNDIR` itself, so no inline environment mapping is needed.
Build output lives out-of-tree under `BKT_RUNDIR`, so it survives the per-candidate reset and an
incremental rebuild compiles only what the candidate changed.

## Ignoring unenforced paths

`--ignore-paths <prefix,...>` classifies a candidate `irrelevant` when **every** path it changed begins
with one of the given prefixes, without applying or building it. This drops churn in tree regions the
target build does not enforce before it reaches the conflict list. For this kernel the GKI symbol lists
are the case: the build omits the `check_gki` gate, so symbol-list commits conflict noisily but mean
nothing to the build.

```
--ignore-paths android/abi_gki_
```

In one observed 8-candidate sweep, five of seven conflicts touched only `android/abi_gki_*`; the filter
reduces the hand-merge pile to the two genuine source conflicts.

## Status (out of date, needs to be updated)

Phase 1 of the build order (apply → build → classify) is implemented. Candidate
generation/ranking (CVE join, relevance) and the TUI front-end (gitomic's commit browser, reused) are
not yet built.

## Stopping a run

One Ctrl-C (SIGINT) stops the run cleanly: the in-progress build is terminated, the current candidate is left unclassified so a resumed run re-evaluates it, the loop ends, and the summary prints. Results are written per candidate as the run proceeds, so a run killed by any means keeps everything already classified; `benos-kt report <results.jsonl>` prints the summary over a partial file.

## Results

`<run-dir>/results.jsonl` is append-only, one record per candidate, keyed by candidate sha. A re-run
without `--redo` skips candidates already recorded, so an interrupted run resumes. Per-candidate build
logs are under `<run-dir>/logs/`.
