# Configuration: one source of truth

Every setting toboggan reads passes through `src/config.rs`. The module holds:

- `key::*`: the name of every `BKT_*` variable, including those exported to the build command;
- `default::*`: every built-in default;
- the shared command-line option groups (`RepoOpts`, `BaseOpts`, `UpstreamOpts`, `BuildOpts`,
  `VulnsOpts`, `CompiledOpts`, `PatchDirOpts`), which subcommands flatten instead of declaring their
  own `--repo`, `--base`, … arguments;
- `load()`, which merges the settings file beneath the environment at start-up;
- the foreground/background core split (`Role`, `cores()`, `jobs()`).

## The rule for new code

1. A new setting gets a `key::` constant, and a `default::` constant if it has a default.
2. If a subcommand takes it as a flag, the flag is declared once: either in an existing `*Opts`
   group or in a new group in `config.rs`, flattened into each subcommand that takes it.
3. Code that needs a value asks `config` (`config::get(key::X)`, `config::jobs()`, a parsed `*Opts`
   field). It does not call `std::env::var`, write a `"BKT_X"` literal or restate a default.
4. Values exported to a build come from `build::env()`, which is the only place the build
   contract is assembled.

`ci/single-source-check.sh` fails the build when a `"BKT_X"` literal, an `env::var` call or a
restated default appears outside `config.rs`. Its baseline is 1:
`secure::spawn_detached` forwards the whole environment to `systemd-run` (`std::env::vars()`),
which is a pass-through of everything rather than a read of a setting. User-facing text that names
a variable ("set BKT_BUILD_CMD or …") is not counted.

## Precedence

Highest first:

1. command-line flag;
2. process environment;
3. the settings file: `~/.config/toboggan/config.env` (or `$XDG_CONFIG_HOME/toboggan/config.env`),
   or the file named by `BKT_CONFIG`; `BKT_CONFIG=none` reads no file;
4. built-in default.

`config::load()` (first thing in `cli::main`) copies tier 3 into the environment beneath anything
already set, so clap's `env` handling covers 1–3 uniformly. An empty `BKT_*` variable is treated as
unset, so `export BKT_COMPILED=` no longer makes `run` fail with "a value is required".

The launcher (`~/.local/bin/toboggan`) also sources the file and `./.toboggan.env`; the binary's
own read means a direct invocation (`target/release/toboggan`, a systemd unit) sees the same
settings.

Processes started by `cargo` (tests, `cargo run`) get `BKT_CONFIG=none` from
`.cargo/config.toml`, so the test suite does not depend on the machine's settings file.

## Cores: foreground and background

Two separate budgets:

| key | role | used for |
|---|---|---|
| `BKT_CORES` | foreground: commands the user runs, the browser's own actions | survey git processes, `BKT_JOBS` for builds |
| `BKT_BG_CORES` | background: the secure worker (and its first scan) | survey git processes, `BKT_JOBS`, `taskset` pinning, at niceness `BKT_BG_NICE` |

Unset (or 0) means every core on the machine. The secure worker marks its process `Background`
(`config::set_role`); everything else is `Foreground`. `secure --cores N` overrides `BKT_BG_CORES`
for that worker. `BKT_SURVEY_JOBS` is gone: the survey uses the cores of the role it runs in.

`BKT_BG_NICE` (default 0) sets the niceness of the worker's builds. At 0 they are in the same
scheduling class as ordinary processes and as containers started by docker, so a CI runner that
starts while a build runs shares the cores with it; the build keeps running either way. 19 is the
previous behaviour: the build gets about 1.5% of a contended core against any niceness-0 process.
Values outside -20..19 are ignored; a negative value needs `CAP_SYS_NICE`.

## Keys

| key | flag | default | meaning |
|---|---|---|---|
| `BKT_CONFIG` | | user settings file | settings file to read; `none` for none |
| `BKT_REPO` | `--repo` | `.` | kernel repository |
| `BKT_BASE` | `--base` | `HEAD` | base revision (`merge --base`: the base the branch was tested on; no default) |
| `BKT_UPSTREAM` | `--upstream` | `android12-5.10` | upstream tip |
| `BKT_UPSTREAM_URL` | | `https://android.googlesource.com/kernel/common/+/{sha}` | web link for an upstream commit in merge messages |
| `BKT_BUILD_CMD` | `--build-cmd` | | build command (required by `run`, `integrate`, `secure`) |
| `BKT_BUILD_DIR` | `--build-dir` | the work tree | directory the build command runs in |
| `BKT_VULNS_DIR` | `--vulns-dir` | | kernel.org vulns checkout (required by `secure`, `cves`) |
| `BKT_COMPILED` | `--compiled-set` | | compiled-set file |
| `BKT_PREFIX` | `--ignore-paths` | | path prefixes treated as irrelevant (comma-separated) |
| `BKT_PATCH_DIR` | `--patch-dir` | `toboggan-patches` | parent of exported patch series |
| `BKT_CORES` | | all cores | foreground core budget |
| `BKT_BG_CORES` | `--bg-cores`, `secure --cores` | all cores | background core budget |
| `BKT_BG_NICE` | | 0 | niceness of the worker's builds (19: yield to every other process) |
| `BKT_DISK_MIN` | `--disk-min` | | free-space floor for the worker |
| `BKT_NO_FIRST_SCAN` | `--no-first-scan` | | skip the worker's first scan |
| `BKT_VULNS_PULL` | `--vulns-pull` | 21600 s | vulns pull interval while idle |
| `BKT_START_FILTER` | `--start-filter` | `compiled` | the browser's opening view |
| `BKT_DETACH` | | `auto` | how the worker detaches: `systemd`, `plain`, `auto` |
| `BKT_BATCH` | | 25 | commits per integrate batch ([batches.md](batches.md)) |
| `BKT_CANDIDATES` | | 50 | apply-checked build candidates the worker keeps per base |
| `BKT_FAIL_STREAK` | | 5 | background build failures in a row before the worker stops building on a base |
| `BKT_REFERENCE` | | | reference trees: `name=<ref>` or `name=<url>#<branch>`, space-separated; URL entries are fetched blob-less by `toboggan refs --fetch` ([reference trees](../README.md#apply-verdicts-and-remembered-breaks)) |
| `BKT_RETRY_KNOWN` | | false | `true`: build commits again although a break is remembered for them ([apply verdicts](../README.md#apply-verdicts-and-remembered-breaks)) |
| `BKT_EVENTS` | | | where a command writes its JSON event stream: `-`, `fd:N`, a path ([events.md](events.md)) |
| `BKT_WORKTREE` | `build-safe --own-worktree` | | (set by toboggan for every build) |

Exported to every build command by `build::env()`:

| variable | value |
|---|---|
| `BKT_WORKTREE` | the work tree to build |
| `BKT_BASE` | resolved base sha |
| `BKT_CANDIDATE` | candidate sha (`integrate`, `squish`, `secure`: the stack head) |
| `BKT_RUNDIR` | run directory, for out-of-tree output |
| `BKT_JOBS` | the core budget of the process running the build (`BKT_CORES` or `BKT_BG_CORES`) |

## History

Before issue #3 each subcommand declared its own `BKT_*` arguments (15 copies of `--repo`, 8 of
`--base`). They disagreed: `merge`, `run` and `integrate` had no `--base` default while the other
five used `HEAD`, so an unset `BKT_BASE` behaved differently by command. `BKT_JOBS` was exported
only by the secure worker's builds, and `BKT_SURVEY_JOBS` was read in two places with different
precedence. The audit that found these is the wiki page "Audit: LLM-pattern bug check 2026-12-07".
