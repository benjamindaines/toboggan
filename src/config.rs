// Configuration: the single source of truth for every setting toboggan reads.
//
// Every BKT_* key name, every default value, the shared command-line option groups and the
// foreground/background core split live in this module. No other module names a BKT_* key, reads
// the process environment for a setting, or restates a default; each asks this module instead
// (`key::*`, `default::*`, the `*Opts` groups, `cores()`, `jobs()`). docs/configuration.md records
// the rule and the precedence; ci/single-source-check.sh fails the build when a BKT_ literal or an
// `env::var` call appears outside this file.
//
// Precedence, highest first: command-line flag, process environment, the user's settings file
// (`~/.config/toboggan/config.env`, or `$XDG_CONFIG_HOME/toboggan/`), built-in default. `load()`
// realises the third tier by copying file values into the environment beneath anything already
// set, so clap's `env` handling then covers flag > env > file uniformly. An empty BKT_* variable
// is treated as unset.

use std::path::PathBuf;

use anyhow::{Context, Result};

/// Path of the user's settings file.
pub fn user_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("toboggan").join("config.env"))
}

/// Set `key=value` in the user's settings file: the line for `key` is replaced (an `export` line
/// too), or appended when there is none. Returns the file's path.
pub fn set_user(key: &str, value: &str) -> Result<PathBuf> {
    let path = user_path().context("no HOME to place ~/.config/toboggan/config.env in")?;
    set_in(&path, key, value)?;
    Ok(path)
}

/// `set_user` on an explicit file.
pub fn set_in(path: &std::path::Path, key: &str, value: &str) -> Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let line = format!("{key}={value}");
    let mut found = false;
    let mut out: Vec<String> = text
        .lines()
        .map(|l| {
            let t = l.trim_start();
            let t = t.strip_prefix("export ").unwrap_or(t);
            if t.starts_with(&format!("{key}=")) && !found {
                found = true;
                line.clone()
            } else {
                l.to_string()
            }
        })
        .collect();
    if !found {
        out.push(line);
    }
    std::fs::write(path, out.join("\n") + "\n")
        .with_context(|| format!("writing {}", path.display()))
}

/// Bytes free to an unprivileged user on the filesystem holding `path`.
pub fn disk_free(path: &std::path::Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    (unsafe { libc::statvfs(c.as_ptr(), &mut st) } == 0)
        .then(|| st.f_bavail as u64 * st.f_frsize as u64)
}

/// A size such as `20G`, `512M`, `1.5T` or a plain byte count (powers of 1024).
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mult) = match s.chars().last()?.to_ascii_uppercase() {
        'K' => (&s[..s.len() - 1], 1u64 << 10),
        'M' => (&s[..s.len() - 1], 1 << 20),
        'G' => (&s[..s.len() - 1], 1 << 30),
        'T' => (&s[..s.len() - 1], 1 << 40),
        _ => (s, 1),
    };
    let v: f64 = num.trim().parse().ok()?;
    (v >= 0.0).then(|| (v * mult as f64) as u64)
}

/// Names of every setting read from the environment or the settings file, and of every variable
/// exported to the build command.
pub mod key {
    /// Path of the settings file to read instead of the user's; `none` reads no file.
    pub const CONFIG: &str = "BKT_CONFIG";
    pub const REPO: &str = "BKT_REPO";
    pub const BASE: &str = "BKT_BASE";
    pub const UPSTREAM: &str = "BKT_UPSTREAM";
    pub const UPSTREAM_URL: &str = "BKT_UPSTREAM_URL";
    pub const BUILD_CMD: &str = "BKT_BUILD_CMD";
    pub const BUILD_DIR: &str = "BKT_BUILD_DIR";
    pub const VULNS_DIR: &str = "BKT_VULNS_DIR";
    pub const COMPILED: &str = "BKT_COMPILED";
    pub const PREFIX: &str = "BKT_PREFIX";
    pub const PATCH_DIR: &str = "BKT_PATCH_DIR";
    /// Cores for work the user started (foreground commands and the browser's own actions).
    pub const CORES: &str = "BKT_CORES";
    /// Cores for the background secure worker.
    pub const BG_CORES: &str = "BKT_BG_CORES";
    /// Scheduling niceness of the background secure worker's builds.
    pub const BG_NICE: &str = "BKT_BG_NICE";
    pub const DISK_MIN: &str = "BKT_DISK_MIN";
    pub const NO_FIRST_SCAN: &str = "BKT_NO_FIRST_SCAN";
    pub const VULNS_PULL: &str = "BKT_VULNS_PULL";
    pub const START_FILTER: &str = "BKT_START_FILTER";
    pub const DETACH: &str = "BKT_DETACH";
    /// Commits per integrate batch.
    pub const BATCH: &str = "BKT_BATCH";
    /// Apply-checked build candidates the worker keeps per base.
    pub const CANDIDATES: &str = "BKT_CANDIDATES";
    /// Failed background builds in a row after which the worker stops building until the base moves.
    pub const FAIL_STREAK: &str = "BKT_FAIL_STREAK";
    /// Build stacked commits again even when a break is remembered for them.
    pub const RETRY_KNOWN: &str = "BKT_RETRY_KNOWN";
    /// Related trees consulted for how they carry a commit that conflicts.
    pub const REFERENCE: &str = "BKT_REFERENCE";
    /// Where a command writes its JSON event stream: `-`, `fd:N` or a path (see `events.rs`).
    pub const EVENTS: &str = "BKT_EVENTS";
    /// Also exported to the build command: the work tree being built.
    pub const WORKTREE: &str = "BKT_WORKTREE";
    /// Exported to the build command only.
    pub const CANDIDATE: &str = "BKT_CANDIDATE";
    pub const RUNDIR: &str = "BKT_RUNDIR";
    pub const JOBS: &str = "BKT_JOBS";
}

/// Every setting a user may put in the environment or the settings file, with a one-line
/// description, in the order `-h` lists them. Variables exported to builds are listed apart.
pub const SETTINGS: &[(&str, &str)] = &[
    (
        key::CONFIG,
        "settings file to read (default ~/.config/toboggan/config.env); none: no file",
    ),
    (key::REPO, "kernel repository (--repo; default .)"),
    (key::BASE, "base revision (--base; default HEAD)"),
    (
        key::UPSTREAM,
        "upstream tip (--upstream; default android12-5.10)",
    ),
    (
        key::UPSTREAM_URL,
        "web link for an upstream commit in merge messages; {sha} is replaced",
    ),
    (key::BUILD_CMD, "build command (--build-cmd)"),
    (
        key::BUILD_DIR,
        "directory the build command runs in (--build-dir; default the work tree)",
    ),
    (key::VULNS_DIR, "kernel.org vulns checkout (--vulns-dir)"),
    (key::COMPILED, "compiled-set file (--compiled-set)"),
    (
        key::PREFIX,
        "path prefixes treated as irrelevant, comma-separated (--ignore-paths)",
    ),
    (
        key::PATCH_DIR,
        "parent of exported patch series (--patch-dir; default toboggan-patches)",
    ),
    (key::CORES, "cores for work you start (default all)"),
    (
        key::BG_CORES,
        "cores for the background secure worker (--bg-cores; default all)",
    ),
    (
        key::BG_NICE,
        "niceness of the worker's builds, 0 (default, as docker) to 19 (yields to all)",
    ),
    (
        key::DISK_MIN,
        "free disk space (e.g. 20G) at or below which the worker waits (--disk-min)",
    ),
    (
        key::NO_FIRST_SCAN,
        "worker skips its first scan (--no-first-scan)",
    ),
    (
        key::VULNS_PULL,
        "seconds between vulns pulls while the worker idles; 0 never (--vulns-pull)",
    ),
    (
        key::START_FILTER,
        "list view the browser opens with: compiled or all (--start-filter)",
    ),
    (
        key::DETACH,
        "how the worker detaches: auto, systemd or plain",
    ),
    (key::BATCH, "commits per integrate batch (default 25)"),
    (
        key::CANDIDATES,
        "apply-checked build candidates the worker keeps per base (default 50)",
    ),
    (
        key::FAIL_STREAK,
        "background builds failing in a row before the worker stops building (default 5)",
    ),
    (
        key::REFERENCE,
        "reference trees, space-separated name=<ref> or name=<url>#<branch> (see `refs`)",
    ),
    (
        key::RETRY_KNOWN,
        "true: build commits again although a break is remembered for them (default false)",
    ),
    (key::EVENTS, "JSON event stream: - (stdout), fd:N or a path"),
];

/// Variables toboggan exports to every build command (`build::env`).
pub const BUILD_EXPORTS: &[(&str, &str)] = &[
    (key::WORKTREE, "the work tree to build"),
    (key::BASE, "resolved base sha"),
    (
        key::CANDIDATE,
        "candidate sha (a stack's head for integrate, squish, secure)",
    ),
    (key::RUNDIR, "run directory, for out-of-tree output"),
    (
        key::JOBS,
        "cores for this build (BKT_CORES, or BKT_BG_CORES in the worker)",
    ),
];

/// The environment section of `toboggan -h`, built from `SETTINGS` and `BUILD_EXPORTS`.
pub fn env_help() -> String {
    let w = SETTINGS
        .iter()
        .chain(BUILD_EXPORTS)
        .map(|(k, _)| k.len())
        .max()
        .unwrap_or(0);
    let mut s = String::from(
        "Environment (also read from the settings file; a flag outranks its variable; empty = unset):\n",
    );
    for (k, d) in SETTINGS {
        s.push_str(&format!("  {k:<w$}  {d}\n"));
    }
    s.push_str("\nExported to the build command:\n");
    for (k, d) in BUILD_EXPORTS {
        s.push_str(&format!("  {k:<w$}  {d}\n"));
    }
    s.push_str("\nFull reference: docs/configuration.md");
    s
}

/// Built-in defaults, the bottom precedence tier.
pub mod default {
    pub const REPO: &str = ".";
    pub const BASE: &str = "HEAD";
    pub const UPSTREAM: &str = "android12-5.10";
    /// Web view of an upstream commit; `{sha}` is replaced. Used for links in merge messages when
    /// a commit carries no `Link:` trailer of its own.
    pub const UPSTREAM_URL: &str = "https://android.googlesource.com/kernel/common/+/{sha}";
    pub const PATCH_DIR: &str = "toboggan-patches";
    pub const START_FILTER: &str = "compiled";
    pub const BATCH: usize = 25;
    pub const CANDIDATES: usize = 50;
    pub const FAIL_STREAK: usize = 5;
    /// Niceness of the worker's builds: 0, the class of ordinary processes and of containers
    /// started by docker, so a short-lived runner shares the cores instead of starving the build.
    pub const BG_NICE: i32 = 0;
}

/// Copy the settings file into the environment beneath any variable already set, and drop empty
/// BKT_* variables, so that every later read sees flag > env > file > default. Called once, first
/// thing in `cli::main`, before arguments are parsed.
pub fn load() {
    for (k, v) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("BKT_") && v.is_empty() {
            // SAFETY: single-threaded at this point (called before any thread is spawned).
            unsafe { std::env::remove_var(&k) };
        }
    }
    let path = match get(key::CONFIG).as_deref() {
        Some("none") => return,
        Some(p) => PathBuf::from(p),
        None => match user_path() {
            Some(p) => p,
            None => return,
        },
    };
    let Ok(text) = std::fs::read_to_string(&path) else {
        return;
    };
    for (k, v) in parse_env_file(&text) {
        if std::env::var_os(&k).is_none() && !v.is_empty() {
            // SAFETY: as above.
            unsafe { std::env::set_var(&k, &v) };
        }
    }
}

/// `KEY=value` pairs of a settings file: `export` prefixes, comments and blank lines skipped, one
/// level of single or double quotes and shell `%q` backslash escapes removed.
pub fn parse_env_file(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let t = l.trim();
            if t.is_empty() || t.starts_with('#') {
                return None;
            }
            let t = t.strip_prefix("export ").unwrap_or(t);
            let (k, v) = t.split_once('=')?;
            let k = k.trim();
            if !k.starts_with("BKT_") {
                return None;
            }
            Some((k.to_string(), unquote(v.trim())))
        })
        .collect()
}

fn unquote(v: &str) -> String {
    if v.len() >= 2 && v.starts_with('\'') && v.ends_with('\'') {
        return v[1..v.len() - 1].to_string();
    }
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        return v[1..v.len() - 1].to_string();
    }
    let mut out = String::with_capacity(v.len());
    let mut it = v.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            if let Some(n) = it.next() {
                out.push(n);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A setting's current value: environment (already merged with the settings file by `load`).
pub fn get(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

/// Whether a work is running for the user in the foreground or as the background secure worker.
/// The two are given different core budgets (`key::CORES`, `key::BG_CORES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Foreground,
    Background,
}

static ROLE: std::sync::OnceLock<Role> = std::sync::OnceLock::new();

/// Fix this process's role. The secure worker sets `Background`; everything else stays
/// `Foreground`. A second call is ignored.
pub fn set_role(role: Role) {
    let _ = ROLE.set(role);
}

/// This process's role (`Foreground` unless `set_role(Background)` was called).
pub fn role() -> Role {
    ROLE.get().copied().unwrap_or(Role::Foreground)
}

/// Cores available on the machine.
pub fn machine_cores() -> usize {
    std::thread::available_parallelism().map_or(4, |n| n.get())
}

fn parse_cores(key: &str) -> Option<usize> {
    get(key)?.trim().parse::<usize>().ok().filter(|&n| n > 0)
}

/// Cores configured for `role`, `None` when unset (or 0). Foreground: `BKT_CORES`. Background:
/// `BKT_BG_CORES`.
pub fn configured_cores(role: Role) -> Option<usize> {
    match role {
        Role::Foreground => parse_cores(key::CORES),
        Role::Background => parse_cores(key::BG_CORES),
    }
}

/// Apply a command-line core count for `role` (a flag outranks the environment): it is written to
/// the role's key so every later read, in this process and in the builds it starts, sees it.
/// Called during argument handling, before any thread is spawned.
pub fn set_cores(role: Role, n: usize) {
    let k = match role {
        Role::Foreground => key::CORES,
        Role::Background => key::BG_CORES,
    };
    // SAFETY: single-threaded at this point (see the doc comment).
    unsafe { std::env::set_var(k, n.to_string()) };
}

/// Cores `role` may use: the configured value, else every core on the machine.
pub fn cores(role: Role) -> usize {
    configured_cores(role)
        .unwrap_or_else(machine_cores)
        .min(machine_cores())
}

/// Parallelism for this process's own work (git processes in a survey, builds' `BKT_JOBS`): the
/// cores of its role.
pub fn jobs() -> usize {
    cores(role())
}

fn count(k: &str, default: usize) -> usize {
    get(k)
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

/// Commits per integrate batch (`BKT_BATCH`).
pub fn batch() -> usize {
    count(key::BATCH, default::BATCH)
}

/// Apply-checked build candidates the worker keeps per base (`BKT_CANDIDATES`).
pub fn candidates() -> usize {
    count(key::CANDIDATES, default::CANDIDATES)
}

/// Failed background builds in a row before the worker stops building (`BKT_FAIL_STREAK`).
pub fn fail_streak() -> usize {
    count(key::FAIL_STREAK, default::FAIL_STREAK)
}

/// The editor for hand resolution (`toboggan resolve`, `X`): `$VISUAL`, `$EDITOR`, else `vi`.
pub fn editor() -> String {
    std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .ok()
        .filter(|e| !e.trim().is_empty())
        .unwrap_or_else(|| "vi".to_string())
}

/// One reference tree (`BKT_REFERENCE`): a branch of the repository itself, or a branch of
/// another repository that `toboggan refs --fetch` copies into the reference cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub name: String,
    /// The repository to fetch from; `None` for a ref of the kernel repository itself.
    pub url: Option<String>,
    /// The branch (remote) or ref (local).
    pub branch: String,
}

/// The reference trees configured in `BKT_REFERENCE`.
pub fn references() -> Vec<Reference> {
    parse_references(get(key::REFERENCE).as_deref().unwrap_or(""))
}

/// Parse `name=<ref>` and `name=<url>#<branch>` entries separated by whitespace, `,` or `;`.
/// Entries without a name or a branch are skipped.
pub fn parse_references(v: &str) -> Vec<Reference> {
    v.split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .filter_map(|e| {
            let (name, spec) = e.split_once('=')?;
            let (url, branch) = match spec.rsplit_once('#') {
                Some((u, b)) => (Some(u.to_string()), b.to_string()),
                None => (None, spec.to_string()),
            };
            (!name.is_empty() && !branch.is_empty() && url.as_deref() != Some("")).then(|| {
                Reference {
                    name: name.to_string(),
                    url,
                    branch,
                }
            })
        })
        .collect()
}

/// Whether remembered build breaks are ignored (`BKT_RETRY_KNOWN`): `true`, `yes`, `on` or `1`.
pub fn retry_known() -> bool {
    get(key::RETRY_KNOWN).is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Niceness of the background worker's builds (`BKT_BG_NICE`), within -20..=19; an unset,
/// unparsable or out-of-range value gives `default::BG_NICE`. A negative value needs
/// `CAP_SYS_NICE`; without it `nice` warns and runs the build at the caller's niceness.
pub fn bg_nice() -> i32 {
    parse_nice(get(key::BG_NICE).as_deref())
}

fn parse_nice(v: Option<&str>) -> i32 {
    v.and_then(|v| v.trim().parse::<i32>().ok())
        .filter(|n| (-20..=19).contains(n))
        .unwrap_or(default::BG_NICE)
}

/// The web link for upstream commit `sha` (`BKT_UPSTREAM_URL`, `{sha}` substituted).
pub fn upstream_url(sha: &str) -> String {
    get(key::UPSTREAM_URL)
        .unwrap_or_else(|| default::UPSTREAM_URL.to_string())
        .replace("{sha}", sha)
}

// Shared command-line option groups. Each subcommand flattens the groups it takes, so a key's
// flag, environment name, default and help text are declared once.

/// `--repo` / BKT_REPO.
#[derive(clap::Args, Debug, Clone)]
pub struct RepoOpts {
    /// Repository to operate in.
    #[arg(long, env = key::REPO, default_value = default::REPO)]
    pub repo: PathBuf,
}

impl RepoOpts {
    /// The repository as an absolute path.
    pub fn resolve(&self) -> anyhow::Result<PathBuf> {
        self.repo
            .canonicalize()
            .with_context(|| format!("resolving repo {}", self.repo.display()))
    }
}

/// `--base` / BKT_BASE: the commit the work starts on.
#[derive(clap::Args, Debug, Clone)]
pub struct BaseOpts {
    /// Base revision: the commit the work starts on (the list's centre, the stack's foot).
    #[arg(long, env = key::BASE, default_value = default::BASE)]
    pub base: String,
}

/// `--upstream` / BKT_UPSTREAM.
#[derive(clap::Args, Debug, Clone)]
pub struct UpstreamOpts {
    /// Upstream tip; `base..upstream` holds the candidates and fixes on offer.
    #[arg(long, env = key::UPSTREAM, default_value = default::UPSTREAM)]
    pub upstream: String,
}

/// `--build-cmd` / `--build-dir`.
#[derive(clap::Args, Debug, Clone, Default)]
pub struct BuildOpts {
    /// Build command, run via `sh -c` with the BKT_* build variables exported (see
    /// docs/configuration.md). Runs in the work tree unless --build-dir is given.
    #[arg(long, env = key::BUILD_CMD)]
    pub build_cmd: Option<String>,
    /// Working directory for the build command (for a wrapper that resolves its toolchain relative
    /// to where it runs); the work tree is still passed as BKT_WORKTREE. Default: the work tree.
    #[arg(long, env = key::BUILD_DIR)]
    pub build_dir: Option<PathBuf>,
}

impl BuildOpts {
    /// The build command, or an error naming how to set it, for commands that cannot run without one.
    pub fn require_cmd(&self) -> anyhow::Result<String> {
        self.build_cmd.clone().with_context(|| {
            format!(
                "a build command is required: --build-cmd or {}",
                key::BUILD_CMD
            )
        })
    }
}

/// `--vulns-dir` / BKT_VULNS_DIR.
#[derive(clap::Args, Debug, Clone, Default)]
pub struct VulnsOpts {
    /// Local kernel.org vulns checkout: CVE identifiers for the commits involved.
    #[arg(long, env = key::VULNS_DIR)]
    pub vulns_dir: Option<PathBuf>,
}

impl VulnsOpts {
    /// The vulns checkout, or an error naming how to set it, for commands that cannot run without one.
    pub fn require(&self) -> anyhow::Result<PathBuf> {
        self.vulns_dir.clone().with_context(|| {
            format!(
                "a vulns checkout is required: --vulns-dir or {}",
                key::VULNS_DIR
            )
        })
    }
}

/// `--compiled-set` / BKT_COMPILED.
#[derive(clap::Args, Debug, Clone, Default)]
pub struct CompiledOpts {
    /// Compiled-set file: commits touching none of its paths are treated as not compiled.
    #[arg(long, env = key::COMPILED)]
    pub compiled_set: Option<PathBuf>,
}

/// `--patch-dir` / BKT_PATCH_DIR.
#[derive(clap::Args, Debug, Clone)]
pub struct PatchDirOpts {
    /// Parent directory for exported patch series; each export gets a timestamped directory here.
    #[arg(long, env = key::PATCH_DIR, default_value = default::PATCH_DIR)]
    pub patch_dir: PathBuf,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_file_parsing() {
        let t = "# c\nexport BKT_REPO=/a\nBKT_BUILD_CMD='make -j8'\nBKT_X=a\\ b\nOTHER=1\n\nBKT_Q=\"q\"";
        let v = parse_env_file(t);
        assert_eq!(
            v,
            vec![
                ("BKT_REPO".into(), "/a".into()),
                ("BKT_BUILD_CMD".into(), "make -j8".into()),
                ("BKT_X".into(), "a b".into()),
                ("BKT_Q".into(), "q".into()),
            ]
        );
    }

    #[test]
    fn help_lists_every_key() {
        // Every `pub const` in `key` must appear in the -h environment section.
        let src = include_str!("config.rs");
        let block = &src[src.find("pub mod key {").unwrap()..];
        let block = &block[..block.find("\n}\n").unwrap()];
        let help = env_help();
        for line in block.lines() {
            if let Some(v) = line.trim().strip_prefix("pub const ") {
                let name = v.split('"').nth(1).unwrap();
                assert!(help.contains(name), "{name} missing from env_help()");
            }
        }
    }

    #[test]
    fn nice_parses_within_range() {
        assert_eq!(parse_nice(None), default::BG_NICE);
        assert_eq!(parse_nice(Some("19")), 19);
        assert_eq!(parse_nice(Some(" 5 ")), 5);
        assert_eq!(parse_nice(Some("-3")), -3);
        assert_eq!(parse_nice(Some("20")), default::BG_NICE);
        assert_eq!(parse_nice(Some("low")), default::BG_NICE);
    }

    #[test]
    fn upstream_url_substitutes() {
        assert!(upstream_url("abc").ends_with("/+/abc"));
    }
}
