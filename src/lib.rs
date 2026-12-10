// toboggan (also installed as benos-kt): backport triage for ACK android12-5.10 fixes.
//
// The spine applies each candidate commit onto a pristine checkout of the target base, runs a
// configurable build command, and classifies the outcome (builds / build-breaks / build-timeout /
// conflict / already-applied / irrelevant). Results are an append-only JSONL store so a run resumes
// after an interruption. The report subcommand prints a triage-ordered summary until the browser
// front-end (gitomic's reused commit browser) lands.
//
// The build is not described here: the `--build-cmd` string maps the exported BKT_* variables onto the
// build system's own (for example `KERNEL_DIR=$BKT_WORKTREE OUT_DIR=$BKT_RUNDIR/out build.sh build`), so
// this tool carries no build-system or credential specifics.

pub mod active;
pub mod annotate;
pub mod archive;
pub mod browse;
pub mod build;
pub mod candidates;
pub mod catalog;
pub mod cli;
pub mod compiled;
pub mod config;
pub mod conflict;
pub mod control;
pub mod diagnose;
pub mod events;
pub mod export;
pub mod gate;
pub mod git;
pub mod integrate;
pub mod memo;
pub mod merge;
pub mod overview;
pub mod pending;
pub mod progress;
pub mod reference;
pub mod report;
pub mod reset;
pub mod resolve;
pub mod resolve_ui;
pub mod results;
pub mod revert;
pub mod secure;
pub mod spine;
pub mod squish;
pub mod stack;
pub mod survey;
pub mod text;
pub mod verdict;
pub mod worktree;
