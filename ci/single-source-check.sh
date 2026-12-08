#!/usr/bin/env bash
# Single-source ratchet for configuration.
#
# Counts, in production code outside src/config.rs:
#   - a BKT_* key written as a whole string literal ("BKT_REPO"): use config::key::*;
#   - a direct environment read (env::var, env::var_os, env::vars): use config::get / the *Opts
#     groups (docs/configuration.md);
#   - a default restated as a literal ("android12-5.10", "toboggan-patches"): use config::default::*.
# User-facing text that merely mentions a key ("set BKT_BUILD_CMD or ...") is not counted. The count
# must never rise; the remaining sites are listed with their reason in docs/configuration.md.
set -u
cd "$(dirname "$0")/.."
NAME=single-source
BASELINE_FILE=ci/single-source-baseline.txt
PATTERN='"BKT_[A-Z_]+"|env::var(_os)?\(|env::vars(_os)?\(|"android12-5\.10"|"toboggan-patches"'
FILES=$(ls src/*.rs src/bin/*.rs | grep -vE 'src/config\.rs')
HINT="read settings through src/config.rs (docs/configuration.md)"
. ci/ratchet.sh
