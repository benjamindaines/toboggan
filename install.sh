#!/usr/bin/env bash
# toboggan installer.
#
# Run from a checkout, or on its own (downloaded from a release page): without a checkout next to
# it, the repository is cloned to $TOBOGGAN_HOME (default ~/.local/toboggan). Then:
#   1. builds the release binary (cargo build --release);
#   2. asks for the settings toboggan cannot find by itself and writes them to
#      ~/.config/toboggan/config.env (an existing file is kept unless --reconfigure is given);
#   3. installs the launcher to ~/.local/bin/toboggan; the launcher loads the settings and runs
#      the binary in the checkout.
#
# Options: --reconfigure (ask again), --yes (take every default), --no-build,
#          --branch <name> (build that branch: the checkout is switched to it first; also
#          TOBOGGAN_BRANCH). Without it the checkout stays on its current branch.

set -euo pipefail

REPO_URL=${TOBOGGAN_REPO_URL:-https://git.dgsd.ph/ben/BenOS-Kernel-Tool.git}
CONFIG_DIR=${XDG_CONFIG_HOME:-$HOME/.config}/toboggan
CONFIG=$CONFIG_DIR/config.env
BIN_DIR=${TOBOGGAN_BIN_DIR:-$HOME/.local/bin}

reconfigure=0
assume_yes=0
build=1
branch=${TOBOGGAN_BRANCH:-}
while [ $# -gt 0 ]; do
	case $1 in
	--reconfigure) reconfigure=1 ;;
	--yes | -y) assume_yes=1 ;;
	--no-build) build=0 ;;
	--branch)
		[ $# -ge 2 ] || { echo "install.sh: --branch needs a name" >&2; exit 2; }
		branch=$2
		shift
		;;
	--branch=*) branch=${1#--branch=} ;;
	-h | --help)
		sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
		exit 0
		;;
	*)
		echo "install.sh: unknown option $1" >&2
		exit 2
		;;
	esac
	shift
done

need() { command -v "$1" >/dev/null 2>&1 || { echo "install.sh: $1 not found ($2)" >&2; exit 1; }; }
need git "install git"
need cargo "install Rust: https://rustup.rs"

# ---- checkout -----------------------------------------------------------------------------------
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
if [ -f "$here/Cargo.toml" ] && grep -q '^name = "toboggan"' "$here/Cargo.toml"; then
	TOBOGGAN_HOME=${TOBOGGAN_HOME:-$here}
else
	TOBOGGAN_HOME=${TOBOGGAN_HOME:-$HOME/.local/toboggan}
	if [ -d "$TOBOGGAN_HOME/.git" ]; then
		[ -n "$branch" ] || git -C "$TOBOGGAN_HOME" pull --ff-only
	else
		git clone ${branch:+--branch "$branch"} "$REPO_URL" "$TOBOGGAN_HOME"
	fi
fi

# Switch to the requested branch: fetched from origin, then fast-forwarded. git refuses the switch
# when uncommitted changes would be overwritten, so a dirty checkout stops the install here.
if [ -n "$branch" ]; then
	if git -C "$TOBOGGAN_HOME" remote get-url origin >/dev/null 2>&1; then
		git -C "$TOBOGGAN_HOME" fetch origin "$branch"
	fi
	git -C "$TOBOGGAN_HOME" switch "$branch"
	if git -C "$TOBOGGAN_HOME" rev-parse --verify -q "origin/$branch" >/dev/null; then
		git -C "$TOBOGGAN_HOME" merge --ff-only "origin/$branch"
	fi
fi
echo "checkout: $TOBOGGAN_HOME ($(git -C "$TOBOGGAN_HOME" branch --show-current || echo detached))"

# ---- build --------------------------------------------------------------------------------------
if [ "$build" = 1 ]; then
	(cd "$TOBOGGAN_HOME" && cargo build --release)
fi

# ---- settings -----------------------------------------------------------------------------------
# ask VAR "question" default: prints the answer (the default on empty input or --yes).
ask() {
	local q=$1 def=$2 ans
	if [ "$assume_yes" = 1 ]; then
		printf '%s\n' "$def"
		return
	fi
	read -r -e -p "$q [${def}]: " ans </dev/tty || true
	printf '%s\n' "${ans:-$def}"
}

abs() {
	if [ -z "$1" ]; then
		return
	fi
	(cd "$1" 2>/dev/null && pwd) || printf '%s\n' "$1"
}

if [ -f "$CONFIG" ] && [ "$reconfigure" = 0 ]; then
	echo "settings: keeping $CONFIG (--reconfigure asks again)"
else
	echo
	echo "Settings (written to $CONFIG; plain KEY=value lines, edit any time)."
	guess_repo=$PWD
	git -C "$guess_repo" rev-parse --git-dir >/dev/null 2>&1 || guess_repo=
	repo=$(abs "$(ask "Kernel repository (absolute path)" "${BKT_REPO:-$guess_repo}")")
	git -C "$repo" rev-parse --git-dir >/dev/null 2>&1 ||
		echo "  note: $repo is not a git repository yet"
	base=$(ask "Base: the branch the tree is worked on" "${BKT_BASE:-HEAD}")
	upstream=$(ask "Upstream branch the fixes come from" "${BKT_UPSTREAM:-android12-5.10}")
	build_cmd=$(ask "Build command (run in the build directory; BKT_WORKTREE names the tree)" \
		"${BKT_BUILD_CMD:-make -j\$(nproc)}")
	build_dir=$(abs "$(ask "Build directory" "${BKT_BUILD_DIR:-$repo}")")
	vulns=$(ask "kernel.org vulns checkout" "${BKT_VULNS_DIR:-$HOME/.local/share/toboggan/vulns}")
	if [ ! -d "$vulns/.git" ] && [ ! -d "$vulns/cve" ]; then
		clone=$(ask "  $vulns does not exist; clone it now (y/n)" y)
		if [ "$clone" = y ]; then
			mkdir -p "$(dirname "$vulns")"
			git clone "${TOBOGGAN_VULNS_URL:-https://git.kernel.org/pub/scm/linux/security/vulns.git}" \
				"$vulns" || echo "  clone failed; clone it by hand to $vulns (TOBOGGAN_VULNS_URL picks a mirror)"
		fi
	fi
	vulns=$(abs "$vulns")
	cores_all=$(nproc 2>/dev/null || echo 4)
	fg_cores=$(ask "Cores for work you start (commands, browser actions)" "${BKT_CORES:-$cores_all}")
	cores=$(ask "Cores for background work (first scan, secure worker; 0 = off)" \
		"${BKT_BG_CORES:-$(((cores_all + 1) / 2))}")

	mkdir -p "$CONFIG_DIR"
	if [ -f "$CONFIG" ]; then
		cp "$CONFIG" "$CONFIG.bak"
	fi
	{
		echo "# toboggan settings, written by install.sh $(date +%F)."
		echo "# Loaded by the launcher (~/.local/bin/toboggan); ./.toboggan.env overrides per directory."
		printf 'BKT_REPO=%q\n' "$repo"
		printf 'BKT_BASE=%q\n' "$base"
		printf 'BKT_UPSTREAM=%q\n' "$upstream"
		printf 'BKT_BUILD_CMD=%q\n' "$build_cmd"
		printf 'BKT_BUILD_DIR=%q\n' "$build_dir"
		printf 'BKT_VULNS_DIR=%q\n' "$vulns"
		printf 'BKT_CORES=%q\n' "$fg_cores"
		[ "$cores" != 0 ] && printf 'BKT_BG_CORES=%q\n' "$cores"
		echo "# BKT_UPSTREAM_URL, BKT_VULNS_PULL, BKT_DETACH, BKT_DISK_MIN, BKT_START_FILTER:"
		echo "# see docs/configuration.md."
	} >"$CONFIG"
	echo "settings: wrote $CONFIG"
fi

# ---- launcher -----------------------------------------------------------------------------------
mkdir -p "$BIN_DIR"
sed "s|^TOBOGGAN_HOME=.*|TOBOGGAN_HOME=\${TOBOGGAN_HOME:-\"$TOBOGGAN_HOME\"}|" \
	"$TOBOGGAN_HOME/scripts/toboggan" >"$BIN_DIR/toboggan.tmp"
chmod +x "$BIN_DIR/toboggan.tmp"
mv "$BIN_DIR/toboggan.tmp" "$BIN_DIR/toboggan"
echo "launcher: $BIN_DIR/toboggan -> $TOBOGGAN_HOME/target/release/toboggan"
case ":$PATH:" in
*":$BIN_DIR:"*) ;;
*) echo "note: $BIN_DIR is not on PATH; add it to your shell profile" ;;
esac
echo
echo "Done. Run 'toboggan' (the browser), 'toboggan -d' (background worker only),"
echo "'toboggan self-update' (pull + rebuild)."
