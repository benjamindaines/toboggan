#!/usr/bin/env bash
#
# Stock kernel build orchestrator for the Zinwa Q25 (MediaTek MT6789 / Helio G99),
# targeting the ACK android12-5.10 (KMI generation 9) source tree at
# github.com/benjamindaines/android_kernel_xelex_mt6789.
#
# Design premises, established by inspection of the kernel and LineageOS device
# trees (LineageOS/android_device_xelex_Q25, branch lineage-23.2):
#   - The configuration is a fragment merge, not a single defconfig:
#     TARGET_KERNEL_CONFIG := gki_defconfig mgk.config entry_level.config q20_v12_factory.config
#     All four fragments are present under arch/arm64/configs and reproduce the
#     stock configuration deterministically.
#   - Vendor drivers are tristate (=m). 162 modules load at boot from
#     device/kernel/modules.load into vendor_dlkm, with additional early-boot
#     sets in modules.load.ramdisk and modules.load.recovery. Module vermagic is
#     bound to the exact kernel build; a kernel-only swap that retains stock
#     modules fails module load. Image.gz AND the module set are therefore both
#     boot-critical and must originate from the same compilation.
#   - Boot image is header v4 with the DTB embedded (BOARD_INCLUDE_DTB_IN_BOOTIMG),
#     a separate dtbo (BOARD_KERNEL_SEPARATED_DTBO), image name Image.gz, cmdline
#     "bootopt=64S3,32N2,64N2", and the offsets recorded in emit_geometry().
#   - The abi_gki compliance gate (build.config.mtk.check_gki) is a monitoring
#     step, not a boot requirement, and is omitted.
#   - Partition repack is performed by pack.sh; vbmeta regeneration and signing
#     are delegated to avbroot and are out of scope here.
#
# Usage:
#   ./build.sh <subcommand>
#
# Subcommands:
#   env            Emit resolved configuration and exit.
#   deps           Verify host build dependencies (Arch/Manjaro package hints on failure).
#   toolchain      Fetch and stage the pinned Clang prebuilt.
#   fetch-config   Optional: pull /proc/config.gz from a connected device for comparison.
#   defconfig      Merge gki_defconfig + device fragments into .config (stock baseline).
#   build          Compile Image.gz, dtbs, and modules (full rebuild).
#   build-kernel   Compile Image.gz + dtbs only (kernel-swap; modules are not rebuilt).
#   dist           Collect Image.gz, dtbs, stripped modules, and boot geometry into dist/.
#   all            deps -> toolchain -> defconfig -> build -> dist.
#   run-it         End-to-end: defconfig -> build -> dist -> pack.sh. Requires stockImages/.
#   run-test [<worktree> [<outdir>]]
#                  Non-interactive defconfig + build against an external kernel work tree, for the
#                  backport triage tool (toboggan). The work tree and out directory are taken from the
#                  arguments, or from BKT_WORKTREE and BKT_RUNDIR when the arguments are absent. dist is
#                  not run, so the exit status reflects only whether the kernel and all modules compile.
#   vermagic <stock.ko>
#                  Derive KERNEL_LOCALVERSION from a stock module (vermagic match).
#   clean          Remove out/ and dist/.
#
# Local overrides (KERNEL_DIR, KERNEL_LOCALVERSION, JOBS, LTO, ...) are read from ./local.env when present.
#
set -Eeuo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -f "${HERE}/local.env" ]] && source "${HERE}/local.env"

# ---- Source locations ----------------------------------------------------- #
KERNEL_DIR="${KERNEL_DIR:-${HERE}/src/android_kernel_xelex_mt6789}"
KERNEL_REPO="${KERNEL_REPO:-https://github.com/benjamindaines/android_kernel_xelex_mt6789}"
KERNEL_BRANCH="${KERNEL_BRANCH:-Zinwa_android_kernel_Q25}"

# Optional device-tree checkout, used only to cross-check the built module set
# against device/kernel/modules.load. Absent or empty skips the cross-check.
DEVICE_DIR="${DEVICE_DIR:-${HERE}/src/android_device_xelex_Q25}"

OUT_DIR="${OUT_DIR:-${HERE}/out}"
DIST_DIR="${DIST_DIR:-${HERE}/dist}"

# ---- Configuration recipe (authoritative, from the device tree) ----------- #
DEFCONFIG_BASE="${DEFCONFIG_BASE:-gki_defconfig}"
DEFCONFIG_FRAGMENTS="${DEFCONFIG_FRAGMENTS:-mgk.config entry_level.config q20_v12_factory.config}"

# ---- Toolchain ------------------------------------------------------------ #
CLANG_VER="${CLANG_VER:-clang-r416183b}"
CLANG_DIR="${CLANG_DIR:-${HERE}/toolchain/${CLANG_VER}}"
CLANG_URL="${CLANG_URL:-https://android.googlesource.com/platform/prebuilts/clang/host/linux-x86/+archive/refs/heads/main/${CLANG_VER}.tar.gz}"
CROSS_COMPILE_COMPAT="${CROSS_COMPILE_COMPAT:-arm-linux-gnueabi-}"

# LTO mode applied to the resolved .config: thin | full | none.
LTO="${LTO:-none}"

# Suffix appended to the kernel version to reproduce the stock UTS_RELEASE so
# that prebuilt (stock) modules pass the vermagic check. Derive it from a stock
# module with `./build.sh vermagic <stock.ko>`; empty yields a "+"-suffixed,
# stock-incompatible build.
KERNEL_LOCALVERSION="${KERNEL_LOCALVERSION:-}"

JOBS="${JOBS:-$(nproc)}"
ARCH=arm64

# ---- Boot geometry (from LineageOS/android_device_xelex_Q25 BoardConfig.mk) - #
BOOT_HEADER_VERSION="4"
KERNEL_BASE="0x3fff8000"
KERNEL_PAGESIZE="4096"
KERNEL_TAGS_OFFSET="0x07c88000"
RAMDISK_OFFSET="0x26f08000"
DTB_OFFSET="0x07c88000"
KERNEL_CMDLINE="bootopt=64S3,32N2,64N2"

# --------------------------------------------------------------------------- #
c_info()  { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
c_ok()    { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
c_warn()  { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
c_err()   { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; }
die()     { c_err "$*"; exit 1; }
on_err()  { c_err "failure at line ${1} (exit ${2}); prior phases remain valid and may be resumed"; }
trap 'on_err "${LINENO}" "$?"' ERR

kmake() {
  # LOCALVERSION is threaded through every invocation so that UTS_RELEASE is
  # identical across defconfig, Image, and modules stages.
  local lv=()
  [[ -n "${KERNEL_LOCALVERSION}" ]] && lv=(LOCALVERSION="${KERNEL_LOCALVERSION}")
  make -C "${KERNEL_DIR}" -j"${JOBS}" \
    O="${OUT_DIR}" ARCH="${ARCH}" \
    LLVM=1 LLVM_IAS=1 \
    CROSS_COMPILE=aarch64-linux-gnu- \
    CROSS_COMPILE_COMPAT="${CROSS_COMPILE_COMPAT}" \
    PATH="${CLANG_DIR}/bin:${PATH}" \
    "${lv[@]}" \
    "$@"
}

# --------------------------------------------------------------------------- #
cmd_env() {
  cat <<EOF
KERNEL_DIR           = ${KERNEL_DIR}
KERNEL_REPO          = ${KERNEL_REPO} (${KERNEL_BRANCH})
DEVICE_DIR           = ${DEVICE_DIR:-<unset: module cross-check skipped>}
OUT_DIR              = ${OUT_DIR}
DIST_DIR             = ${DIST_DIR}
DEFCONFIG_BASE       = ${DEFCONFIG_BASE}
DEFCONFIG_FRAGMENTS  = ${DEFCONFIG_FRAGMENTS}
CLANG_VER            = ${CLANG_VER}
CLANG_DIR            = ${CLANG_DIR}
CROSS_COMPILE_COMPAT = ${CROSS_COMPILE_COMPAT}
LTO                  = ${LTO}
KERNEL_LOCALVERSION  = ${KERNEL_LOCALVERSION:-<unset: build will be stock-incompatible (+ suffix)>}
JOBS                 = ${JOBS}
boot header          = ${BOOT_HEADER_VERSION}, dtb-in-boot, separated dtbo
EOF
}

cmd_deps() {
  local missing=()
  local tools=(git curl tar make bc bison flex perl python3 lz4 zip cpio rsync pahole)
  for t in "${tools[@]}"; do command -v "${t}" >/dev/null 2>&1 || missing+=("${t}"); done
  if ! { echo '#include <openssl/opensslv.h>' | cpp -o /dev/null 2>/dev/null; }; then
    missing+=("openssl-headers")
  fi
  if ((${#missing[@]})); then
    c_err "missing host dependencies: ${missing[*]}"
    cat >&2 <<'EOF'
Arch/Manjaro installation hint:
  sudo pacman -S --needed base-devel git curl bc bison flex perl python lz4 zip cpio rsync pahole openssl
  # 32-bit compat cross-compiler (compat vDSO), from AUR:
  #   yay -S arm-linux-gnueabi-gcc   (or disable CONFIG_COMPAT_VDSO)
EOF
    return 1
  fi
  c_ok "host dependencies satisfied"
}

ensure_kernel() {
  if [[ -f "${KERNEL_DIR}/Makefile" ]]; then return 0; fi
  c_info "kernel source absent; cloning ${KERNEL_REPO} (${KERNEL_BRANCH})"
  git clone -b "${KERNEL_BRANCH}" "${KERNEL_REPO}" "${KERNEL_DIR}"
  c_ok "kernel source staged at ${KERNEL_DIR}"
}

ensure_toolchain() {
  # make LLVM=1 resolves clang from PATH; without the pinned prebuilt on PATH it
  # silently falls back to the host clang, whose newer -Werror set (C23
  # prototype diagnostics, -Wbitwise-instead-of-logical, etc.) rejects this
  # android12-5.10 tree. The failure surfaces only when the =m modules compile,
  # not during Image.gz, so it is guarded before every build phase.
  local cc="${CLANG_DIR}/bin/clang"
  [[ -x "${cc}" ]] || die "pinned toolchain missing at ${cc}; run './build.sh toolchain' first"
  local ver; ver="$("${cc}" --version | sed -nE 's/.*clang version ([0-9]+).*/\1/p' | head -1)"
  [[ "${ver}" == "12" ]] || c_warn "clang major ${ver} at ${cc}; expected 12 (clang-r416183b) — newer clang breaks this tree"
}

cmd_toolchain() {
  if [[ -x "${CLANG_DIR}/bin/clang" ]]; then
    c_ok "toolchain present: $("${CLANG_DIR}/bin/clang" --version | head -1)"
    return 0
  fi
  c_info "fetching ${CLANG_VER}"
  mkdir -p "${CLANG_DIR}"
  curl -LSs "${CLANG_URL}" | tar -xz -C "${CLANG_DIR}"
  [[ -x "${CLANG_DIR}/bin/clang" ]] || die "toolchain extraction produced no clang binary; verify CLANG_URL"
  c_ok "toolchain staged: $("${CLANG_DIR}/bin/clang" --version | head -1)"
}

# Optional: recover the running kernel's embedded config for comparison against
# the fragment merge. Not required for the build.
cmd_fetch_config() {
  command -v adb >/dev/null 2>&1 || die "adb not found; install android-tools"
  local dst="${HERE}/config.gz.recovered"
  c_info "pulling /proc/config.gz via adb"
  adb shell 'cat /proc/config.gz' | gunzip > "${dst}" || die "config.gz retrieval failed; confirm CONFIG_IKCONFIG_PROC"
  c_ok "wrote ${dst} ($(wc -l < "${dst}") lines) for diff against out/.config"
}

# The merge order mirrors TARGET_KERNEL_CONFIG exactly; later fragments override
# earlier ones.
cmd_defconfig() {
  (($# == 0)) || die "defconfig takes no arguments (got: $*)"
  ensure_kernel
  ensure_toolchain
  local cfgdir="${KERNEL_DIR}/arch/arm64/configs"
  [[ -f "${cfgdir}/${DEFCONFIG_BASE}" ]] || die "base ${DEFCONFIG_BASE} absent under ${cfgdir}"
  mkdir -p "${OUT_DIR}"

  c_info "base defconfig: ${DEFCONFIG_BASE}"
  kmake "${DEFCONFIG_BASE}"

  local frags=() f
  for f in ${DEFCONFIG_FRAGMENTS}; do
    [[ -f "${cfgdir}/${f}" ]] || die "device fragment ${f} absent under ${cfgdir}"
    frags+=("${cfgdir}/${f}")
  done

  c_info "merging fragments: ${DEFCONFIG_FRAGMENTS}"
  ( cd "${KERNEL_DIR}" && ARCH="${ARCH}" \
      scripts/kconfig/merge_config.sh -m -O "${OUT_DIR}" "${OUT_DIR}/.config" "${frags[@]}" )

  c_info "setting LTO mode: ${LTO}"
  local sc="${KERNEL_DIR}/scripts/config --file ${OUT_DIR}/.config"
  case "${LTO}" in
    thin) ${sc} -e LTO_CLANG -e LTO_CLANG_THIN -d LTO_CLANG_FULL -d LTO_NONE ;;
    full) ${sc} -e LTO_CLANG -e LTO_CLANG_FULL -d LTO_CLANG_THIN -d LTO_NONE ;;
    none) ${sc} -d LTO_CLANG -d LTO_CLANG_THIN -d LTO_CLANG_FULL -e LTO_NONE ;;
    *) die "unknown LTO mode: ${LTO}" ;;
  esac

  # When a UTS suffix is pinned, CONFIG_LOCALVERSION_AUTO must be disabled or the
  # tree HEAD sha is appended after KERNEL_LOCALVERSION, producing a second "-g"
  # segment that diverges from the stock modules' single-sha vermagic. Any
  # CONFIG_LOCALVERSION baked by a fragment is cleared so only KERNEL_LOCALVERSION
  # contributes.
  if [[ -n "${KERNEL_LOCALVERSION}" ]]; then
    c_info "pinning UTS: disabling CONFIG_LOCALVERSION_AUTO, clearing CONFIG_LOCALVERSION"
    ${sc} -d LOCALVERSION_AUTO --set-str LOCALVERSION ""
  fi

  kmake olddefconfig
  c_ok "resolved .config at ${OUT_DIR}/.config"
}

cmd_build() {
  (($# == 0)) || die "build takes no arguments (got: $*)"
  export KCFLAGS="-Wno-error=frame-larger-than="
  ensure_kernel
  ensure_toolchain
  [[ -f "${OUT_DIR}/.config" ]] || die "no .config; run './build.sh defconfig' first"
  # Modules are boot-critical on this device and are always built.
  c_info "compiling Image.gz, dtbs, modules (jobs=${JOBS})"
  kmake Image.gz dtbs modules
  c_ok "build complete"
  ls -la "${OUT_DIR}/arch/arm64/boot/" 2>/dev/null || true
}

# Kernel-only build for the kernel-swap workflow. Image.gz and dtbs only; modpost
# still emits Module.symvers.
cmd_build_kernel() {
  (($# == 0)) || die "build-kernel takes no arguments (got: $*)"
  export KCFLAGS="-Wno-error=frame-larger-than="
  ensure_kernel
  ensure_toolchain
  [[ -f "${OUT_DIR}/.config" ]] || die "no .config; run './build.sh defconfig' first"
  c_info "compiling Image.gz + dtbs (kernel-only)"
  kmake Image.gz dtbs
  c_ok "kernel-only build complete"
  ls -la "${OUT_DIR}/arch/arm64/boot/Image.gz" 2>/dev/null || true
}

# Non-interactive build against an external kernel work tree, for the backport
# triage tool (toboggan). The triage tool cherry-picks each candidate onto a
# throwaway work tree and needs one command that resolves a stock .config and
# compiles the kernel and all modules, with the exit status as the sole verdict.
#
# KERNEL_DIR is re-pointed at the work tree, so ensure_kernel finds its Makefile
# and does not clone. The toolchain is resolved relative to this script; the
# fragment configs are read from the work tree's arch/arm64/configs.
cmd_run_test() {
  local wt="${1:-${BKT_WORKTREE:-}}"
  local out="${2:-}"
  [[ -n "${wt}" ]] || die "run-test: no kernel work tree given; pass it as an argument or set BKT_WORKTREE"
  [[ -d "${wt}" && -f "${wt}/Makefile" ]] \
    || die "run-test: '${wt}' is not a kernel source tree (no Makefile)"
  if [[ -z "${out}" ]]; then
    if [[ -n "${BKT_RUNDIR:-}" ]]; then out="${BKT_RUNDIR%/}/out"; else out="${wt%/}/.benos-kt-out"; fi
  fi

  KERNEL_DIR="$(cd "${wt}" && pwd)"
  OUT_DIR="${out}"
  DEVICE_DIR=""

  c_info "run-test: KERNEL_DIR=${KERNEL_DIR}"
  c_info "run-test: OUT_DIR=${OUT_DIR}"
  mkdir -p "${OUT_DIR}"
  cmd_defconfig
  cmd_build
  c_ok "run-test: kernel + modules compiled"
}

# Collect the boot-critical set and record the geometry pack.sh requires.
# Modules are stripped and staged; when DEVICE_DIR is provided, the built set is
# cross-checked against device/kernel/modules.load so that any module the ramdisk
# expects but the build did not produce is surfaced.
cmd_dist() {
  local boot="${OUT_DIR}/arch/arm64/boot"
  [[ -f "${boot}/Image.gz" ]] || die "Image.gz absent; run './build.sh build' first"
  mkdir -p "${DIST_DIR}" "${DIST_DIR}/modules"

  cp -v "${boot}/Image.gz" "${DIST_DIR}/"
  find "${boot}/dts" -name '*.dtb'  -exec cp -v {} "${DIST_DIR}/" \; 2>/dev/null || true
  find "${boot}/dts" -name '*.dtbo' -exec cp -v {} "${DIST_DIR}/" \; 2>/dev/null || true

  c_info "staging stripped modules"
  kmake INSTALL_MOD_PATH="${DIST_DIR}/modules_staging" INSTALL_MOD_STRIP=1 modules_install >/dev/null
  find "${DIST_DIR}/modules_staging" -name '*.ko' -exec cp {} "${DIST_DIR}/modules/" \; 2>/dev/null || true
  local built; built="$(find "${DIST_DIR}/modules" -name '*.ko' | wc -l)"
  ((built > 0)) || die "0 modules collected; the kernel was likely built with 'build-kernel' (no modules)" \
                       "instead of 'build'. This device requires vendor modules in vendor_dlkm to boot."
  c_ok "collected ${built} modules into ${DIST_DIR}/modules"

  if [[ -n "${DEVICE_DIR}" && -f "${DEVICE_DIR}/kernel/modules.load" ]]; then
    c_info "cross-checking against device modules.load"
    local miss=0 m
    while read -r m; do
      [[ -z "${m}" ]] && continue
      [[ -f "${DIST_DIR}/modules/${m}" ]] || { c_warn "expected by ramdisk but not built: ${m}"; miss=$((miss+1)); }
    done < "${DEVICE_DIR}/kernel/modules.load"
    ((miss==0)) && c_ok "all modules.load entries present" \
                || die "${miss} expected module(s) missing from the build; the device will not boot without them."
  else
    c_warn "DEVICE_DIR unset or modules.load absent; skipping modules.load cross-check"
  fi

  emit_geometry > "${DIST_DIR}/boot-geometry.txt"
  c_ok "artifacts in ${DIST_DIR}; next: ./pack.sh"
}

emit_geometry() {
  cat <<EOF
# Zinwa Q25 boot image geometry (LineageOS/android_device_xelex_Q25)
BOARD_BOOT_HEADER_VERSION=${BOOT_HEADER_VERSION}
BOARD_KERNEL_BASE=${KERNEL_BASE}
BOARD_KERNEL_PAGESIZE=${KERNEL_PAGESIZE}
BOARD_KERNEL_TAGS_OFFSET=${KERNEL_TAGS_OFFSET}
BOARD_RAMDISK_OFFSET=${RAMDISK_OFFSET}
BOARD_DTB_OFFSET=${DTB_OFFSET}
BOARD_KERNEL_CMDLINE=${KERNEL_CMDLINE}
BOARD_INCLUDE_DTB_IN_BOOTIMG=true
BOARD_KERNEL_SEPARATED_DTBO=true
BOARD_KERNEL_IMAGE_NAME=Image.gz
EOF
}

cmd_vermagic() {
  local ko="${1:-}"
  [[ -n "${ko}" && -f "${ko}" ]] || die "usage: vermagic <stock_module.ko>"
  command -v modinfo >/dev/null 2>&1 || die "modinfo (kmod) required"
  ensure_kernel
  local mv uts base suffix
  mv="$(modinfo -F vermagic "${ko}")" || die "no vermagic in ${ko}"
  uts="${mv%% *}"
  base="$(make -s -C "${KERNEL_DIR}" kernelversion 2>/dev/null || echo 5.10.198)"
  if [[ "${uts}" == "${base}"* ]]; then
    suffix="${uts#"${base}"}"
  else
    c_warn "stock UTS '${uts}' does not begin with make base '${base}'"
    suffix=""
  fi
  cat <<EOF
stock vermagic : ${mv}
stock UTS      : ${uts}
make base      : ${base}

Set in local.env so the build reproduces the stock UTS_RELEASE:
  KERNEL_LOCALVERSION=${suffix}
EOF
}

cmd_clean() {
  rm -rf "${OUT_DIR}";  c_ok "removed ${OUT_DIR}"
  rm -rf "${DIST_DIR}"; c_ok "removed ${DIST_DIR}"
}

cmd_all() {
  cmd_deps
  cmd_toolchain
  cmd_defconfig
  cmd_build
  cmd_dist
  c_ok "stock build sequence complete"
}

# End-to-end: stock images in stockImages/ -> rebuilt partition images in pack.sh's output directory.
cmd_run_it() {
  [[ -d "${HERE}/stockImages" || -n "${STOCK:-}" ]] \
    || die "stockImages/ absent; place the stock boot/vendor_boot/vendor_dlkm/dtbo images there (or set STOCK=)"
  cmd_defconfig
  cmd_build
  cmd_dist
  "${HERE}/pack.sh"
}

main() {
  local sub="${1:-}"; shift || true
  case "${sub}" in
    env)          cmd_env "$@" ;;
    deps)         cmd_deps "$@" ;;
    toolchain)    cmd_toolchain "$@" ;;
    fetch-config) cmd_fetch_config "$@" ;;
    defconfig)    cmd_defconfig "$@" ;;
    build)        cmd_build "$@" ;;
    build-kernel) cmd_build_kernel "$@" ;;
    dist)         cmd_dist "$@" ;;
    all)          cmd_all "$@" ;;
    run-it)       cmd_run_it "$@" ;;
    run-test)     cmd_run_test "$@" ;;
    vermagic)     cmd_vermagic "$@" ;;
    clean)        cmd_clean "$@" ;;
    ""|-h|--help) sed '/^set -E/q' "${BASH_SOURCE[0]}" | grep -E '^#( |$)' | sed -E 's/^# ?//' ;;
    *) die "unknown subcommand: ${sub} (see './build.sh --help')" ;;
  esac
}
main "$@"
