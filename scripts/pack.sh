#!/usr/bin/env bash
#
# pack.sh — assemble flashable Zinwa Q25 partition images from build.sh artifacts
#           and the unpacked stock (OEM) images. Consolidates the former mkboot.sh
#           (boot) and packparts.sh (vendor_dlkm, vendor_boot, dtbo) into one
#           orchestrator so a single invocation produces every repacked image with
#           a correct, self-consistent AVB footer.
#
# Position in the pipeline:
#   build.sh all  ->  dist/  ->  pack.sh  ->  out/  ->  avbroot ota patch (sign)
#
# Directory layout (all paths relative to this script's directory, override via env):
#   ./dist/          build.sh output (Image.gz, dtbs, *.dtbo, modules/, boot-geometry.txt)
#   ./stockImages/   raw OEM partition images, the authoritative source of per-device
#                    parameters. pack.sh unpacks these itself into the per-run work root:
#                      boot.img        magiskboot unpack (kernel/ramdisk/dtb)
#                      vendor_dlkm.img avbroot avb unpack -> afsr unpack (ext4 fs_tree)
#                      vendor_boot.img avbroot avb unpack -> avbroot boot unpack (ramdisk.img.*, dtb.img)
#                      dtbo.img        avbroot avb unpack -> mkdtboimg dump (container params)
#   ./out/           finished images land here (boot.img, vendor_dlkm.img, ...)
#   ./mkdtboimg.py   co-located dtbo container tool, invoked but never absorbed
#   ./staging_avb.pem  device AVB key used to re-foot the boot image
#
# Device variant (v1 vs v12) is selected implicitly by which images populate
# stockImages/: every partition derives its geometry, sizes, salts, and container
# framing from its own stock artifact, so no variant flag is hardcoded here.
#
# AVB footer policy:
#   boot         : signed hash footer, algorithm taken from the stock descriptor
#                  (Sha256Rsa2048 on this target). The stale footer magiskboot
#                  transcribes from stock describes the stock kernel, not the repacked
#                  payload; it is stripped and regenerated so the digest covers the
#                  actual repacked bytes. The descriptor template (partition name, salt,
#                  algorithm, rollback index, property descriptors, partition size) is
#                  read from the stock boot footer via avbroot avb unpack, so no boot
#                  parameter is hardcoded and the v1/v12 variant is tracked automatically.
#                  avbroot re-keys this correct descriptor during ota patch.
#   vendor_dlkm  : algorithm_type "None" footer, packed with --recompute-size because
#                  it is a dynamic hashtree partition inside super and a module swap
#                  changes its content size.
#   vendor_boot  : algorithm_type "None" footer, fixed partition size (standalone).
#   dtbo         : algorithm_type "None" footer, fixed partition size (standalone).
#   The authoritative signature for the "None" partitions lives in the main vbmeta,
#   which MUST be regenerated afterward (the emitted avbroot ota patch command does so).
#
# Output is UNSIGNED at the vbmeta level. The final avbroot ota patch step (printed on
# completion) regenerates vbmeta and signs against the device keys.
#
set -Eeuo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ---- Layout ---------------------------------------------------------------- #
DIST="${DIST:-${HERE}/dist}"
STOCK="${STOCK:-${HERE}/stockImages}"
OUT="${OUT:-${HERE}/out}"
MODULES_SRC="${MODULES_SRC:-${DIST}/modules}"     # flat, stripped .ko from build.sh dist

# Which partitions to (re)pack. boot is always produced; dtbo repacks only when its
# overlay changed. Drop entries to skip, e.g. PARTS="boot vendor_dlkm vendor_boot".
PARTS="${PARTS:-boot vendor_dlkm.img vendor_boot.img dtbo.img}"
MANAGER="$(find $DIST -type f -name '*-signed.apk')"

# ---- External tools -------------------------------------------------------- #
# Repository binaries directory. Tools are resolved from PATH first and from this directory second,
# so a host-native binary is preferred and the repository copy serves as the fallback.
BIN="${BIN:-${HERE}/../binaries}"
_tool() { command -v "$1" 2>/dev/null || { [[ -f "${BIN}/$1" ]] && printf '%s' "${BIN}/$1"; } || true; }
MAGISKBOOT="${MAGISKBOOT:-$(_tool magiskboot)}"
[[ -n "${MAGISKBOOT}" ]] || MAGISKBOOT="${BIN}/magiskboot"
MKBOOTIMG="${MKBOOTIMG:-$(command -v mkbootimg || command -v mkbootimg.py || true)}"
AFSR="${AFSR:-$(_tool afsr)}"
AVBROOT="${AVBROOT:-$(_tool avbroot)}"
# avbtool is stored as an argument vector. Resolution order: explicit AVBTOOL override, a PATH
# binary, then the repository copy in ${BIN} (or beside this script) run through python3 (the
# repository copy is not required to carry an executable bit). Used to strip the
# magiskboot-transcribed boot footer, to write the fallback footer, and to verify the result.
if [[ -n "${AVBTOOL:-}" ]]; then
  read -r -a AVBTOOL <<<"${AVBTOOL}"
elif command -v avbtool >/dev/null 2>&1; then
  AVBTOOL=("$(command -v avbtool)")
elif [[ -f "${BIN}/avbtool" ]]; then
  AVBTOOL=(python3 "${BIN}/avbtool")
elif [[ -f "${HERE}/avbtool" ]]; then
  AVBTOOL=(python3 "${HERE}/avbtool")
else
  AVBTOOL=()
fi
# mkdtboimg is stored as an argument vector and never executed during expansion. A
# prior revision used $(python3 mkdtboimg.py) in a fallback, which ran the tool with
# no subcommand and aborted with "AttributeError: 'Namespace' object has no attribute
# 'func'". Resolution order: explicit MKDTBOIMG override, the co-located mkdtboimg.py,
# then a PATH binary (the verb-style AUR tool, whose CLI differs from the create/dump
# interface used here — the local copy is preferred for that reason).
if [[ -n "${MKDTBOIMG:-}" ]]; then
  read -r -a MKDTBOIMG <<<"${MKDTBOIMG}"
elif [[ -f "${HERE}/mkdtboimg.py" ]]; then
  MKDTBOIMG=(python3 "${HERE}/mkdtboimg.py")
else
  MKDTBOIMG=("$(command -v mkdtboimg || true)")
fi

# ---- Boot inputs (mkboot.sh, authoritative) -------------------------------- #
# Boot base. An unrooted image is preferred: stockImages/boot.img on this device has carried a
# KernelSU LKM-patched ramdisk (init -> ksuinit, init.real, kernelsu.ko built for another kernel).
# A prebuilt root module cannot match a rebuilt kernel; root is integrated from source instead
# (build.sh KernelSU subcommands). See rooted_ramdisk_check.
if [[ -z "${STOCK_BOOT:-}" ]]; then
  if [[ -f "${STOCK}/boot_noksu.img" ]]; then STOCK_BOOT="${STOCK}/boot_noksu.img"
  else STOCK_BOOT="${STOCK}/boot.img"; fi
fi
KERNEL_GZ="${KERNEL_GZ:-${DIST}/Image.gz}"
KERNEL_RAW="${KERNEL_RAW:-${DIST}/Image}"
GEOM="${GEOM:-${DIST}/boot-geometry.txt}"
BOOT_MODE="${BOOT_MODE:-}"                 # magisk | mkbootimg; auto when empty
REPLACE_DTB="${REPLACE_DTB:-0}"            # magisk mode: 1 swaps the embedded dtb too
DTB="${DTB:-${DIST}/mt6789.dtb}"
RAMDISK="${RAMDISK:-}"                      # mkbootimg fallback only; magisk reuses stock

# ---- Boot AVB footer ------------------------------------------------------- #
# The boot footer is regenerated by avbroot (magisk mode). Every descriptor field
# (partition name, salt, algorithm, rollback index, property descriptors, partition size)
# is read from the stock boot image's own footer at run time via avbroot avb unpack, so no
# boot parameter is hardcoded and the device variant (v1 vs v12) is tracked automatically.
# The prior avbtool info_image regex derivation and the v12 fallback constants are therefore
# removed. The signing key is the only input on that path; the fallback below applies only when
# the stock image has no readable footer.
AVB_KEY="${AVB_KEY:-${HERE}/staging_avb.pem}"
# Fallback descriptor parameters, consumed only when the stock boot image carries no trailing AVB
# footer (see build_boot_magisk). In that state a vbmeta blob may remain mid-file, but avbroot
# rejects the image ("Invalid VBMeta header magic") and no template can be read. The defaults equal
# the descriptor embedded in stockImages/boot.img and boot_noksu.img (salt, algorithm, rollback
# index, property descriptors); the partition size is boot_a from the scatter file (0x4000000).
BOOT_PARTITION_SIZE="${BOOT_PARTITION_SIZE:-67108864}"
AVB_SALT="${AVB_SALT:-9da8ea531ef11c57311f8db1cd468209c493079f1fbabc670f4ecd4ecb0f21c9}"
AVB_ALGORITHM="${AVB_ALGORITHM:-SHA256_RSA2048}"
AVB_ROLLBACK_INDEX="${AVB_ROLLBACK_INDEX:-0}"
BOOT_FINGERPRINT="${BOOT_FINGERPRINT:-Xelex/Xelex10_Ultra/Xelex10_Ultra:14/20240427/UP1v:user/release-keys}"
BOOT_PROP_OS_VERSION="${BOOT_PROP_OS_VERSION:-12}"
BOOT_PROP_SECURITY_PATCH="${BOOT_PROP_SECURITY_PATCH:-2019-06-06}"
# Optional, consumed only by the mkbootimg fallback path (build_boot_mkbootimg), which has no
# stock footer to derive from. Left empty they are simply omitted from the mkbootimg header.
BOOT_OS_VERSION="${BOOT_OS_VERSION:-}"
BOOT_SECURITY_PATCH="${BOOT_SECURITY_PATCH:-}"

# ---- Module swap ----------------------------------------------------------- #
# Freshly built modules injected into the vendor partitions. Injection is a swap, not
# an add: only .ko already present in the target partition are replaced, preserving the
# stock module set and load order.
MODULES_OVERRIDE="${MODULES_OVERRIDE:-${MODULES_SRC}}"
# Declarative list of partition modules that are removed rather than rebuilt (see the file header).
MODULES_EXCLUDE="${MODULES_EXCLUDE:-${HERE}/modules.exclude}"

# ---- dtbo container -------------------------------------------------------- #
# Overlay lifted from a working dtbo and re-wrapped with the stock container framing
# (from stockImages/dtbo/dump.txt). Auto-detected from dist/ when a single *.dtbo is
# present; set explicitly for a multi-dtbo tree.
DTBO_OVERLAY_SRC="${DTBO_OVERLAY_SRC:-}"

# --------------------------------------------------------------------------- #
c_info(){ printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
c_ok(){   printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
c_warn(){ printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
c_err(){  printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; }
die(){    c_err "$*"; exit 1; }
on_err(){ c_err "failure at line ${1} (exit ${2}); completed partitions in ${OUT} remain valid"; }
trap 'on_err "${LINENO}" "$?"' ERR

# Work root retention. The per-run temp root holds every intermediate (raw.img, fs_tree,
# descriptor tomls, magiskboot outputs). It is removed on a clean exit, but preserved when the
# run fails or when KEEP_WORK=1, so a mid-run afsr/avbroot/magiskboot error remains inspectable
# instead of vanishing with the temp dir. The retained path is printed.
_cleanup_workroot(){
  local rc=$?
  [[ -n "${_WORKROOT}" && -d "${_WORKROOT}" ]] || return 0
  if (( rc != 0 )); then
    c_warn "work root preserved for inspection (exit ${rc}): ${_WORKROOT}"
  elif [[ "${KEEP_WORK:-0}" == "1" ]]; then
    c_info "KEEP_WORK=1; work root kept: ${_WORKROOT}"
  else
    rm -rf "${_WORKROOT}"
  fi
}

OUT_ABS=""      # resolved in preflight() after OUT is created
_WORKROOT=""    # per-run temp root; created in preflight(), removed on EXIT unless the run fails

# =========================================================================== #
# boot.img
# =========================================================================== #

# Report the compression of a ramdisk candidate for operator awareness.
ramdisk_kind() {
  local f="$1" m
  m="$(od -An -tx1 -N4 "$f" | tr -d ' \n')"
  case "$m" in
    1f8b*)     echo "gzip" ;;
    04224d18)  echo "lz4" ;;
    28b52ffd)  echo "zstd" ;;
    fd377a58*) echo "xz" ;;
    30373037*) echo "cpio(uncompressed)" ;;
    *)         echo "unknown" ;;
  esac
}

decide_boot_mode() {
  [[ -n "${BOOT_MODE}" ]] && return
  if [[ -f "${STOCK_BOOT}" && -x "${MAGISKBOOT}" ]]; then BOOT_MODE=magisk; else BOOT_MODE=mkbootimg; fi
}

# magiskboot path: repack the stock image, swapping only the kernel (and optionally the
# embedded dtb). The MediaTek header, ramdisk, cmdline, and os_patch_level are preserved
# from stock because magiskboot repacks the source image in place.
# Rejects a boot base whose ramdisk has been patched by a root manager. Markers: KernelSU LKM
# mode (kernelsu.ko, init.real), Magisk (.backup/, overlay.d/, magiskinit-style .magisk). The
# check operates on the decompressed ramdisk.cpio produced by `magiskboot unpack`.
# ALLOW_ROOTED_BOOT_BASE=1 downgrades the failure to a warning.
rooted_ramdisk_check() {
  local cpio="$1" m found=()
  for m in kernelsu.ko init.real .backup overlay.d .magisk; do
    "${MAGISKBOOT}" cpio "${cpio}" "exists ${m}" >/dev/null 2>&1 && found+=("${m}")
  done
  (( ${#found[@]} == 0 )) && return 0
  c_err "boot base $(basename "${STOCK_BOOT}") has a root-patched ramdisk (${found[*]})"
  if [[ "${ALLOW_ROOTED_BOOT_BASE:-0}" == 1 ]]; then
    c_warn "ALLOW_ROOTED_BOOT_BASE=1, continuing with the patched ramdisk"
    return 0
  fi
  die "use an unrooted boot base (stockImages/boot_noksu.img or STOCK_BOOT=...)"
}

build_boot_magisk() {
  [[ -x "${MAGISKBOOT}" ]] || die "magiskboot not found; set MAGISKBOOT or use BOOT_MODE=mkbootimg"
  [[ -f "${STOCK_BOOT}" ]] || die "magisk mode needs a stock boot image at ${STOCK_BOOT}"

  # Temp dir is created under the per-run root cleaned by the EXIT trap in preflight().
  # A per-function RETURN trap is deliberately not used: without functrace a RETURN trap
  # re-fires as the call stack unwinds past the function that set it, so on the caller's
  # return the (now out-of-scope) work variable expands unbound under `set -u`.
  local work; work="$(mktemp -d -p "${_WORKROOT}")"
  cp "${STOCK_BOOT}" "${work}/stock.img"

  c_info "unpacking stock image (header/ramdisk/dtb preserved)"
  ( cd "${work}" && "${MAGISKBOOT}" unpack stock.img >/dev/null )
  if [[ -f "${work}/ramdisk.cpio" ]]; then
    c_info "stock ramdisk recovered [$(ramdisk_kind "${work}/ramdisk.cpio")] from $(basename "${STOCK_BOOT}")"
    rooted_ramdisk_check "${work}/ramdisk.cpio"
  else
    c_warn "no ramdisk.cpio emitted by unpack; header may be ramdisk-less"
  fi

  # magiskboot stores the kernel decompressed; supply the raw Image so it is recompressed
  # to the stock format on repack.
  local raw="${KERNEL_RAW}"
  if [[ ! -f "${raw}" ]]; then
    [[ -f "${KERNEL_GZ}" ]] || die "neither ${KERNEL_RAW} nor ${KERNEL_GZ} present"
    c_info "decompressing Image.gz -> Image for magiskboot"
    if ! gunzip -c "${KERNEL_GZ}" > "${work}/Image.raw" 2>/dev/null; then
      "${MAGISKBOOT}" decompress "${KERNEL_GZ}" "${work}/Image.raw"
    fi
    raw="${work}/Image.raw"
  fi
  cp "${raw}" "${work}/kernel"

  if [[ "${REPLACE_DTB}" == "1" ]]; then
    [[ -f "${DTB}" ]] || die "REPLACE_DTB=1 but ${DTB} not found"
    c_warn "replacing stock dtb with ${DTB} (only correct if the dts was rebuilt)"
    cp "${DTB}" "${work}/dtb"
  fi

  c_info "repacking"
  ( cd "${work}" && "${MAGISKBOOT}" repack stock.img out.img >/dev/null )

  # magiskboot re-appends the stock vbmeta footer verbatim on repack: its digest and image_size
  # continue to describe the stock kernel, not the repacked payload. avbroot's ota-patch boot path
  # re-keys an existing descriptor without recomputing it, so a stale descriptor would propagate to
  # the signed image and fail on-device hash verification (AVB red state); a footer-less image is
  # likewise rejected. The footer is therefore regenerated so its hash descriptor covers the actual
  # repacked payload. Three steps: the stock footer is read as the descriptor template (partition
  # name, salt, algorithm, rollback index, property descriptors, partition size); the stale
  # magiskboot footer is stripped to recover the bare payload (--ignore-invalid, because the
  # transcribed digest no longer matches the swapped kernel); a fresh footer is packed over that
  # payload from the template and signed with the staging AVB key. avbroot avb pack recomputes the
  # hash descriptor digest and content size and pads to the fixed partition size held in the
  # template. A subsequent avbroot ota patch re-keys this correct descriptor with the release key.
  [[ -n "${AVBROOT}" ]] || die "avbroot not found; required to regenerate the boot AVB footer"
  [[ -f "${AVB_KEY}" ]] || die "AVB_KEY not found: ${AVB_KEY}"
  [[ ${#AVBTOOL[@]} -gt 0 ]] || die "avbtool not found; set AVBTOOL or place avbtool in ${BIN}"

  # The descriptor template is read from the stock footer. A stock image whose trailing footer is
  # absent (a vbmeta blob may remain mid-file, but the AVBf footer at the end of the image is gone)
  # is rejected by avbroot with "Invalid VBMeta header magic", so no template exists. That state is
  # handled by the fallback below rather than aborting.
  local have_template=0
  c_info "reading stock boot descriptor (avbroot avb unpack)"
  if ( cd "${work}" && "${AVBROOT}" avb unpack -i stock.img --no-output-raw --output-info boot_avb.toml >/dev/null 2>&1 ); then
    have_template=1
  else
    c_warn "$(basename "${STOCK_BOOT}") has no readable AVB footer; using the fallback descriptor parameters (avbtool add_hash_footer)"
  fi

  # Payload recovery uses avbtool erase_footer, which truncates to the footer's
  # original_image_size. magiskboot updates that field to the repacked length but leaves the
  # hash descriptor's image_size at the stock length. `avbroot avb unpack --ignore-invalid
  # --output-raw` emits a file of the footer length yet copies only descriptor-image_size bytes,
  # so any payload growth (a larger kernel shifts the ramdisk later) is replaced with zeros. The
  # zeroed ramdisk tail is then hashed and signed as if valid, and fails only at LZ4 decode time
  # in avbroot ota patch (DecompressionError(OffsetZero)). erase_footer does not consult the
  # descriptor and therefore preserves the full repacked payload.
  if (( have_template )); then
    c_info "stripping stale magiskboot footer -> bare payload (avbtool erase_footer)"
    cp "${work}/out.img" "${work}/payload.img"
    "${AVBTOOL[@]}" erase_footer --image "${work}/payload.img"

    c_info "regenerating boot AVB footer over repacked payload (staging-signed)"
    ( cd "${work}" && "${AVBROOT}" avb pack -o out.signed.img \
        --input-info boot_avb.toml --input-raw payload.img -k "${AVB_KEY}" >/dev/null )
  else
    # Fallback. With no footer, erase_footer has nothing to consult, and magiskboot repack carries
    # the trailing bytes of the source image (the stale vbmeta blob and zero padding) past the end
    # of the boot payload. Those bytes would otherwise be hashed as payload. The image is
    # therefore cut at the end of the boot image computed from its own header, and a hash footer
    # is added over the result with the parameters above, signed with the staging key. avbroot
    # ota patch subsequently re-keys this correct descriptor with the release key.
    local pend; pend="$(boot_image_end "${work}/out.img")"
    (( pend > 0 && pend <= $(stat -c%s "${work}/out.img") )) \
      || die "boot payload end ${pend} lies outside the repacked image"
    c_info "trimming repacked image to boot payload (${pend} bytes)"
    head -c "${pend}" "${work}/out.img" > "${work}/payload.img"

    c_info "writing boot AVB footer over repacked payload (avbtool add_hash_footer, staging-signed)"
    "${AVBTOOL[@]}" add_hash_footer \
      --image "${work}/payload.img" \
      --partition_name boot \
      --partition_size "${BOOT_PARTITION_SIZE}" \
      --salt "${AVB_SALT}" \
      --algorithm "${AVB_ALGORITHM}" \
      --key "${AVB_KEY}" \
      --rollback_index "${AVB_ROLLBACK_INDEX}" \
      --prop "com.android.build.boot.fingerprint:${BOOT_FINGERPRINT}" \
      --prop "com.android.build.boot.os_version:${BOOT_PROP_OS_VERSION}" \
      --prop "com.android.build.boot.security_patch:${BOOT_PROP_SECURITY_PATCH}"
    mv -f "${work}/payload.img" "${work}/out.signed.img"
  fi

  verify_boot_footer "${work}/out.signed.img"
  verify_boot_ramdisk "${work}/out.signed.img" "${work}/verify"

  cp "${work}/out.signed.img" "${OUT_ABS}/boot.img"
  c_ok "boot -> ${OUT}/boot.img"
}

# Little-endian u32 at a byte offset of a file.
_le32() { od -An -tu4 --endian=little -j "$2" -N4 "$1" | tr -d ' '; }

# Byte length of a boot image (v3/v4 header, 4096-byte pages): header page plus the page-rounded
# kernel, ramdisk and, for v4, boot signature. Everything after this offset is not boot payload.
boot_image_end() {
  local f="$1" ver ks rs sig=0 pg=4096
  [[ "$(od -An -c -N8 "$f" | tr -d ' ')" == *ANDROID!* ]] || die "boot_image_end: ${f} lacks the ANDROID! magic"
  ver="$(_le32 "$f" 40)"; ks="$(_le32 "$f" 8)"; rs="$(_le32 "$f" 12)"
  (( ver == 3 || ver == 4 )) || die "boot_image_end: unsupported boot header version ${ver}"
  (( ver == 4 )) && sig="$(_le32 "$f" 1580)"
  echo $(( pg + (ks + pg - 1) / pg * pg + (rs + pg - 1) / pg * pg + (sig + pg - 1) / pg * pg ))
}

# Post-pack footer gate. avbtool verify_image recomputes every hash descriptor over the image
# contents and checks the vbmeta signature, so a descriptor that does not describe its payload
# (digest or image_size from a different kernel) is rejected here rather than showing up as a red
# state on the device. No --key is passed: only self-consistency is asserted, not the signer.
verify_boot_footer() {
  local img="$1" vd="${1}.verify"
  # verify_image reads a hash descriptor's payload from <image dir>/<partition_name>.img, so the
  # image is presented under that name through a symlink in a scratch directory.
  mkdir -p "${vd}"; ln -sf "$(realpath "${img}")" "${vd}/boot.img"
  if ! "${AVBTOOL[@]}" verify_image --image "${vd}/boot.img" >/dev/null 2>"${vd}/err"; then
    c_err "verify: boot AVB footer does not match its payload: $(tail -n1 "${vd}/err")"
    die "boot footer is inconsistent; refusing to emit ${OUT}/boot.img"
  fi
  c_info "verify: boot AVB footer matches the payload (avbtool verify_image)"
}

# Post-pack integrity gate. The ramdisk of a finished boot image is decoded with the same avbroot
# cpio reader used by avbroot ota patch, so a truncated or zero-filled compressed stream is
# rejected here instead of at OTA patch time. A valid AVB signature alone does not establish
# this, because the footer is computed over whatever payload bytes were supplied. Images whose
# header carries no ramdisk are skipped.
verify_boot_ramdisk() {
  local img="$1" vdir="$2" rd n
  mkdir -p "${vdir}"
  ( cd "${vdir}" && "${AVBROOT}" avb unpack -i "${img}" >/dev/null \
      && "${AVBROOT}" boot unpack -i raw.img >/dev/null ) \
    || die "verify: avbroot could not unpack ${img}"
  shopt -s nullglob
  local rds=("${vdir}"/ramdisk.img.*)
  shopt -u nullglob
  if (( ${#rds[@]} == 0 )); then
    c_warn "verify: no ramdisk in boot image; ramdisk decode check skipped"
    return 0
  fi
  for rd in "${rds[@]}"; do
    # Exit status is taken from avbroot directly, not through a pipeline, so the check does not
    # depend on pipefail being in effect.
    if ! "${AVBROOT}" cpio info -i "${rd}" >"${vdir}/cpio.out" 2>"${vdir}/cpio.err"; then
      c_err "verify: $(basename "${rd}") failed to decode: $(grep -m1 -E 'Error' "${vdir}/cpio.err" || tail -n1 "${vdir}/cpio.err")"
      die "boot ramdisk is corrupt; refusing to emit ${OUT}/boot.img"
    fi
    n="$(grep -c . "${vdir}/cpio.out" || true)"
    c_info "verify: $(basename "${rd}") decodes cleanly (${n} cpio entries)"
  done
}

# Parse KEY=VALUE from the geometry file, stripping the BOARD_ prefix.
geom() { sed -nE "s/^BOARD_$1=(.*)$/\1/p" "${GEOM}" | head -1; }

# Select a loose ramdisk for the mkbootimg fallback. Only reached when no stock boot image
# is available; magisk mode never calls this because the ramdisk is intrinsic to stock.img.
select_ramdisk() {
  [[ -n "${RAMDISK}" ]] && { [[ -f "${RAMDISK}" ]] || die "RAMDISK not found: ${RAMDISK}"; return; }
  if   [[ -f "${STOCK}/ramdisk.cpio" ]]; then RAMDISK="${STOCK}/ramdisk.cpio"
  elif [[ -f "${STOCK}/ramdisk.img.0" ]]; then RAMDISK="${STOCK}/ramdisk.img.0"
  elif [[ -f "${DIST}/ramdisk.cpio" ]]; then RAMDISK="${DIST}/ramdisk.cpio"
  else die "mkbootimg mode needs a ramdisk (ramdisk.cpio/ramdisk.img.0 in ${STOCK} or ${DIST})"; fi
}

# mkbootimg path: assemble from parts using boot-geometry.txt. The MTK bootloader is more
# sensitive to headers produced this way; magisk mode is preferred whenever a stock image
# is available.
build_boot_mkbootimg() {
  [[ -n "${MKBOOTIMG}" ]] || die "mkbootimg not found; set MKBOOTIMG or use BOOT_MODE=magisk"
  [[ -f "${GEOM}" ]] || die "geometry file not found: ${GEOM}"
  [[ -f "${KERNEL_GZ}" ]] || die "mkbootimg mode embeds Image.gz verbatim; ${KERNEL_GZ} not found"
  [[ -f "${DTB}" ]] || die "dtb not found: ${DTB}"
  select_ramdisk
  c_info "mkbootimg ramdisk=$(basename "${RAMDISK}") [$(ramdisk_kind "${RAMDISK}")]"

  local hdr base page tags rdoff dtboff cmdline
  hdr="$(geom BOOT_HEADER_VERSION)"; base="$(geom KERNEL_BASE)"
  page="$(geom KERNEL_PAGESIZE)";    tags="$(geom KERNEL_TAGS_OFFSET)"
  rdoff="$(geom RAMDISK_OFFSET)";    dtboff="$(geom DTB_OFFSET)"
  cmdline="$(geom KERNEL_CMDLINE)"
  : "${hdr:?}" "${base:?}" "${page:?}"

  local args=(
    --header_version "${hdr}"
    --kernel "${KERNEL_GZ}"
    --ramdisk "${RAMDISK}"
    --dtb "${DTB}"
    --base "${base}"
    --ramdisk_offset "${rdoff}"
    --tags_offset "${tags}"
    --dtb_offset "${dtboff}"
    --pagesize "${page}"
    --cmdline "${cmdline}"
    -o "${OUT_ABS}/boot.img"
  )
  [[ -n "${BOOT_OS_VERSION}" ]]     && args+=(--os_version "${BOOT_OS_VERSION}")
  [[ -n "${BOOT_SECURITY_PATCH}" ]] && args+=(--os_patch_level "${BOOT_SECURITY_PATCH}")

  c_info "assembling header v${hdr} image via mkbootimg"
  "${MKBOOTIMG}" "${args[@]}"
  c_ok "boot -> ${OUT}/boot.img (unfootered; avbroot ota patch will foot and sign)"
}

pack_boot_partition() {
  decide_boot_mode
  c_info "boot mode=${BOOT_MODE}"
  case "${BOOT_MODE}" in
    magisk)    build_boot_magisk ;;
    mkbootimg) build_boot_mkbootimg ;;
    *) die "unknown BOOT_MODE: ${BOOT_MODE}" ;;
  esac
  local magic; magic="$(od -An -c -N8 "${OUT_ABS}/boot.img" | tr -d ' ')"
  [[ "${magic}" == *ANDROID!* ]] || c_warn "ANDROID! magic not found at offset 0 in boot.img; inspect it"
}

# =========================================================================== #
# vendor_dlkm / vendor_boot / dtbo
# =========================================================================== #

# Read algorithm_type from an avb.toml; used only for reporting.
avb_algorithm() { return 0; sed -nE 's/^algorithm_type = "([^"]+)".*/\1/p' "$1" | head -1; }

# Kernel release string of the built kernel (the UTS release embedded in the Image banner).
# Raw Image is preferred; Image.gz is decompressed to a pipe.
KERNEL_RELEASE=""
kernel_release() {
  [[ -n "${KERNEL_RELEASE}" ]] && { printf '%s\n' "${KERNEL_RELEASE}"; return 0; }
  local src
  if [[ -f "${KERNEL_RAW}" ]]; then src=(cat "${KERNEL_RAW}")
  elif [[ -f "${KERNEL_GZ}" ]]; then src=(gzip -dc "${KERNEL_GZ}")
  else die "no built kernel (${KERNEL_RAW} or ${KERNEL_GZ}); module release check impossible"; fi
  KERNEL_RELEASE="$("${src[@]}" | strings -a | sed -nE 's/^Linux version ([0-9][^ ]*) .*/\1/p' | head -n1)"
  [[ -n "${KERNEL_RELEASE}" ]] || die "could not read the release banner from the built kernel"
  printf '%s\n' "${KERNEL_RELEASE}"
}

# Release component of a module's vermagic (.modinfo survives --strip-debug and --strip-unneeded).
ko_release() { strings -a "$1" | sed -nE 's/^vermagic=([^ ]+).*/\1/p' | head -n1; }

# Coverage gate shared by the ramdisk and partition module paths. Arguments: a label, then the
# absolute paths of the .ko files that end up in the image. Each file must carry the built
# kernel's release. A stock module that no build output replaced still carries the stock
# release and fails here, so modules that build.sh does not produce stop the pack instead of
# shipping. ALLOW_STALE_MODULES=1 downgrades the failure to a warning (diagnostic use only; the
# resulting image is not expected to boot).
check_module_releases() {
  local label="$1"; shift
  local rel ko r bad=()
  rel="$(kernel_release)"
  for ko in "$@"; do
    r="$(ko_release "${ko}")"
    [[ "${r}" == "${rel}" ]] || bad+=("$(basename "${ko}") [${r:-no vermagic}]")
  done
  if (( ${#bad[@]} == 0 )); then
    c_ok "${label}: all $# module(s) match kernel ${rel}"
    return 0
  fi
  c_err "${label}: ${#bad[@]} of $# module(s) do not match kernel ${rel}:"
  printf '      %s\n' "${bad[@]}" >&2
  if [[ "${ALLOW_STALE_MODULES:-0}" == 1 ]]; then
    c_warn "${label}: ALLOW_STALE_MODULES=1, continuing; the image is not expected to boot"
    return 0
  fi
  die "${label}: build.sh output must provide every listed module for this kernel"
}

# Coverage gate: modules present in the image but absent from the build output. The release
# check alone does not detect these when a custom kernel reuses the stock release string, so
# absence is fatal on its own. Same ALLOW_STALE_MODULES escape as check_module_releases.
require_module_coverage() {
  local label="$1"; shift
  (( $# == 0 )) && return 0
  c_err "${label}: $# module(s) not produced by build.sh (${MODULES_OVERRIDE:-no module output}):"
  printf '      %s\n' "$@" >&2
  if [[ "${ALLOW_STALE_MODULES:-0}" == 1 ]]; then
    c_warn "${label}: ALLOW_STALE_MODULES=1, keeping stock copies; the image is not expected to boot"
    return 0
  fi
  die "${label}: build.sh output must provide every module shipped in the image"
}

# Replace every .ko inside a boot-image ramdisk fragment with the build.sh module of the same
# name, then recompress in the fragment's original format. Entry paths, modes, and all non-module
# content are left untouched, so modules.load ordering is preserved.
rebuild_ramdisk_modules() {
  local name="$1" dir="$2"
  local rd work magic fmt p base src
  for rd in "${dir}"/ramdisk.img.*; do
    [[ -f "${rd}" ]] || continue
    work="${rd}.work"
    rm -rf "${work}"; mkdir -p "${work}/check"
    magic="$(od -An -tx1 -N4 "${rd}" | tr -d ' \n')"
    case "${magic}" in
      02214c18) fmt=lz4_legacy ;;
      04224d18) fmt=lz4 ;;
      1f8b*)    fmt=gzip ;;
      fd377a58) fmt=xz ;;
      *) die "${name}: $(basename "${rd}") has unrecognized compression (magic ${magic})" ;;
    esac
    "${MAGISKBOOT}" decompress "${rd}" "${work}/rd.cpio" >/dev/null 2>&1 \
      || die "${name}: $(basename "${rd}") failed to decompress"

    local kos=()
    mapfile -t kos < <("${MAGISKBOOT}" cpio "${work}/rd.cpio" "ls -r" 2>/dev/null \
      | awk -F'\t' '$NF ~ /\.ko$/ { print $NF }')
    if (( ${#kos[@]} == 0 )); then
      c_info "${name}: $(basename "${rd}") carries no kernel modules"
      rm -rf "${work}"; continue
    fi
    c_info "${name}: $(basename "${rd}") [${fmt}] carries ${#kos[@]} module(s); replacing from build"
    [[ -n "${MODULES_OVERRIDE}" && -d "${MODULES_OVERRIDE}" ]] \
      || die "${name}: ramdisk modules require build.sh module output (MODULES_OVERRIDE=${MODULES_OVERRIDE:-unset})"

    local cmds=() absent=()
    for p in "${kos[@]}"; do
      base="$(basename "${p}")"; src="${MODULES_OVERRIDE}/${base}"
      if [[ -f "${src}" ]]; then
        cmds+=("add 0644 ${p} $(realpath "${src}")")
      else
        absent+=("${base}")
      fi
    done
    require_module_coverage "${name} ramdisk" "${absent[@]}"
    (( ${#cmds[@]} == 0 )) || "${MAGISKBOOT}" cpio "${work}/rd.cpio" "${cmds[@]}" >/dev/null \
      || die "${name}: cpio module replacement failed"

    # Verification is performed on the modified archive itself, not on the source files.
    ( cd "${work}/check" && "${MAGISKBOOT}" cpio ../rd.cpio extract >/dev/null 2>&1 ) \
      || die "${name}: modified ramdisk could not be re-read"
    local final=()
    for p in "${kos[@]}"; do final+=("${work}/check/${p}"); done
    check_module_releases "${name} ramdisk" "${final[@]}"

    "${MAGISKBOOT}" "compress=${fmt}" "${work}/rd.cpio" "${work}/rd.new" >/dev/null 2>&1 \
      || die "${name}: recompression (${fmt}) failed"
    mv -f "${work}/rd.new" "${rd}"
    rm -rf "${work}"
    c_info "${name}: ${#cmds[@]} ramdisk module(s) replaced, recompressed as ${fmt}"
  done
}

# Remove the modules named in MODULES_EXCLUDE from a partition module directory and from its
# modules.load*, modules.dep, modules.alias, and modules.softdep. Metadata entries are matched by
# module file name (load, dep) or by module name with '-' mapped to '_' (alias, softdep subject).
# An exclusion that a retained module depends on is fatal, because modprobe would fail to resolve
# the retained module. softdep references to excluded modules are left in place; a missing soft
# dependency is non-fatal to modprobe.
#
# Optional arguments 3 and 4 name an afsr fs_metadata.toml and the in-image directory of moddir.
# afsr pack walks the [[entries]] list rather than the tree and fails on a listed path that no
# longer exists, so each excluded file's [[entries]] record is removed as well. A record spans
# from its [[entries]] header to the next [[entries]] header, which keeps nested tables
# (for example xattrs) with their owning record.
exclude_modules() {
  local moddir="$1" label="$2" fsmeta="${3:-}" imgdir="${4:-}" line name
  [[ -d "${moddir}" && -f "${MODULES_EXCLUDE}" ]] || return 0
  local ex=()
  while IFS= read -r line; do
    line="${line%%#*}"; line="${line//[[:space:]]/}"
    [[ -n "${line}" ]] || continue
    [[ "${line}" == *.ko ]] || die "modules.exclude: entry '${line}' is not a .ko file name"
    ex+=("${line}")
  done < "${MODULES_EXCLUDE}"
  (( ${#ex[@]} )) || return 0

  local present=()
  for name in "${ex[@]}"; do [[ -f "${moddir}/${name}" ]] && present+=("${name}"); done
  (( ${#present[@]} )) || { c_info "${label}: no listed exclusions present"; return 0; }

  local dep="${moddir}/modules.dep" exfile="${moddir}/.exclude.list"
  printf '%s\n' "${present[@]}" > "${exfile}"
  if [[ -f "${dep}" ]]; then
    local blockers
    blockers="$(awk -v exf="${exfile}" '
      BEGIN { while ((getline l < exf) > 0) ex[l] = 1 }
      {
        split($1, a, "/"); self = a[length(a)]; sub(/:$/, "", self)
        if (self in ex) next
        for (i = 2; i <= NF; i++) { n = split($i, b, "/"); if (b[n] in ex) print self " -> " b[n] }
      }' "${dep}")"
    if [[ -n "${blockers}" ]]; then
      rm -f "${exfile}"
      c_err "${label}: excluded module(s) are required by retained modules:"
      sed 's/^/      /' <<<"${blockers}" >&2
      die "${label}: remove the dependent modules too, or drop the exclusion"
    fi
  fi

  local f
  for name in "${present[@]}"; do rm -f "${moddir}/${name}"; done
  for f in "${moddir}"/modules.load*; do
    [[ -f "${f}" ]] || continue
    awk -v exf="${exfile}" 'BEGIN { while ((getline l < exf) > 0) ex[l] = 1 } !($1 in ex)' \
      "${f}" > "${f}.new" && mv -f "${f}.new" "${f}"
  done
  if [[ -f "${dep}" ]]; then
    awk -v exf="${exfile}" '
      BEGIN { while ((getline l < exf) > 0) ex[l] = 1 }
      { split($1, a, "/"); self = a[length(a)]; sub(/:$/, "", self); if (!(self in ex)) print }' \
      "${dep}" > "${dep}.new" && mv -f "${dep}.new" "${dep}"
  fi
  local modnames="${moddir}/.exclude.names"
  sed -e 's/\.ko$//' -e 's/-/_/g' "${exfile}" > "${modnames}"
  [[ -f "${moddir}/modules.alias" ]] && awk -v exf="${modnames}" '
      BEGIN { while ((getline l < exf) > 0) ex[l] = 1 }
      !($1 == "alias" && ($NF in ex))' "${moddir}/modules.alias" > "${moddir}/modules.alias.new" \
    && mv -f "${moddir}/modules.alias.new" "${moddir}/modules.alias"
  [[ -f "${moddir}/modules.softdep" ]] && awk -v exf="${modnames}" '
      BEGIN { while ((getline l < exf) > 0) ex[l] = 1 }
      !($1 == "softdep" && ($2 in ex))' "${moddir}/modules.softdep" > "${moddir}/modules.softdep.new" \
    && mv -f "${moddir}/modules.softdep.new" "${moddir}/modules.softdep"
  if [[ -n "${fsmeta}" ]]; then
    [[ -f "${fsmeta}" ]] || die "${label}: ${fsmeta} not found"
    local before after
    before="$(grep -c '^\[\[entries\]\]' "${fsmeta}")"
    awk -v exf="${exfile}" -v dir="${imgdir%/}" '
      BEGIN { while ((getline l < exf) > 0) drop["path = \"" dir "/" l "\""] = 1 }
      function flush() { if (buf != "" && !skip) printf "%s", buf; buf = ""; skip = 0 }
      /^\[\[entries\]\]$/ { flush(); inrec = 1 }
      { if (inrec) { buf = buf $0 "\n"; if ($0 in drop) skip = 1 } else print }
      END { flush() }' "${fsmeta}" > "${fsmeta}.new" && mv -f "${fsmeta}.new" "${fsmeta}"
    after="$(grep -c '^\[\[entries\]\]' "${fsmeta}")"
    (( before - after == ${#present[@]} )) \
      || die "${label}: removed $((before - after)) fs_metadata entries, expected ${#present[@]}"
  fi
  rm -f "${exfile}" "${modnames}"
  c_info "${label}: excluded ${#present[@]} module(s) per $(basename "${MODULES_EXCLUDE}"): ${present[*]}"
}

# Swap freshly built modules into a partition's module directory, replacing only .ko that
# already exist there (a swap, not an add), so the partition module set and load order are
# preserved. Reports each replacement, then applies the release gate to the resulting set.
inject_modules() {
  local moddir="$1" label="$2" changed=0 f base
  [[ -d "${moddir}" ]] || return 0
  if [[ -n "${MODULES_OVERRIDE}" && -d "${MODULES_OVERRIDE}" ]]; then
    for f in "${MODULES_OVERRIDE}"/*.ko; do
      [[ -e "${f}" ]] || continue
      base="$(basename "${f}")"
      if [[ -f "${moddir}/${base}" ]] && ! cmp -s "${f}" "${moddir}/${base}"; then
        cp -f "${f}" "${moddir}/${base}"
        c_info "  swapped ${base}"
        changed=$((changed+1))
      fi
    done
    c_info "  ${changed} module(s) swapped in ${label}"
  fi
  # Both gates run with or without an override, so an unswapped stock set is also caught.
  local all=("${moddir}"/*.ko) absent=() ko
  [[ -e "${all[0]}" ]] || return 0
  for ko in "${all[@]}"; do
    [[ -f "${MODULES_OVERRIDE}/$(basename "${ko}")" ]] || absent+=("$(basename "${ko}")")
  done
  require_module_coverage "${label}" "${absent[@]}"
  check_module_releases "${label} modules" "${all[@]}"
  return 0
}

PART_DIR=""
# Unpack a stock partition image into a per-run working directory so the pack_* functions
# operate on the layout they expect. Input is the raw <name>.img under STOCK; the manual
# avbroot/afsr pre-unpacking previously required is thereby removed. Sets PART_DIR.
unpack_part() {
  local name="$1"; local src="${STOCK}/${name}.img"
  [[ -f "${src}" ]] || die "source image not found: ${src} (expected ${name}.img in ${STOCK})"
  PART_DIR="${_WORKROOT}/${name}"
  mkdir -p "${PART_DIR}"
  cp "${src}" "${PART_DIR}/${name}.img"
  c_info "${name}: avbroot avb unpack -> raw.img + avb.toml"
  ( cd "${PART_DIR}" && "${AVBROOT}" avb unpack -i "${name}.img" >/dev/null )
  case "${name}" in
    vendor_dlkm) c_info "${name}: afsr unpack -> fs_tree + fs_metadata.toml"
                 ( cd "${PART_DIR}" && "${AFSR}" unpack -i raw.img >/dev/null ) ;;
    vendor_boot) c_info "${name}: avbroot boot unpack -> boot.toml + ramdisk.img.* + dtb.img"
                 ( cd "${PART_DIR}" && "${AVBROOT}" boot unpack -i raw.img >/dev/null ) ;;
    dtbo)        c_info "${name}: mkdtboimg dump -> dump.txt"
                 ( cd "${PART_DIR}" && "${MKDTBOIMG[@]}" dump raw.img > dump.txt ) ;;
  esac
}

# vendor_dlkm: ext4 via afsr, then AVB footer. --recompute-size is retained because this is
# a dynamic hashtree partition in super and a module swap changes its content size.
pack_ext4() {
  local name="$1"; unpack_part "${name}"; local dir="${PART_DIR}"
  [[ -d "${dir}" ]] || die "missing ${dir}"
  [[ -f "${dir}/fs_metadata.toml" && -d "${dir}/fs_tree" ]] || die "${name} is not an afsr ext4 layout"
  exclude_modules "${dir}/fs_tree/lib/modules" "${name}" "${dir}/fs_metadata.toml" "/lib/modules"
  inject_modules "${dir}/fs_tree/lib/modules" "${name}"
  local algo; algo="$(avb_algorithm "${dir}/avb.toml")"
  c_info "${name}: afsr pack -> raw.img"
  ( cd "${dir}" && "${AFSR}" pack -o raw.img )
  c_info "${name}: avbroot avb pack --recompute-size (algorithm=${algo:-None})"
  ( cd "${dir}" && "${AVBROOT}" avb pack -o "${OUT_ABS}/${name}.img" --recompute-size )
  c_ok "${name} -> ${OUT}/${name}.img"
}

# vendor_boot: boot image via avbroot boot, then AVB footer. No --recompute-size: this is a
# fixed standalone partition, and retaining the avb.toml partition size leaves room for ota
# patch to re-sign. The digest is recomputed from raw.img regardless of the flag.
pack_boot_vendor() {
  local name="$1"; unpack_part "${name}"; local dir="${PART_DIR}"
  [[ -d "${dir}" ]] || die "missing ${dir}"
  # avbroot boot unpack emits the header (boot.toml), the device tree (dtb.img), and each ramdisk
  # fragment as a packed blob (ramdisk.img.N). It does not extract the ramdisk cpio into a tree, so
  # the prior cpio_tree layout never exists and module injection cannot target it.
  [[ -f "${dir}/boot.toml" ]] || die "${name} is not an avbroot boot layout (no boot.toml)"

  # The vendor_boot ramdisk carries the first-stage kernel modules (lib/modules, listed in
  # modules.load / modules.load.recovery). They are loaded before any partition is mounted, so
  # a module built for a different kernel halts boot at the bootloader splash. Every .ko is
  # therefore replaced from the build.sh module output; the stock ramdisk contributes only the
  # container (init, fstab, recovery resources, module list and load order).
  rebuild_ramdisk_modules "${name}" "${dir}"

  # Optional device-tree swap, correct only when the vendor_boot dts was rebuilt. Absent an override
  # the stock dtb.img is repacked verbatim.
  if [[ -n "${VBOOT_DTB:-}" ]]; then
    [[ -f "${VBOOT_DTB}" ]] || die "VBOOT_DTB set but not found: ${VBOOT_DTB}"
    c_warn "${name}: replacing embedded dtb.img with ${VBOOT_DTB}"
    cp "${VBOOT_DTB}" "${dir}/dtb.img"
  fi

  c_info "${name}: avbroot boot pack -> raw.img"
  ( cd "${dir}" && "${AVBROOT}" boot pack -o raw.img )
  c_info "${name}: avbroot avb pack (fixed partition size)"
  ( cd "${dir}" && "${AVBROOT}" avb pack -o "${OUT_ABS}/${name}.img" )
  c_ok "${name} -> ${OUT}/${name}.img"
}

# Rebuild the dtbo container: extract the overlay from a working dtbo and wrap it with the
# stock container parameters read from dtbo/dump.txt, so the payload is the working overlay
# while the framing (page_size, version, entry id/rev/custom) matches what the bootloader
# enumerates. The overlay is code-free; the backlight driver lives in the kernel/vendor
# partitions and only needs the DT nodes the overlay provides.
build_dtbo_container() {
  local dir="${PART_DIR}"
  [[ ${#MKDTBOIMG[@]} -gt 0 && -n "${MKDTBOIMG[0]}" ]] || die "mkdtboimg(.py) not found (set MKDTBOIMG=)"

  # Auto-detect the overlay source from dist/ when not set: exactly one *.dtbo is unambiguous.
  if [[ -z "${DTBO_OVERLAY_SRC}" ]]; then
    local cands; mapfile -t cands < <(find "${DIST}" -maxdepth 1 -name '*.dtbo' 2>/dev/null)
    case "${#cands[@]}" in
      1) DTBO_OVERLAY_SRC="${cands[0]}"; c_info "dtbo: overlay source auto-detected: $(basename "${DTBO_OVERLAY_SRC}")" ;;
      0) die "no *.dtbo in ${DIST}; set DTBO_OVERLAY_SRC or drop dtbo from PARTS" ;;
      *) die "multiple *.dtbo in ${DIST}; set DTBO_OVERLAY_SRC to select the variant" ;;
    esac
  fi
  [[ -f "${DTBO_OVERLAY_SRC}" ]] || die "DTBO_OVERLAY_SRC not found: ${DTBO_OVERLAY_SRC}"
  [[ -f "${dir}/dump.txt" ]] || die "dtbo/dump.txt absent; cannot read stock container params"

  local page ver ecount
  page="$(sed -nE 's/.*page_size = ([0-9]+).*/\1/p' "${dir}/dump.txt" | head -1)"
  ver="$(sed -nE 's/^ *version = ([0-9]+).*/\1/p' "${dir}/dump.txt" | head -1)"
  ecount="$(sed -nE 's/.*dt_entry_count = ([0-9]+).*/\1/p' "${dir}/dump.txt" | head -1)"
  : "${page:?page_size missing from dump.txt}" "${ver:?version missing from dump.txt}"

  # Non-zero entry id/rev/custom would need explicit per-entry flags; the stock container is
  # all-zero on this target. Surface any deviation rather than silently drop it.
  if grep -qE '(id|rev|custom\[[0-9]\]) = 0*[1-9a-f]' "${dir}/dump.txt"; then
    c_warn "stock dtbo entry has non-zero id/rev/custom; add matching --id/--rev/--customN flags"
  fi

  # Trailing-block preservation. The stock dtbo image is layered:
  #   [ DTBO container: total_size ][ MediaTek X.509 cert: remainder ]
  # mkdtboimg parses by the container header total_size and ignores the cert, but AVB hashes
  # the entire image, so the cert lies inside the signed region. The bytes past the container
  # are captured before it is overwritten and re-appended after rebuild, preserving stock byte
  # structure and original_image_size. Set DTBO_DROP_STOCK_TAIL=1 to emit a bare container.
  local tail_blob; tail_blob="$(mktemp)"
  if [[ "${DTBO_DROP_STOCK_TAIL:-0}" != "1" && -f "${dir}/raw.img" ]]; then
    local cur_magic; cur_magic="$(od -An -tx1 -N4 "${dir}/raw.img" | tr -d ' \n')"
    if [[ "${cur_magic}" == "d7b7ab1e" ]]; then
      local cur_tot_hex cur_tot cur_size
      cur_tot_hex="$(dd if="${dir}/raw.img" bs=1 skip=4 count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')"
      cur_tot=$((16#${cur_tot_hex}))
      cur_size="$(stat -c%s "${dir}/raw.img")"
      if (( cur_size > cur_tot )); then
        tail -c +$((cur_tot + 1)) "${dir}/raw.img" > "${tail_blob}"
        c_info "dtbo: captured $(stat -c%s "${tail_blob}") trailing byte(s) past the container (MTK cert)"
      fi
    fi
  fi

  # Resolve the overlay payload by magic. A DTBO/ACPIO table (0xd7b7ab1e) is split into its
  # constituent entries; a bare flattened device tree (0xd00dfeed) is itself the sole overlay.
  local tmp; tmp="$(mktemp -d)"
  local src_magic; src_magic="$(od -An -tx1 -N4 "${DTBO_OVERLAY_SRC}" | tr -d ' \n')"
  local ovs=()
  case "${src_magic}" in
    d7b7ab1e)
      c_info "dtbo: source is a DTBO table; extracting overlay(s) from ${DTBO_OVERLAY_SRC}"
      "${MKDTBOIMG[@]}" dump "${DTBO_OVERLAY_SRC}" --dtb "${tmp}/ov" >/dev/null
      mapfile -t ovs < <(ls -1v "${tmp}"/ov.* 2>/dev/null)
      ;;
    d00dfeed)
      c_info "dtbo: source is a bare FDT; using it directly as the sole overlay"
      cp -f "${DTBO_OVERLAY_SRC}" "${tmp}/ov.0"
      ovs=( "${tmp}/ov.0" )
      ;;
    *)
      rm -rf "${tmp}"; rm -f "${tail_blob}"
      die "unrecognized dtbo source magic 0x${src_magic} (expected d7b7ab1e or d00dfeed)"
      ;;
  esac
  [[ -e "${ovs[0]:-}" ]] || { rm -rf "${tmp}"; rm -f "${tail_blob}"; die "no overlay extracted from ${DTBO_OVERLAY_SRC}"; }
  if [[ -n "${ecount}" && "${#ovs[@]}" != "${ecount}" ]]; then
    c_warn "source has ${#ovs[@]} overlay(s), stock container had ${ecount}; verify the entry set"
  fi

  c_info "dtbo: wrapping (page_size=${page}, version=${ver}) -> raw.img"
  "${MKDTBOIMG[@]}" create "${dir}/raw.img" --page_size="${page}" --version="${ver}" "${ovs[@]}"

  if [[ -s "${tail_blob}" ]]; then
    cat "${tail_blob}" >> "${dir}/raw.img"
    c_info "dtbo: re-appended stock trailing block; image now $(stat -c%s "${dir}/raw.img") byte(s)"
  fi
  rm -rf "${tmp}"; rm -f "${tail_blob}"
  c_ok "dtbo container rebuilt from working overlay"
}

# dtbo: raw.img is the DT container. The container is rebuilt from the working overlay, then
# footered at fixed partition size (standalone partition). The Hash descriptor covers the
# container+cert content, with image_size recomputed from raw.img.
pack_dtbo() {
  unpack_part dtbo; local dir="${PART_DIR}"
  build_dtbo_container
  c_info "dtbo: avbroot avb pack (fixed partition size)"
  ( cd "${dir}" && "${AVBROOT}" avb pack -o "${OUT_ABS}/dtbo.img" )
  c_ok "dtbo -> ${OUT}/dtbo.img"
}

copy_manager() {
  [[ -f "$MANAGER" ]] || warn "manager app missing"
  if cp -f "$MANAGER" "$OUT/"; then 
	  c_ok "manager copied to $OUT"
  fi
}

# =========================================================================== #
# Orchestration
# =========================================================================== #

preflight() {
  mkdir -p "${OUT}"
  OUT_ABS="$(cd "${OUT}" && pwd)"
  _WORKROOT="$(mktemp -d)"
  trap _cleanup_workroot EXIT
  [[ -d "${DIST}" ]] || die "dist not found: ${DIST} (run './build.sh all' first)"
  local need_partitions=0
  for p in ${PARTS}; do [[ "${p}" != "boot" ]] && need_partitions=1; done
  if (( need_partitions )); then
    [[ -n "${AVBROOT}" ]] || die "avbroot not found in PATH (set AVBROOT=)"
  fi
  # vendor_dlkm packing shells out to mke2fs through afsr (afsr's only external dependency;
  # e2fsdroid is not used). command -v is insufficient here: a mke2fs binary carried across
  # distributions resolves on PATH yet aborts at exec with a dynamic-linker symbol mismatch
  # (for example "undefined symbol: ext2fs_mkdir2" when a newer mke2fs loads an older
  # libext2fs). Probing execution converts that deep, otherwise-cleaned failure into an early
  # explicit diagnostic.
  if [[ " ${PARTS} " == *" vendor_dlkm"* ]]; then
    if ! mke2fs -V >/dev/null 2>&1; then
      die "mke2fs is on PATH but fails to execute: $(mke2fs -V 2>&1 | head -1). This is typically a \
cross-distribution binary/library mismatch; use the host's native e2fsprogs mke2fs (afsr requires \
only mke2fs, not e2fsdroid)."
    fi
  fi
  [[ -d "${STOCK}" ]] || die "stockImages not found: ${STOCK}"
  if [[ -n "${MODULES_OVERRIDE}" && ! -d "${MODULES_OVERRIDE}" ]]; then
    c_warn "MODULES_OVERRIDE ${MODULES_OVERRIDE} absent; any partition or ramdisk carrying modules will fail the coverage gate"
  fi
}

main() {
  preflight
  local replaced=()
  for p in ${PARTS}; do
    p="${p%.img}"   # accept both 'vendor_dlkm' and 'vendor_dlkm.img' in PARTS
    case "${p}" in
      boot)        pack_boot_partition;   replaced+=(--replace boot        "${OUT_ABS}/boot.img") ;;
      vendor_dlkm) [[ -n "${AFSR}" ]] || die "afsr not found (set AFSR=)"
                   pack_ext4 vendor_dlkm; replaced+=(--replace vendor_dlkm "${OUT_ABS}/vendor_dlkm.img") ;;
      vendor_boot) pack_boot_vendor vendor_boot; replaced+=(--replace vendor_boot "${OUT_ABS}/vendor_boot.img") ;;
      dtbo)        pack_dtbo;            replaced+=(--replace dtbo        "${OUT_ABS}/dtbo.img") ;;
      *) die "unknown partition: ${p}" ;;
    esac
  done

  cat <<NEXT

$(c_ok "images in ${OUT_ABS}")

Regenerate vbmeta and sign (required; prevents red state). The blessed path regenerates
vbmeta descriptors from the new images automatically:

  avbroot ota patch \\
    --input /path/to/stock_or_current.ota.zip \\
    --key-avb /path/to/avb.key \\
    --key-ota /path/to/ota.key \\
    --cert-ota /path/to/ota.crt \\
    ${replaced[*]} \\
    --rootless        # or the KSU/Magisk options in use

Then extract/flash:
  - boot, vendor_boot, dtbo are standalone: flash directly.
  - vendor_dlkm is dynamic (inside super): apply via the patched OTA, or
    'fastboot flash vendor_dlkm ${OUT}/vendor_dlkm.img' in fastbootd.
  - Always flash the regenerated vbmeta from the patched OTA; a stale vbmeta is the
    primary red-state cause.
  - Retain a dump of the current stock boot for rollback.

Verify before flashing:
  avbroot avb info -i ${OUT}/vendor_dlkm.img       # confirm the hashtree descriptor
  ./build.sh modcheck <a stock .ko from this set>  # confirm vermagic vs the swapped module
NEXT
}

main "$@"
