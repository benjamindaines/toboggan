#!/usr/bin/env bash
#
# Predicts whether a prebuilt (stock) kernel module will load on the locally
# built kernel, by evaluating the two gates the module loader enforces:
#   1. vermagic  : the module's UTS_RELEASE must equal the kernel's.
#   2. modversions: under CONFIG_MODVERSIONS, every symbol the module imports
#                   must carry a CRC equal to the kernel's exported CRC.
#
# Inputs (environment):
#   SYMVERS   path to the built kernel's Module.symvers (default: out/Module.symvers)
#   UTSREL_H  path to include/generated/utsrelease.h    (default: out/include/generated/utsrelease.h)
# Argument:
#   $1        path to the stock .ko to evaluate
#
# Exit status: 0 if the module is predicted to load, 1 otherwise.
#
set -euo pipefail

SYMVERS="${SYMVERS:-out/Module.symvers}"
UTSREL_H="${UTSREL_H:-out/include/generated/utsrelease.h}"
ko="${1:?usage: modcheck.sh <stock_module.ko>}"

command -v modinfo   >/dev/null 2>&1 || { echo "modinfo (kmod) required" >&2; exit 2; }
command -v modprobe  >/dev/null 2>&1 || { echo "modprobe (kmod) required" >&2; exit 2; }
[[ -f "${SYMVERS}"  ]] || { echo "Module.symvers not found: ${SYMVERS} (build first)" >&2; exit 2; }
[[ -f "${UTSREL_H}" ]] || { echo "utsrelease.h not found: ${UTSREL_H} (build first)" >&2; exit 2; }

# Normalize a CRC token to lowercase hex without 0x or leading zeros.
norm() { local c="${1#0x}"; c="${c#"${c%%[!0]*}"}"; printf '%s' "${c:-0}" | tr 'A-F' 'a-f'; }

# ---- Gate 1: vermagic / UTS_RELEASE --------------------------------------- #
mod_vermagic="$(modinfo -F vermagic "${ko}")"
mod_uts="${mod_vermagic%% *}"
ker_uts="$(sed -nE 's/.*UTS_RELEASE[[:space:]]+"([^"]+)".*/\1/p' "${UTSREL_H}")"

echo "module : $(basename "${ko}")"
echo "  module UTS : ${mod_uts}"
echo "  kernel UTS : ${ker_uts}"
uts_ok=1
if [[ "${mod_uts}" != "${ker_uts}" ]]; then
  uts_ok=0
  echo "  [x] vermagic mismatch -> would be rejected"
  echo "      derive the suffix with: ./build.sh vermagic $(basename "${ko}")"
else
  echo "  [+] vermagic matches"
fi

# ---- Gate 2: symbol CRCs (CONFIG_MODVERSIONS) ----------------------------- #
# Kernel exported CRCs, keyed by symbol.
declare -A KCRC
while read -r crc sym _rest; do
  [[ -z "${sym:-}" ]] && continue
  KCRC["${sym}"]="$(norm "${crc}")"
done < "${SYMVERS}"

crc_ok=1 checked=0 missing=0 diff=0
# modprobe --dump-modversions emits: <0xcrc> <symbol>
while read -r crc sym; do
  [[ -z "${sym:-}" ]] && continue
  checked=$((checked+1))
  want="$(norm "${crc}")"
  have="${KCRC[${sym}]:-__absent__}"
  if [[ "${have}" == "__absent__" ]]; then
    echo "  [x] symbol absent in kernel : ${sym}"
    missing=$((missing+1)); crc_ok=0
  elif [[ "${have}" != "${want}" ]]; then
    echo "  [x] CRC differs             : ${sym} (module=${want} kernel=${have})"
    diff=$((diff+1)); crc_ok=0
  fi
done < <(modprobe --dump-modversions "${ko}" 2>/dev/null || true)

if ((checked==0)); then
  echo "  [!] module carries no __versions (built without MODVERSIONS?); CRC gate not applicable"
elif ((crc_ok==1)); then
  echo "  [+] all ${checked} imported symbol CRCs match"
else
  echo "  [-] CRC problems: ${missing} absent, ${diff} differing, of ${checked} imported"
fi

echo
if ((uts_ok==1)) && ((crc_ok==1)); then
  echo "VERDICT: WILL LOAD"
  exit 0
else
  echo "VERDICT: WILL FAIL"
  exit 1
fi
