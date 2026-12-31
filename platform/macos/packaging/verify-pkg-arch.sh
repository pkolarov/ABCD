#!/bin/zsh
# Check that every program in a DDS package runs on the kind of Mac the
# package is for.
#
#   verify-pkg-arch.sh <package.pkg | unpacked folder> <arm64|x86_64>
#
# A cross-build that forgets its target produces a package that installs
# fine and then has no program that starts.
set -euo pipefail

if [[ $# -ne 2 || ! -e "$1" || ( "$2" != arm64 && "$2" != x86_64 ) ]]; then
  print -r -- "Usage: ${0:t} <package.pkg | unpacked folder> <arm64|x86_64>" >&2
  exit 2
fi
root="$1" want="$2"

if [[ ! -d "${root}" ]]; then
  work="$(mktemp -d)"
  trap 'rm -rf "${work:?}"' EXIT
  pkgutil --expand-full "$1" "${work}/pkg"
  root="${work}/pkg"
fi

checked=0 bad=0
for f in "${root}"/**/*(.N); do
  # Scripts and data have no architecture; lipo fails on them.
  archs="$(lipo -archs "${f}" 2>/dev/null)" || continue
  checked=$((checked + 1))
  if [[ " ${archs} " == *" ${want} "* ]]; then
    print -r -- "  ok   ${f#${root}/} (${archs})"
  else
    print -r -- "  BAD  ${f#${root}/} is built for ${archs}, not ${want}"
    bad=$((bad + 1))
  fi
done

if (( checked == 0 )); then
  print -r -- "Error: no programs found in $1." >&2
  exit 1
fi
if (( bad > 0 )); then
  print -r -- "Error: ${bad} of ${checked} programs do not run on ${want} Macs." >&2
  exit 1
fi
print -r -- "All ${checked} programs run on ${want} Macs."
