#!/bin/zsh
# Tests of the macOS operator scripts (dds-user, dds-account, ...).
#
#   platform/macos/tests/wizards/run.zsh           all tests
#   platform/macos/tests/wizards/run.zsh approver  tests with "approver" in the name
#
# Needs no root and touches nothing outside a temporary folder. The
# functions named linux_* run everywhere; the others need programs that
# only a Mac has (osascript, stat -f) and are skipped elsewhere.
set -uo pipefail
WIZARDS="${0:A:h}"
source "${WIZARDS}/lib.zsh"
for file in "${WIZARDS}"/tests/*.zsh; do source "${file}"; done

if [[ "${1:-}" == --one ]]; then
  FAILED=0
  trap remove_box EXIT
  box
  "$2"
  if (( FAILED )); then
    [[ -z "${OUT:-}" ]] || { print "      ---- output of the last script"; print -r -- "${OUT}" | sed 's/^/      | /'; }
    [[ -z "${TTY_OUT:-}" ]] || { print "      ---- terminal"; print -r -- "${TTY_OUT}" | sed 's/^/      | /'; }
  fi
  exit "${FAILED}"
fi

results="$(mktemp -d "${TMPDIR:-/tmp}/dds-results.XXXXXX")"
trap 'rm -rf "${results:?}"' EXIT
typeset -a tests
tests=(${(ok)functions[(I)(test|linux)_*]})
[[ $# -gt 0 ]] && tests=(${(M)tests:#*$1*})
(( ${#tests} )) || { print "No test matches: $1" >&2; exit 2; }

skipped=0
if [[ "$(uname)" != Darwin ]]; then
  skipped=${#${(M)tests:#test_*}}
  tests=(${(M)tests:#linux_*})
fi

# Many at a time: a test mostly waits for the processes that it starts.
print -rl -- "${tests[@]}" | xargs -P 16 -I '{}' /bin/zsh -c '
  start=$SECONDS
  if /bin/zsh "$1" --one "$2" > "$3/$2.log" 2>&1; then print "ok    $2"; else print "FAIL  $2"; : > "$3/$2.failed"; fi
' _ "${WIZARDS}/run.zsh" '{}' "${results}"

failed=("${results}"/*.failed(N:t:r))
for name in "${failed[@]}"; do print ""; print "FAIL  ${name}"; cat "${results}/${name}.log"; done
print ""
print "$(( ${#tests} - ${#failed} )) passed, ${#failed} failed, ${skipped} skipped (need a Mac), in ${SECONDS} s"
(( ${#failed} == 0 ))
