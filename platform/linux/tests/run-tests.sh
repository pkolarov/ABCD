#!/usr/bin/env bash
# Behaviour tests of the Linux operator commands and packaging.
#
#   bash platform/linux/tests/run-tests.sh [NAME...]     e.g. user approver
#
# Needs bash 3.2 or later and python3, no root and no network.
set -uo pipefail
cd "$(dirname "$0")" || exit 1

if [[ $# -gt 0 ]]; then
  FILES=()
  for name in "$@"; do FILES+=("test_${name}.sh"); done
else
  FILES=(test_*.sh)
fi

LOGS="$(mktemp -d "${TMPDIR:-/tmp}/ddsl.XXXXXX")"
trap 'rm -rf "${LOGS}"' EXIT
PIDS=()
for file in "${FILES[@]}"; do
  bash "${file}" >"${LOGS}/${file}" 2>&1 &
  PIDS+=($!)
done

RC=0
for i in "${!FILES[@]}"; do
  wait "${PIDS[$i]}" || RC=1
  echo "== ${FILES[$i]}"
  cat "${LOGS}/${FILES[$i]}"
done
echo ""
if [[ ${RC} -eq 0 ]]; then echo "All tests passed: $(cat "${LOGS}"/* | grep -c '^ok ')"; else echo "Some tests FAILED."; fi
exit "${RC}"
