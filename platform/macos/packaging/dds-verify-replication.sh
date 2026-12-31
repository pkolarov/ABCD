#!/bin/zsh
# DDS Verify Replication — health + replication check for a live node.
#
# macOS/shell port of
# platform/windows/installer/scripts/Verify-DdsReplication.ps1. Safe to
# run on a live installed node (talks to the dds-api Unix socket).
# Non-mutating by default; pass --enroll-test to mint a throwaway test
# device and confirm it replicates to a peer.
#
#   sudo dds-verify-replication [--enroll-test]
#
# Exit code: 0 the checks passed, 1 they did not.
set -euo pipefail

DDS_COMMON="${0:A:h}/../lib/dds/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || DDS_COMMON="${0:A:h}/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || { echo "Error: DDS is not completely installed. Install the DDS package again." >&2; exit 1; }
source "${DDS_COMMON}"

ADMISSION_CERT="${NODE_DATA}/admission.cbor"

ENROLL_TEST=0
for arg in "$@"; do
  case "${arg}" in
    --enroll-test) ENROLL_TEST=1 ;;
    *) say "Unknown option: ${arg}. Use --enroll-test or no option." >&2; exit 2 ;;
  esac
done

# Only root may enter the DDS folder. Without this check a running node
# would be reported as stopped.
require_root
require_running_node

problem=0

# finish PROBLEM — the last lines say the result, in the same words as on
# Linux.
finish() {
  say ""
  if (( $1 )); then
    say "Replication: PROBLEM (see above)"
  elif (( ADMITTED == 0 )); then
    say "Replication: OK, but no other machine is connected right now."
    say "  With one machine in the domain that is normal. Otherwise check that the others are on"
    say "  and that TCP port 4001 is open between them. Machines in different networks do not find"
    say "  each other by themselves. Then, on this machine:"
    say_how_to_connect | sed 's/^/  /'
  else
    say "Replication: OK (${ADMITTED} other machine(s) connected)"
  fi
  exit "$1"
}

say "=== DDS node health ($(hostname -s)) ==="
# Use the dedicated `dds-node version` subcommand. NEVER run bare
# `dds-node` for this: with no subcommand it defaults to `run` and tries
# to start a node, which hangs the script or fights the live node for its
# API socket. `|| true` keeps `set -euo pipefail` from aborting on the
# grep miss; fall back to the binary's build time for older nodes that
# predate the version subcommand.
NODE_VER="$("${NODE_BIN}" version 2>/dev/null | grep -oE 'dds-node [0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
if [[ -z "${NODE_VER}" ]]; then
  NODE_VER="built $(stat -f '%Sm' -t '%Y-%m-%d %H:%M' "${NODE_BIN}" 2>/dev/null || echo unknown)"
fi
say "  dds-node       : ${NODE_VER}"
node_status="$(api "http://localhost/v1/status")" || die "The node stopped answering. Check: sudo dds-status"
IFS=$'\x1f' read -r GRAPH STORED ROOTS CONNECTED ADMITTED <<< "$(print -r -- "${node_status}" | js '
  const s = JSON.parse(input);
  return row(s.trust_graph_tokens || 0, s.store_tokens || 0, s.trusted_roots || 0, s.connected_peers || 0, s.admitted_peers || 0);')"
say "  tokens (graph) : ${GRAPH}"
say "  store tokens   : ${STORED}"
say "  trusted roots  : ${ROOTS}"
say "  peers          : ${CONNECTED} connected, ${ADMITTED} admitted"
if (( ROOTS == 0 )); then
  problem=1
  say "  PROBLEM: this Mac trusts no admin, so it ignores every approval. Check: sudo dds-user"
fi
if (( CONNECTED > ADMITTED )); then
  problem=1
  say "  PROBLEM: $(( CONNECTED - ADMITTED )) connected machine(s) are not admitted; nothing is exchanged with them."
fi

say ""
say "=== enc-v3 KEM self-repair ==="
if [[ -f "${ADMISSION_CERT}" ]]; then
  if LC_ALL=C grep -a -q "pq_kem_pubkey" "${ADMISSION_CERT}"; then
    say "  admission.cbor carries pq_kem_pubkey  [OK]"
  else
    say "  admission.cbor has NO pq_kem_pubkey — self-repair has not run yet."
    say "  (Restart the node once; it attaches the key at startup on hybrid domains.)"
  fi
fi

if [[ -f "${NODE_LOG_OUT}" ]]; then
  say ""
  say "=== recent log signals (${NODE_LOG_OUT:t}) ==="
  recent="$(tail -n 4000 "${NODE_LOG_OUT}" | strip_ansi)"
  REPAIR="$(grep -E "pq_kem_pubkey was missing or stale|attached our" <<< "${recent}" | tail -1 || true)"
  RECONCILE="$(grep "reconciled stored tokens" <<< "${recent}" | tail -1 || true)"
  ERRLOOP="$(sync_errors <<< "${recent}" | tail -3 || true)"
  [[ -z "${REPAIR}" ]] || say "  self-repair : ${REPAIR}"
  [[ -z "${RECONCILE}" ]] || say "  reconcile   : ${RECONCILE}"
  if [[ -n "${ERRLOOP}" ]]; then
    problem=1
    say "  PROBLEM: the log shows failed syncs:"
    print -r -- "${ERRLOOP}" | sed 's/^/    /'
  else
    say "  no err_count>0 in recent log  [OK]"
  fi
fi

if [[ ${ENROLL_TEST} -eq 1 ]]; then
  say ""
  say "=== replication proof (test device enrollment) ==="
  if (( ADMITTED < 1 )); then
    say "  NOT CHECKED: no other machine is connected and admitted, so nothing can confirm it."
    finish 1
  fi
  NAME="repltest-$(printf '%06x' $((RANDOM * RANDOM % 0xFFFFFF)))"
  BODY="$(js 'return JSON.stringify({ label: args[0], device_id: args[0], hostname: args[1], os: "macOS", os_version: "unknown", tags: ["replication-test"] });' \
    "${NAME}" "$(hostname)" < /dev/null)"
  if ! api_post /v1/enroll/device "${BODY}"; then
    say "  NOT CHECKED: the test device was not created. ${API_ERROR}"
    finish 1
  fi
  JTI="$(print -r -- "${API_BODY}" | json_field jti)"
  say "  Made the test device ${NAME}. Waiting for another machine to confirm it..."
  verdict=""
  for try in 1 2 3 4 5 6; do
    sleep 5
    verdict="$(api "http://localhost/v1/replication/confirm?jtis=${JTI}" | js '
      const p = JSON.parse(input);
      if ((p.confirmed_jtis || []).indexOf(args[0]) >= 0) return "ok";
      const e = (p.results || []).find(r => r.error);
      return e ? "last answer: " + clean(e.error) : "";' "${JTI}")" || verdict=""
    [[ "${verdict}" == ok ]] && break
  done
  if [[ "${verdict}" == ok ]]; then
    say "  CONFIRMED: another machine has received it  [OK]"
  else
    problem=1
    say "  NOT CONFIRMED: no other machine reported it within 30 seconds."
    [[ -z "${verdict}" ]] || say "  (${verdict})"
    say "  Machines that just connected need about a minute. Wait, then run this again."
  fi
  say "  ${NAME} stays in the device list (tag replication-test). It is only a name:"
  say "  no machine uses it and it has no access to anything."
fi
finish "${problem}"
