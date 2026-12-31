#!/usr/bin/env bash
# DDS Verify Replication — do this machine and the others share their data?
#
# Linux port of
# platform/windows/installer/scripts/Verify-DdsReplication.ps1 (see also
# the macOS port, platform/macos/packaging/dds-verify-replication.sh).
# Safe to run on a live installed node (talks to the dds-api Unix
# socket). Changes nothing by default; --enroll-test registers a test
# device in the domain and confirms that it reaches another machine.
#
#   sudo dds-verify-replication [--enroll-test]
#
# Ends with one line, "Replication: OK" or "Replication: PROBLEM", and
# exit code 0 or 1.
set -uo pipefail

# shellcheck source=dds-common.sh
. "/usr/share/dds/dds-common.sh" || { echo "Error: DDS is not completely installed. Reinstall the dds-linux package." >&2; exit 1; }

ADMISSION_CERT="${NODE_DATA}/admission.cbor"

ENROLL_TEST=0
for arg in "$@"; do
  case "${arg}" in
    --enroll-test) ENROLL_TEST=1 ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//' | sed -n '2,15p'; exit 0 ;;
    *) echo "Error: unknown option '${arg}'. Try: dds-verify-replication --help" >&2; exit 2 ;;
  esac
done

require_root
require_tools node
require_node_up

PROBLEMS=0
problem() { echo "  PROBLEM: $*"; PROBLEMS=$((PROBLEMS + 1)); }

echo "=== DDS node health ($(hostname -s)) ==="
# NEVER run bare `dds-node` for this: with no subcommand it defaults to
# `run` and tries to start a node, which hangs the script or fights the
# live node for its API socket.
NODE_VER="$("${NODE_BIN}" --version 2>/dev/null | grep -oE 'dds-node [0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
echo "  node binary   : ${NODE_VER:-unknown}"
STATUS="$(api_get /v1/status)" || die "the DDS service did not answer. See: $(svc_logs_hint dds-node)"
printf '%s' "${STATUS}" | helper node-status

CONNECTED="$(printf '%s' "${STATUS}" | helper field connected_peers)"
ADMITTED="$(printf '%s' "${STATUS}" | helper field admitted_peers)"
CONNECTED="${CONNECTED:-0}"
ADMITTED="${ADMITTED:-${CONNECTED}}"
ROOTS="$(printf '%s' "${STATUS}" | helper field trusted_roots)"

echo ""
echo "=== checks ==="
if [[ "${ROOTS:-0}" == "0" ]]; then
  if [[ -f "${NODE_DATA}/domain_key.bin" ]]; then
    problem "the domain has no admin yet. Create the first one: sudo dds-enroll-admin"
  else
    problem "this machine trusts no admin, so nothing an admin approves counts here. It joined with a
           file from before the first admin. Leave the domain (sudo dds-domain, Decommission) and
           join again with a new file from the first machine."
  fi
fi
if ((CONNECTED > ADMITTED)); then
  problem "$((CONNECTED - ADMITTED)) machine(s) are connected but not admitted. Both must belong to the same domain."
fi

# Encrypted sync needs this node's own key in its admission certificate.
if [[ ! -f "${ADMISSION_CERT}" ]]; then
  problem "this machine has no admission certificate (${ADMISSION_CERT}). Join the domain with sudo dds-domain."
elif grep -a -q "pq_kem_pubkey" "${ADMISSION_CERT}"; then
  echo "  encryption key in the admission certificate  [OK]"
elif [[ -n "$(toml_value pq_pubkey "${NODE_DATA}/domain.toml")" ]]; then
  problem "the admission certificate has no encryption key. Restart the service once; it adds the key: $(svc_restart_hint dds-node)"
fi

if command -v journalctl >/dev/null 2>&1; then
  RECENT_LOG="$(journalctl -u dds-node.service -n 4000 --no-pager 2>/dev/null || true)"
  RECONCILE="$(printf '%s\n' "${RECENT_LOG}" | grep "reconciled stored tokens" | tail -1 || true)"
  ERRLOOP="$(printf '%s\n' "${RECENT_LOG}" | sync_errors | tail -3 || true)"
  [[ -n "${RECONCILE}" ]] && echo "  last sync     : ${RECONCILE}"
  if [[ -n "${ERRLOOP}" ]]; then
    problem "the log shows failed syncs:"
    printf '%s\n' "${ERRLOOP}" | sed 's/^/    /'
  else
    echo "  no failed syncs in the recent log  [OK]"
  fi
fi

if [[ ${ENROLL_TEST} -eq 1 ]]; then
  echo ""
  echo "=== proof with a test device ==="
  if ((ADMITTED < 1)); then
    problem "no other machine is connected, so there is nothing to test against."
  else
    echo "  This registers a device named repltest-... in the domain. It has no rights, but it"
    echo "  stays in the list of machines: a registration cannot be taken back."
    if confirm "  Continue?" N; then
      SUFFIX="$(printf '%06x' $((RANDOM * 32768 + RANDOM)) | tail -c 6)"
      BODY="$(DDS_HOST="$(hostname)" DDS_LABEL="repltest-${SUFFIX}" DDS_DEVICE_ID="repltest-${SUFFIX}" \
        DDS_TAGS="replication-test" helper device-body)"
      if ! RESPONSE="$(api_post /v1/enroll/device "${BODY}")"; then
        problem "the test device could not be registered."
      else
        JTI="$(printf '%s' "${RESPONSE}" | helper field jti)"
        RESULT="missing"
        for ((i = 0; i < 6; i++)); do
          sleep 5
          RESULT="$(api_get "/v1/replication/confirm?jtis=${JTI}" | helper confirmed "${JTI}")"
          [[ "${RESULT}" == "confirmed" ]] && break
          echo "  not there yet, asking again..."
        done
        if [[ "${RESULT}" == "confirmed" ]]; then
          echo "  The test device reached another machine  [OK]"
        elif [[ "${RESULT}" == "unsettled" ]]; then
          problem "the machines are still exchanging keys. Run this again in a minute."
        else
          problem "the test device did not reach another machine within 30 seconds."
        fi
      fi
    else
      echo "  Skipped."
    fi
  fi
fi

echo ""
if ((PROBLEMS > 0)); then
  echo "Replication: PROBLEM (see above)"
  exit 1
fi
if ((ADMITTED == 0)); then
  echo "Replication: OK, but no other machine is connected right now."
  echo "  With one machine in the domain that is normal. Otherwise check that the others are on"
  echo "  and that TCP port 4001 is open between them. Machines in different networks do not find"
  echo "  each other by themselves. Then, on this machine:"
  say_how_to_connect | sed 's/^/  /'
else
  echo "Replication: OK (${ADMITTED} other machine(s) connected)"
fi
