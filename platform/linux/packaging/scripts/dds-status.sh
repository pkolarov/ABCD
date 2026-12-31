#!/usr/bin/env bash
# DDS Status — one-glance health + mesh monitor for a DDS node.
#
# The macOS/Linux answer to the Windows console's Health tab: services,
# API socket, node identity, mesh peers, readiness, the policies this
# machine applied, on-disk state, and recent log signals.
#
#   sudo dds-status              one snapshot, human-readable
#   sudo dds-status --watch      refresh every 2s until Ctrl-C
#   sudo dds-status --watch 5    refresh every 5s
#   sudo dds-status --json       machine-readable (services, /v1/status,
#                                /readyz and applied policies)
#
# Safe on a live node: every call is read-only (GET) over the peer-cred
# UDS. Needs sudo on an installed machine: the data directory, with the
# socket in it, is closed to everybody else.
set -uo pipefail

# shellcheck source=dds-common.sh
. "/usr/share/dds/dds-common.sh" || { echo "Error: DDS is not completely installed. Reinstall the dds-linux package." >&2; exit 1; }

# Paths default to the packaged install layout but honor env overrides so
# the e2e harness (and non-standard installs) can point at a test node.
DATA_DIR="${DDS_DATA_DIR:-${DATA_DIR}}"
API_SOCK="${DDS_API_SOCK:-${DATA_DIR}/dds.sock}"
NODE_DATA="${DDS_NODE_DATA:-${DATA_DIR}/node}"
NODE_BIN="${DDS_NODE_BIN:-${NODE_BIN}}"
APPLIED_STATE="${DATA_DIR}/policy-agent/applied-state.json"
APPROVER_MARKER="${DATA_DIR}/approver-setup.pending"
DDS_TOML="${DATA_DIR}/dds.toml"
BOOTSTRAP_ENV="${DATA_DIR}/bootstrap.env"

WATCH=0
INTERVAL=2
JSON=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --watch) WATCH=1; [[ "${2:-}" =~ ^[1-9][0-9]*$ ]] && { INTERVAL="$2"; shift; } ;;
    --json)  JSON=1 ;;
    -h|--help)
      grep '^#' "$0" | sed 's/^# \{0,1\}//' | sed -n '2,16p'; exit 0 ;;
    *) echo "Error: unknown option '$1'. Try: dds-status --help" >&2; exit 2 ;;
  esac
  shift
done

# Without this, "no access" would look like "the node is not running".
if [[ -d "${DATA_DIR}" && ! -x "${DATA_DIR}" ]]; then
  echo "Error: this needs administrator rights. Run: sudo dds-status" >&2
  exit 1
fi

emit_json() {
  DDS_NODE_STATE="$(svc_state dds-node)" \
  DDS_PA_STATE="$(svc_state dds-policy-agent)" \
  DDS_WD_STATE="$(svc_state dds-watchdog)" \
  SOCK_PRESENT="$([[ -S "${API_SOCK}" ]] && echo true || echo false)" \
  DDS_STATUS_JSON="$(api_get /v1/status || true)" \
  DDS_READYZ_JSON="$(api_any /readyz || true)" \
  helper status-json "${APPLIED_STATE}"
}

render() {
  local host; host="$(hostname -s 2>/dev/null || hostname)"
  echo "=== DDS status — ${host} — $(date '+%Y-%m-%d %H:%M:%S') ==="

  local nver agent
  nver="$("${NODE_BIN}" --version 2>/dev/null | grep -oE 'dds-node [0-9.]+' | head -1 || true)"
  agent="$(svc_state dds-policy-agent)"
  echo "  node binary   : ${nver:-unknown}"
  printf "  services      : node=%s  policy-agent=%s  watchdog=%s\n" \
    "$(svc_state dds-node)" "${agent}" "$(svc_state dds-watchdog)"

  if [[ -f "${APPROVER_MARKER}" ]]; then
    echo "  WARNING       : an admin setup was interrupted and this machine may trust no admin."
    echo "                  Run  sudo dds-user  once; it repairs this by itself."
  elif [[ -n "$(own_first_admin)" ]]; then
    echo "  WARNING       : this machine follows the admin that was made on it for ever, also when"
    echo "                  the other admins demote it. An older version of DDS left it like that."
    echo "                  Put it right:  sudo dds-user  and choose 8"
    echo "                  (Make THIS machine able to approve things)."
  fi

  if [[ ! -S "${API_SOCK}" ]]; then
    echo "  api socket    : CLOSED — dds-node not serving (${API_SOCK})"
    echo ""
    if [[ ! -f "${DATA_DIR}/dds.toml" ]]; then
      echo "  This machine is not part of a DDS domain yet. Set it up:  sudo dds-domain"
    else
      echo "  The DDS service is not running. Start it:  $(svc_start_hint dds-node)"
      echo "  See why it stopped:  $(svc_logs_hint dds-node)"
    fi
    return
  fi
  echo "  api socket    : OPEN (${API_SOCK})"

  local info nurn pid
  info="$(api_get /v1/node/info || true)"
  nurn="$(printf '%s' "${info}" | helper field node_urn)"
  pid="$(printf '%s' "${info}" | helper field peer_id)"
  [[ -n "${nurn}" ]] && echo "  node urn      : ${nurn}"
  [[ -n "${pid}" ]] && echo "  peer id       : ${pid}"

  api_get /v1/status | helper node-status
  api_any /readyz | helper readiness

  echo ""
  echo "  Policies on this machine:"
  local mode; mode="$(helper agent-mode "${AGENT_CFG}")"
  if [[ "${agent}" != "active" && "${mode}" == "unset" ]]; then
    echo "  NOTE: the policy agent is not set up, so policies are not applied."
    if [[ -f "${NODE_DATA}/domain_key.bin" ]]; then
      echo "        Set it up:  sudo dds-bootstrap-domain"
    else
      echo "        Set it up:  sudo dds-node provision --resume"
    fi
  elif [[ "${agent}" != "active" ]]; then
    echo "  NOTE: the policy agent is not running, so policies are not applied."
    echo "        See why:  $(svc_logs_hint dds-policy-agent)"
  fi
  if [[ "${mode}" == "audit" ]]; then
    echo "  NOTE: this machine changes NOTHING, whatever a policy says, because \"AuditOnly\""
    echo "        is not set to false in ${AGENT_CFG}."
    echo "        To let it apply policies, write \"AuditOnly\": false there and run:"
    echo "        $(svc_restart_hint dds-policy-agent)"
  fi
  helper applied "${APPLIED_STATE}"

  echo ""
  local found="" pair
  for pair in \
    "${NODE_DATA}/domain.toml" \
    "${NODE_DATA}/domain_key.bin" \
    "${NODE_DATA}/admission.cbor" \
    "${DATA_DIR}/dds.toml" \
    "${DATA_DIR}/provision.dds"; do
    [[ -e "${pair}" ]] && found="${found:+${found}, }${pair##*/}"
  done
  echo "  state files   : ${found:-(none present)}"

  # Recent error-loop signal from the journal (best-effort).
  local errloop
  if command -v journalctl >/dev/null 2>&1; then
    errloop="$(journalctl -u dds-node.service -n 2000 --no-pager 2>/dev/null | sync_errors | tail -1 || true)"
    if [[ -n "${errloop}" ]]; then
      echo "  log signal    : WARNING err_count>0 — ${errloop}"
    else
      echo "  log signal    : no err_count>0 in recent journal  [OK]"
    fi
  fi
}

if [[ ${JSON} -eq 1 ]]; then
  emit_json
  exit 0
fi

if [[ ${WATCH} -eq 1 ]]; then
  trap 'echo; exit 0' INT
  while true; do
    clear 2>/dev/null || true
    render
    echo ""
    echo "  (refreshing every ${INTERVAL}s — Ctrl-C to stop)"
    sleep "${INTERVAL}"
  done
else
  render
fi
