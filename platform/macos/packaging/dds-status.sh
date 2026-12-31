#!/bin/zsh
# DDS Status — one-glance health + mesh monitor for a DDS node.
#
# The macOS/Linux answer to the Windows console's Health tab: services,
# API socket, node identity, mesh peers, readiness, policies applied on
# this Mac, on-disk state, and recent log signals — in one command,
# refreshable with --watch.
#
#   sudo dds-status              one snapshot, human-readable
#   sudo dds-status --watch      refresh every 2s until Ctrl-C
#   sudo dds-status --watch 5    refresh every 5s
#   sudo dds-status --json       machine-readable (services + /v1/status + /readyz)
#
# Safe on a live node: every call is read-only (GET) over the peer-cred
# UDS. An installed node's folder is readable by root only, so without
# sudo it can show the services and nothing else — it says so rather than
# reporting a running node as stopped.
set -uo pipefail

# Paths default to the packaged install layout but honor env overrides so
# the e2e harness (and non-standard installs) can point at a test node.
env_root="${DDS_ROOT:-}"

DDS_COMMON="${0:A:h}/../lib/dds/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || DDS_COMMON="${0:A:h}/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || { echo "Error: DDS is not completely installed. Install the DDS package again." >&2; exit 1; }
source "${DDS_COMMON}"

DDS_ROOT="${env_root:-${DDS_ROOT}}"
API_SOCK="${DDS_API_SOCK:-${DDS_ROOT}/dds.sock}"
NODE_DATA="${DDS_NODE_DATA:-${DDS_ROOT}/node-data}"
DDS_TOML="${DDS_ROOT}/dds.toml"
BOOTSTRAP_ENV="${DDS_ROOT}/bootstrap.env"
NODE_BIN="${DDS_NODE_BIN:-${NODE_BIN}}"
LOG_OUT="${DDS_LOG_OUT:-${NODE_LOG_OUT}}"
APPLIED_STATE="${DDS_ROOT}/state/applied-state.json"
APPSETTINGS="${DDS_ROOT}/appsettings.json"

WATCH=0
INTERVAL=2
JSON=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --watch) WATCH=1; [[ "${2:-}" == <1-> ]] && { INTERVAL="$2"; shift; } ;;
    --json)  JSON=1 ;;
    -h|--help)
      grep '^#' "$0" | sed 's/^# \{0,1\}//' | sed -n '2,18p'; exit 0 ;;
    *) say "Unknown option: $1. Use --watch, --json or no option." >&2; exit 2 ;;
  esac
  shift
done

# The body, also of an error answer: /readyz says "not ready" with a 503,
# and `curl -f` would drop exactly the answer that matters. Never aborts
# (callers tolerate an empty result and report it as such).
get() { curl -s --max-time 5 --unix-socket "${API_SOCK}" "http://localhost$1" 2>/dev/null || true; }

svc_state() {
  # macOS launchd: 'running' / 'not running' / 'not loaded'. Note: `status`
  # is a read-only special in zsh, so locals here avoid that name.
  local label="$1" out
  out="$(launchctl print "system/${label}" 2>/dev/null || true)"
  if [[ -z "${out}" ]]; then echo "not loaded"; return; fi
  # Capture everything after "state = " (keeps internal spaces like
  # "not running"); trim the trailing whitespace awk leaves.
  echo "${out}" | awk -F'state = ' '/state = /{sub(/[ \t]+$/,"",$2); print $2; exit}'
}

emit_json() {
  local present=false
  [[ -S "${API_SOCK}" ]] && present=true
  js '
    const load = s => { try { return JSON.parse(s); } catch (e) { return null; } };
    return JSON.stringify({
      services: { "dds-node": args[0], "dds-policy-agent": args[1], "dds-watchdog": args[2] },
      api_socket_present: args[3] === "true",
      status: load(args[4]),
      readyz: load(args[5]),
    }, null, 2);' "$(svc_state com.dds.node)" "$(svc_state com.dds.policyagent)" "$(svc_state com.dds.watchdog)" \
    "${present}" "$(get /v1/status)" "$(get /readyz)" < /dev/null
}

render() {
  local applied="" settings="" info=""
  say "=== DDS status — $(hostname -s) — $(date '+%Y-%m-%d %H:%M:%S') ==="

  # --- node version + services ---
  local nver
  nver="$("${NODE_BIN}" version 2>/dev/null | grep -oE 'dds-node [0-9.]+' | head -1 || true)"
  say "  node binary   : ${nver:-unknown}"
  printf "  services      : node=%s  policy-agent=%s  watchdog=%s\n" \
    "$(svc_state com.dds.node)" "$(svc_state com.dds.policyagent)" "$(svc_state com.dds.watchdog)"

  if [[ -d "${DDS_ROOT}" && ! -x "${DDS_ROOT}" ]]; then
    say ""
    say "  Only an administrator can see more. Run: sudo dds-status"
    return
  fi
  if [[ -f "${DDS_TOML}.before-approver" ]]; then
    say "  ATTENTION     : adding an approver was interrupted; this Mac does not trust its admins."
    say "                  Repair it with: sudo dds-user"
  elif [[ -n "$(own_first_admin)" ]]; then
    say "  ATTENTION     : this Mac follows the admin that was made on it for ever, also when the"
    say "                  other admins demote it. An older version of DDS left it like that."
    say "                  Put it right with: sudo dds-user, 'Make THIS machine able to approve things'"
  fi
  if [[ -f "${NODE_DATA}/admission.cbor" && -r "${APPSETTINGS}" ]] && ! agent_is_set_up "${APPSETTINGS}"; then
    say "  ATTENTION     : the policy agent is not set up, so no policies are applied on this Mac."
    # setup.env is there while dds-bootstrap-domain is not finished.
    if [[ -f "${NODE_DATA}/setup.env" ]]; then say "                  Finish it with: sudo dds-bootstrap-domain"
    else say "                  Finish it with: sudo dds-node provision --resume"; fi
  fi

  # --- API socket ---
  # A node that crashed leaves its socket behind, so only an answer counts.
  [[ -S "${API_SOCK}" ]] && info="$(get /v1/node/info)"
  if [[ -n "${info}" ]]; then
    say "  api socket    : OPEN (${API_SOCK})"
  else
    say "  api socket    : CLOSED — dds-node not serving (${API_SOCK})"
    say ""
    if [[ $EUID -eq 0 && ! -f "${NODE_DATA}/admission.cbor" ]]; then
      say "  This Mac is not set up yet."
      say "    To start a new domain:       sudo dds-bootstrap-domain"
      say "    To join an existing domain:  sudo dds-node provision <path to provision.dds>"
    else
      say "  Node is not reachable; nothing more to report. Start it with:"
      if [[ "$(svc_state com.dds.node)" == "not loaded" ]]; then
        # kickstart knows only services that are loaded.
        say "    sudo launchctl enable system/com.dds.node"
        say "    sudo launchctl bootstrap system ${DAEMON_DIR}/com.dds.node.plist"
      else
        say "    sudo launchctl kickstart -k system/com.dds.node"
      fi
      say "  If it does not stay running, the reason is in ${LOG_OUT:r}.err"
    fi
    return
  fi

  # --- identity, mesh, readiness, policies ---
  [[ -r "${APPLIED_STATE}" ]] && applied="$(<"${APPLIED_STATE}")"
  [[ -r "${APPSETTINGS}" ]] && settings="$(<"${APPSETTINGS}")"
  js '
    const load = s => { try { return JSON.parse(s); } catch (e) { return null; } };
    const info = load(args[0]), s = load(args[1]), r = load(args[2]), a = load(args[3]), out = [];
    const line = (name, text) => out.push("  " + (name + "              ").slice(0, 14) + (name ? ": " : "  ") + text);
    const two = n => String(n).padStart(2, "0");
    const when = secs => {
      const d = new Date(secs * 1000), today = new Date().toDateString() === d.toDateString();
      const date = d.getFullYear() + "-" + two(d.getMonth() + 1) + "-" + two(d.getDate());
      return (today ? "" : date + " ") + two(d.getHours()) + ":" + two(d.getMinutes());
    };
    if (info && info.node_urn) line("node urn", clean(info.node_urn));
    const agent = (load(args[4]) || {}).DdsPolicyAgent || {};
    if (agent.DeviceUrn) line("device id", clean(agent.DeviceUrn));
    if (info && info.peer_id) line("peer id", clean(info.peer_id));
    if (!s) line("mesh", "the node did not answer (/v1/status)");
    else {
      const conn = s.connected_peers || 0, adm = s.admitted_peers || 0, stuck = Math.max(conn - adm, 0);
      line("peers", conn + " connected, " + adm + " admitted" + (stuck ? "  <- " + stuck + " connected but NOT admitted" : ""));
      line("trusted roots", (s.trusted_roots || 0) + " (admins this node trusts)");
      line("tokens", (s.trust_graph_tokens || 0) + " in graph, " + (s.store_tokens || 0) + " in store, " + (s.store_revoked || 0) + " revoked");
      const up = s.uptime_secs || 0;
      line("uptime", Math.floor(up / 3600) + "h" + two(Math.floor((up % 3600) / 60)) + "m");
      if (s.last_admission_failure_ts) line("last adm fail", when(s.last_admission_failure_ts) + " (a machine tried to connect and was not admitted)");
      if (s.admission_expires_at) line("membership", "valid until " + day(s.admission_expires_at));
      (s.warnings || []).forEach(w => line("WARNING", clean(w)));
    }
    if (r) {
      const c = r.checks || {};
      line("readiness", (r.ready ? "READY" : "NOT READY") + " (store=" + clean(c.store) + ", peers=" + clean(c.peers) + ")");
      if (!r.ready) line("", "It becomes ready when it has reached another machine of the domain.");
    }
    let audited = false;
    const show = (title, items, none) => {
      const ids = Object.keys(items || {}).sort();
      if (ids.length || none) out.push("", "  " + title + " on this device:" + (ids.length ? "" : none));
      ids.forEach(id => {
        const p = items[id], why = clean(p.last_error);
        if (p.status === "audit") audited = true;
        const what = p.status === "failed" ? "FAILED: " + (why || "the reason is in the policy agent log")
          : p.status === "skipped" ? "skipped" + (why ? ": " + why : "")
          : (p.status === "audit" ? "audit " : "applied ") + when(p.applied_at) + (why ? "  PROBLEM: " + why : "");
        out.push("    " + clean(id) + " v" + clean(p.version) + "  " + what);
      });
    };
    show("Policies", a && a.policies, " none yet");
    show("Software", a && a.software, "");
    if (audited) out.push("", "  audit = only checked. This Mac wrote down what it would change, but changed nothing.");
    return out.join("\n");' "${info}" "$(get /v1/status)" "$(get /readyz)" "${applied}" "${settings}" < /dev/null \
    || say "  mesh          : could not read the node's answers"

  # --- on-disk state inventory (needs root to read 0700 node-data) ---
  say ""
  if [[ $EUID -ne 0 ]]; then
    say "  state files   : (re-run with sudo to inventory ${NODE_DATA})"
  else
    local found=()
    for pair in \
      "${NODE_DATA}/domain.toml:domain.toml" \
      "${NODE_DATA}/domain_key.bin:domain_key.bin" \
      "${NODE_DATA}/admission.cbor:admission.cbor" \
      "${DDS_ROOT}/dds.toml:dds.toml" \
      "${DDS_ROOT}/provision.dds:provision.dds"; do
      [[ -e "${pair%%:*}" ]] && found+=("${pair##*:}")
    done
    if (( ${#found[@]} )); then say "  state files   : ${(j:, :)found}"; else say "  state files   : (none present)"; fi
  fi

  # --- recent log signals ---
  if [[ -r "${LOG_OUT}" ]]; then
    local errloop
    errloop="$(tail -n 2000 "${LOG_OUT}" 2>/dev/null | strip_ansi | sync_errors | tail -1 || true)"
    if [[ -n "${errloop}" ]]; then
      say "  log signal    : WARNING err_count>0 — ${errloop}"
    else
      say "  log signal    : no err_count>0 in recent log  [OK]"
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
    say ""
    say "  (refreshing every ${INTERVAL}s — Ctrl-C to stop)"
    sleep "${INTERVAL}"
  done
else
  render
fi
