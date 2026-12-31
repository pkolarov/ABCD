#!/bin/zsh
# DDS Node Watchdog — external backstop for stuck peer admission.
#
# macOS port of platform/windows/installer/scripts/Watchdog-DdsNode.ps1
# (watchdog plan Step 7). Run every 5 minutes by
# /Library/LaunchDaemons/com.dds.watchdog.plist (StartInterval 300).
#
# Root cause this backstops: a peer can stay libp2p-connected but never
# complete the H-12 admission handshake. The in-process fix
# (DdsNode::retry_unadmitted_peers, ~60s anti-entropy tick) handles the
# primary case; this external watchdog only fires after that retry has
# itself failed for ~15 minutes (3 consecutive 5-minute polls), and
# restarts are capped at 3 per rolling 24h before escalating to the
# operator instead of bouncing the service forever.
#
# Decision-state parity with the Windows script:
#   * UNKNOWN (node unreachable / fields absent) resets the streak but
#     preserves the pruned restart history and the admitted baseline.
#   * A poll only counts as a mismatch when connected > admitted AND
#     admitted is not growing (progress guard; first poll baseline +inf).
#   * State is persisted BEFORE the restart is attempted, so a restart
#     that fails still counts toward the 24h cap.
#
# State: ${DDS_ROOT}/watchdog-state.json
# Logs:  syslog via logger -t dds-watchdog (Warning on restart, Error on
#        restart-failure or cap-hit — mirrors EventIds 1000/1001/1002).
set -uo pipefail

DDS_ROOT="/Library/Application Support/DDS"
API_SOCK="${DDS_ROOT}/dds.sock"
STATE_FILE="${DDS_ROOT}/watchdog-state.json"
REQUIRED_CONSECUTIVE="${DDS_WATCHDOG_REQUIRED_CONSECUTIVE:-3}"
MAX_RESTARTS_24H="${DDS_WATCHDOG_MAX_RESTARTS_24H:-3}"
RESTART_CMD=(launchctl kickstart -k system/com.dds.node)

log() { logger -t dds-watchdog -p "$1" -- "$2"; }

STATUS_JSON="$(curl -sf --max-time 10 --unix-socket "${API_SOCK}" "http://localhost/v1/status" 2>/dev/null)" || STATUS_JSON=""
PRIOR_JSON=""
[[ -r "${STATE_FILE}" ]] && PRIOR_JSON="$(<"${STATE_FILE}")"

# Pure decision (port of Get-WatchdogDecision): args are the node's
# answer, the previous state, and the two limits. Prints the action, the
# reason and the new state, one per line. JavaScript through osascript,
# because a Mac has no python3 of its own.
if ! DECISION="$(osascript -l JavaScript -e '
function run(args) {
  const load = s => { try { return JSON.parse(s) || {}; } catch (e) { return {}; } };
  const node = load(args[0]), prior = load(args[1]);
  const required = Number(args[2]), cap = Number(args[3]);
  const now = new Date();

  // Any missing/corrupt state degrades to safe defaults.
  const num = v => typeof v === "number" && isFinite(v) ? Math.trunc(v) : null;
  const priorConsecutive = num(prior.consecutive_mismatches) || 0;
  const priorAdmitted = num(prior.prev_admitted);
  // Prune the rolling-24h restart history first (always, every branch).
  // An unparseable entry cannot be proven recent, so it is dropped.
  const history = (Array.isArray(prior.restart_timestamps_utc) ? prior.restart_timestamps_utc : [])
    .filter(t => new Date(String(t)).getTime() > now.getTime() - 24 * 3600 * 1000);

  const emit = (action, consecutive, restarts, admitted, reason) => [action, reason, JSON.stringify({
    consecutive_mismatches: consecutive, restart_timestamps_utc: restarts,
    prev_admitted: admitted, last_checked_utc: now.toISOString() })].join("\n");

  const connected = num(node.connected_peers), admitted = num(node.admitted_peers);
  // UNKNOWN: reset streak, preserve pruned history + admitted baseline.
  if (connected === null || admitted === null)
    return emit("none", 0, history, priorAdmitted, "status unknown (node unreachable or admission fields absent); counter reset, restart history preserved");

  // Mismatch only when connected exceeds admitted AND admitted is not
  // growing (first poll: baseline +inf so a real stuck mismatch counts).
  const baseline = priorAdmitted === null ? Infinity : priorAdmitted;
  const what = "connected (" + connected + ") > admitted (" + admitted + ")";
  if (connected <= admitted)
    return emit("none", 0, history, admitted, "connected (" + connected + ") <= admitted (" + admitted + "); no mismatch, counter reset");
  if (admitted > baseline)
    return emit("none", 0, history, admitted, what + " but admitted rose past prior baseline (" + baseline + ") -- progress, counter reset");

  const consecutive = priorConsecutive + 1;
  if (consecutive < required)
    return emit("none", consecutive, history, admitted, what + "; consecutive mismatch " + consecutive + " of " + required);
  // Cap hit: restarts evidently are not curing it. Keep the counter
  // unchanged (no reset so we keep re-evaluating, no climb so it does not
  // grow unbounded); escalate to the operator.
  if (history.length >= cap)
    return emit("capped", priorConsecutive, history, admitted, what + " for " + consecutive + " consecutive polls, but " + history.length +
      " restart(s) already occurred within the last 24h (max " + cap + "); giving up after repeated restarts -- operator intervention required");
  const restarts = history.concat([now.toISOString()]);
  return emit("restart", 0, restarts, admitted, what + " for " + consecutive + " consecutive polls; restarting the service (restart " +
    restarts.length + " within the last 24h)");
}' -- "${STATUS_JSON}" "${PRIOR_JSON}" "${REQUIRED_CONSECUTIVE}" "${MAX_RESTARTS_24H}" 2>&1)"; then
  # Silence here would mean a watchdog that never acts and never says so.
  log user.err "the watchdog could not check the node: ${DECISION}"
  exit 1
fi

lines=("${(@f)DECISION}")
ACTION="${lines[1]}"
REASON="${lines[2]}"
if ! { print -r -- "${lines[3]}" > "${STATE_FILE}.tmp" && mv -f "${STATE_FILE}.tmp" "${STATE_FILE}"; }; then
  # Without the state the 24h cap would not hold, so do not restart.
  log user.err "the watchdog could not save ${STATE_FILE}; the node was not restarted"
  exit 1
fi

case "${ACTION}" in
  restart)
    if "${RESTART_CMD[@]}" 2>/dev/null; then
      log user.warning "${REASON}"
    else
      log user.err "${REASON} -- restart command failed"
    fi
    ;;
  capped)
    log user.err "${REASON}"
    ;;
  *) ;; # 'none' — nothing beyond the state already persisted.
esac
exit 0
