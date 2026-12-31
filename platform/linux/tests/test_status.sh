#!/usr/bin/env bash
# dds-status, dds-verify-replication and dds-watchdog.
. "$(dirname "$0")/lib.sh"

applied_state() {
  mkdir -p "${DATA}/policy-agent"
  "${PYTHON}" -I - "${DATA}/policy-agent/applied-state.json" <<'PY'
import json, sys, time
# Far enough from the limits of "min/h ago" that a slow test machine does not matter.
now = int(time.time())
json.dump({"policies": {
    "accounts/eng": {"version": "3", "applied_at": now - 12600, "status": "ok"},
    "accounts/ops": {"version": 4, "applied_at": now + 3600, "status": "failed", "last_error": "useradd alice failed: UID 1001 is not unique"},
    "accounts/old": {"version": 1, "applied_at": now - 91800, "status": "audit",
                     "last_error": "Nothing was changed on this device: this policy is in audit mode."},
    "files/motd": {"version": 2, "applied_at": now - 12600, "status": "ok", "last_error": "The file /etc/motd is not text."}}}, open(sys.argv[1], "w"))
PY
}

healthy() {
  first_machine
  api_socket
  applied_state
  state 's["services"]["dds-policy-agent"] = "active"; s["connected"] = 2; s["admitted"] = 1; s["warnings"] = ["The admission of this machine ends in 20 days."]'
  run dds-status
  exits 0
  says "dds-node 9.9.9"
  says "node=active  policy-agent=active"
  says "2 connected, 1 admitted  <- 1 connected but NOT admitted"
  says "readiness     : READY"
  says "accounts/eng v3"
  says "applied 3 h ago"
  says "FAILED just now: useradd alice failed: UID 1001 is not unique"
  says "applied 3 h ago, but not all of it: The file /etc/motd is not text."
  says "audit 25 h ago: Nothing was changed on this device: this policy is in audit mode."
  says "audit = this machine only writes down what it would change."
  never_says "AuditOnly"
  says "WARNING       : The admission of this machine ends in 20 days."
  says "domain.toml, domain_key.bin, admission.cbor, dds.toml"
}
check "status shows services, peers and what was applied" healthy
check "status on OpenRC" healthy openrc

# OpenRC calls a program "started" also while it waits to start it again.
keeps_ending() {
  first_machine
  api_socket
  state 's["services"]["dds-policy-agent"] = "active"'
  mkdir -p "${SANDBOX}/run/openrc/options/dds-node" "${SANDBOX}/run/openrc/options/dds-policy-agent"
  echo $$ >"${SANDBOX}/run/openrc/options/dds-node/child_pid"
  bash -c 'exit 78' &
  echo $! >"${SANDBOX}/run/openrc/options/dds-policy-agent/child_pid"
  wait $!
  run dds-status
  says "node=active  policy-agent=restarting"
  says "the policy agent is not running, so policies are not applied"
}
check "OpenRC: a program that keeps ending is not shown as running" keeps_ending openrc

not_ready() {
  first_machine
  api_socket
  state 's["ready"] = False'
  run dds-status
  says "NOT READY (store=ok, peers=no peers observed since startup)"
  says "TCP port 4001 is open"
  run dds-status --json
  is "json" "$("${PYTHON}" -I -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["readyz"]["ready"], d["services"]["dds-node"], d["status"]["trusted_roots"], d["policies"])' "${OUT}")" "False active 1 {}"
}
check "a node that is not ready is reported as such" not_ready

agent_down() {
  first_machine
  api_socket
  run dds-status
  says "the policy agent is not running, so policies are not applied"
  says "journalctl -u dds-policy-agent"
}
check "a stopped policy agent is pointed out" agent_down

# The example settings of 1.8.4: every policy is only watched.
audit_only() {
  local agent="$1" value
  first_machine
  api_socket
  state "s['services']['dds-policy-agent'] = '${agent}'"
  for value in true '"True"' 'null'; do
    agent_config "${value}"
    run dds-status
    says 'this machine changes NOTHING, whatever a policy says'
    says "is not set to false in ${SANDBOX}/etc/dds/policy-agent.json"
    says '"AuditOnly": false'
    says "$2"
  done
  # What the agent accepts: comments, a comma too much, another case.
  printf '{ // ours\n "ddspolicyagent": {"deviceUrn": "urn:x//1", "pinnedNodePubkeyB64": "UFVC", /* no */ "auditonly": "False", },\n}\n' \
    >"${SANDBOX}/etc/dds/policy-agent.json"
  run dds-status
  never_says "NOTHING"
  never_says "not set up"
}
audit_only_systemd() { audit_only active "sudo systemctl restart dds-policy-agent"; }
audit_only_openrc() { audit_only active "sudo rc-service dds-policy-agent restart"; }
check "a machine that only watches is pointed out" audit_only_systemd
check "a machine that only watches is pointed out on OpenRC" audit_only_openrc openrc

agent_not_set_up() {
  first_machine
  api_socket
  rm "${SANDBOX}/etc/dds/policy-agent.json"
  run dds-status
  says "the policy agent is not set up, so policies are not applied"
  says "Set it up:  sudo dds-bootstrap-domain"
  never_says "journalctl -u dds-policy-agent"
  rm "${NODE}/domain_key.bin"
  run dds-status
  says "Set it up:  sudo dds-node provision --resume"
}
check "a policy agent without settings: status names the command" agent_not_set_up

no_sudo() {
  first_machine
  chmod 000 "${DATA}"
  TEST_EUID=1000
  if [[ ${EUID} -ne 0 ]]; then
    run dds-status
    exits 1
    says "Run: sudo dds-status"
    never_says "restart"
  fi
  run dds-verify-replication
  chmod 700 "${DATA}"
  exits 1
  says "Run: sudo dds-verify-replication"
}
check "without sudo they ask for it" no_sudo

node_down() {
  run dds-status
  says "Set it up:  sudo dds-domain"
  write_toml "trusted_roots = []"
  run dds-status
  says "sudo systemctl start dds-node"
}
check "a stopped node and a machine without a domain are told apart" node_down

replication_ok() {
  first_machine
  state 's["connected"] = 2; s["admitted"] = 2'
  run dds-verify-replication
  exits 0
  says "2 connected, 2 admitted"
  says "Replication: OK (2 other machine(s) connected)"
  state 's["connected"] = 0; s["admitted"] = 0'
  run dds-verify-replication
  exits 0
  says "Replication: OK, but no other machine is connected right now."
}
check "replication: a clear OK, also for a single machine" replication_ok

replication_problem() {
  first_machine
  state 's["connected"] = 2; s["admitted"] = 1'
  run dds-verify-replication
  exits 1
  says "1 machine(s) are connected but not admitted"
  never_says "no admin"
  says "Replication: PROBLEM"
  state 's["admitted"] = 2; s["journal"] = "x err_count=3"'
  run dds-verify-replication
  exits 1
  says "the log shows failed syncs"
  state 's["services"] = {}'
  run dds-verify-replication
  exits 1
  says "sudo systemctl start dds-node"
  write_toml "trusted_roots = []"
  start_node
  run dds-verify-replication
  says "Create the first one: sudo dds-enroll-admin"
  rm "${NODE}/domain_key.bin"
  run dds-verify-replication
  says "join again with a new file from the first machine"
}
check "replication: problems end with PROBLEM and exit code 1" replication_problem

replication_proof() {
  first_machine
  state 's["connected"] = 1; s["admitted"] = 1'
  answers n
  run dds-verify-replication --enroll-test
  says "a registration cannot be taken back"
  is "devices" "$(look 'len(s["devices"])')" 3
  never_says "offboard"
  answers y
  run dds-verify-replication --enroll-test
  exits 0
  says "The test device reached another machine"
  is "devices" "$(look 'len(s["devices"])')" 4
  state 's["confirm"] = "missing"'
  run dds-verify-replication --enroll-test
  exits 1
  says "did not reach another machine"
}
check "replication: the test device is asked for first" replication_proof

watchdog() {
  first_machine
  : >"${SANDBOX}/calls.log"
  state 's["connected"] = 2; s["admitted"] = 1'
  local restart="systemctl restart dds-node.service"
  [[ -e "${SANDBOX}/fakes/rc-service" ]] && restart="rc-service dds-node restart"
  run dds-watchdog
  run dds-watchdog
  never_called "${restart}"
  run dds-watchdog
  is "restarts after 3 polls" "$(calls | grep -c "${restart}")" 1
  called "user.warning"
  # At most 3 restarts in 24 hours, then it calls for help.
  local i
  for ((i = 0; i < 9; i++)); do run dds-watchdog; done
  is "restarts after 12 polls" "$(calls | grep -c "${restart}")" 3
  called "operator intervention required"
}
check "watchdog: restarts after 3 polls, at most 3 times a day" watchdog
check "watchdog on OpenRC" watchdog openrc

watchdog_calm() {
  first_machine
  : >"${SANDBOX}/calls.log"
  state 's["connected"] = 2; s["admitted"] = 1'
  run dds-watchdog
  run dds-watchdog
  state 's["services"] = {}'
  run dds-watchdog
  state 's["services"] = {"dds-node": "active"}'
  run dds-watchdog
  run dds-watchdog
  never_called "restart"
}
check "watchdog: an unreachable node starts the count again" watchdog_calm

twice_is_fine() {
  first_machine
  api_socket
  local twice="INFO sync: applied response peer=p err_count=2
WARN sync: payload apply errors (first 3) peer=p errors=[\\\"trust graph add: duplicate JTI rejected: vouch-1\\\", \\\"trust graph add: duplicate JTI rejected: vouch-2\\\"]"
  local wrong="INFO sync: applied response peer=p err_count=1
WARN sync: payload apply errors (first 3) peer=p errors=[\\\"bad signature\\\"]"
  state "s['admitted'] = s['connected'] = 1; s['journal'] = \"\"\"${twice}\"\"\""
  run dds-verify-replication
  exits 0
  says "no failed syncs"
  run dds-status
  never_says "WARNING err_count"
  # Anything else is still shown, also next to one that came twice.
  state "s['journal'] = \"\"\"${wrong}
${twice}\"\"\""
  run dds-verify-replication
  exits 1
  says "err_count=1"
  never_says "err_count=2"
  run dds-status
  says "err_count=1"
}
check "replication: a token that arrived twice is no failed sync" twice_is_fine

finish
