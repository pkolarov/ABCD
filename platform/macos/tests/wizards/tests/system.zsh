# dds-status, dds-verify-replication, dds-uninstall, the helpers and the
# package scripts

# A real socket, because dds-status looks for one. Bound by its short
# name: a socket path is limited to about 100 characters.
open_socket() {
  zmodload zsh/net/socket
  (cd "${ROOT}" && zsocket -l dds.sock && exec /bin/sleep 600) & SOCKET_PID=$!
  local end=$(( SECONDS + PATIENCE ))
  until [[ -S "${ROOT}/dds.sock" ]] || (( SECONDS >= end )); do /bin/sleep 0.05; done
}

test_status_shows_the_node_and_the_policies() {
  first_mac; open_socket
  local now="$(date +%s)"
  print '{"ready":true,"checks":{"store":"ok","peers":"ok"}}' > "${BOX}/http/readyz"
  print -r -- '{"trust_graph_tokens":7,"store_tokens":9,"trusted_roots":1,"connected_peers":3,"admitted_peers":2,"uptime_secs":3720,"admission_expires_at":1800000000,"warnings":["No admin can approve."]}' > "${BOX}/http/v1_status"
  print -r -- '{"policies":{"accounts/eng":{"version":"3","applied_at":'"${now}"',"status":"ok"},"accounts/ops":{"version":"4","applied_at":'"${now}"',"status":"failed","last_error":"user bob: disk full"}}}' > "${ROOT}/state/applied-state.json"
  tool dds-status; close_socket
  rc_is 0; has "node=running"; has "3 connected, 2 admitted  <- 1 connected but NOT admitted"; has "uptime        : 1h02m"
  has "readiness     : READY (store=ok, peers=ok)"; has "membership    : valid until 2027-01-15"; has "WARNING       : No admin can approve."
  has "accounts/eng v3  applied $(date -r "${now}" +%H:%M)"; has "accounts/ops v4  FAILED: user bob: disk full"
}

test_status_shows_every_problem_and_explains_audit() {
  first_mac; open_socket
  local now="$(date +%s)"
  print -r -- '{"policies":{"a":{"version":"1","applied_at":'"${now}"',"status":"ok","last_error":"group x is missing"},"b":{"version":"2","applied_at":'"${now}"',"status":"audit","last_error":"user bob: no home"},"c":{"version":"3","applied_at":'"${now}"',"status":"skipped","last_error":"nothing for a Mac"}},"software":{"zoom":{"version":"6","applied_at":'"${now}"',"status":"failed","last_error":"bad signature"}}}' > "${ROOT}/state/applied-state.json"
  tool dds-status; close_socket
  local at="$(date -r "${now}" +%H:%M)"
  has "a v1  applied ${at}  PROBLEM: group x is missing"; has "b v2  audit ${at}  PROBLEM: user bob: no home"; has "c v3  skipped: nothing for a Mac"
  has "Software on this device:"; has "zoom v6  FAILED: bad signature"; has "audit = only checked."
}

test_status_says_when_the_policy_agent_only_waits() {
  joined_mac; relocate "${PACKAGING}/appsettings.production.json" "${ROOT}/appsettings.json"
  tool dds-status; has "the policy agent is not set up, so no policies are applied"; has "sudo dds-node provision --resume"
  : > "${NODE}/setup.env"; tool dds-status; has "Finish it with: sudo dds-bootstrap-domain"
  print '{"DdsPolicyAgent":{"DeviceUrn":"urn:vouchsafe:m.1","PinnedNodePubkeyB64":"UFVC"}}' > "${ROOT}/appsettings.json"
  tool dds-status; hasnt "is not set up"
}

test_status_not_ready_is_shown() {
  first_mac; open_socket
  print '{"ready":false,"checks":{"store":"ok","peers":"none"}}' > "${BOX}/http/readyz"; print 503 > "${BOX}/http/readyz.code"
  tool dds-status; close_socket
  has "readiness     : NOT READY (store=ok, peers=none)"; has "Policies on this device: none yet"
}

test_status_sees_errors_in_a_coloured_log() {
  first_mac; open_socket
  print 'sync \x1b[3merr_count\x1b[0m\x1b[2m=\x1b[0m4' > "${BOX}/log/dds/dds-node.out"
  tool dds-status; close_socket
  has "WARNING err_count>0"
}

test_a_token_that_arrived_twice_is_no_problem() {
  first_mac; open_socket
  local twice='WARN sync: payload apply errors (first 3) peer=p errors=["trust graph add: duplicate JTI rejected: vouch-1", "trust graph add: duplicate JTI rejected: vouch-2"]'
  print -r -- "INFO sync: applied response peer=p err_count=2
${twice}" > "${BOX}/log/dds/dds-node.out"
  tool dds-status; has "no err_count>0 in recent log"
  tool dds-verify-replication < /dev/null; rc_is 0; has "no err_count>0 in recent log"
  # Anything else is still shown, also next to a duplicate.
  print -r -- "INFO sync: applied response peer=p err_count=1
WARN sync: payload apply errors (first 3) peer=p errors=[\"bad signature\"]
INFO sync: applied response peer=p err_count=2
${twice}" > "${BOX}/log/dds/dds-node.out"
  tool dds-status; has "WARNING err_count>0"
  tool dds-verify-replication < /dev/null; close_socket; rc_is 1; has "PROBLEM: the log shows failed syncs:"
  same "${OUT##*$'\n'}" "Replication: PROBLEM (see above)"
}

test_status_shows_the_device_id() {
  first_mac; open_socket; agent_settings urn:vouchsafe:mac-a.xyz789 UFVC
  tool dds-status; close_socket
  has "device id     : urn:vouchsafe:mac-a.xyz789"
}

test_status_when_the_node_is_down() {
  first_mac
  tool dds-status
  has "CLOSED"; has "sudo launchctl kickstart -k system/com.dds.node"; has "dds-node.err"
  # After a crash the socket is still there, but nobody answers.
  open_socket; : > "${BOX}/node-down"; tool dds-status; close_socket
  has "CLOSED"; hasnt "OPEN"; has "sudo launchctl kickstart -k system/com.dds.node"
  rm "${BOX}/loaded/com.dds.node"; tool dds-status
  has "sudo launchctl bootstrap system ${BOX}/LaunchDaemons/com.dds.node.plist"; hasnt "kickstart"
}

test_status_before_setup() {
  tool dds-status
  has "This Mac is not set up yet."; has "sudo dds-bootstrap-domain"
}

test_status_without_root_says_so() {
  first_mac; chmod 000 "${ROOT}"
  TEST_EUID=501; export TEST_EUID
  tool dds-status; chmod 755 "${ROOT}"
  has "Run: sudo dds-status"; hasnt "CLOSED"
}

test_status_mentions_an_interrupted_setup() {
  joined_mac; : > "${ROOT}/dds.toml.before-approver"
  tool dds-status
  has "Repair it with: sudo dds-user"
}

test_status_json_is_json() {
  first_mac
  tool dds-status --json
  print -r -- "${OUT}" > "${BOX}/out.json"
  json "${BOX}/out.json" '[d.services["dds-node"], d.services["dds-watchdog"], d.api_socket_present, d.status.connected_peers, d.readyz]' '["running","not loaded",false,2,null]'
}

# ---- dds-verify-replication ------------------------------------------

test_verify_healthy() {
  first_mac
  tool dds-verify-replication
  rc_is 0; has "2 connected, 2 admitted"; hasnt PROBLEM
  same "${OUT##*$'\n'}" "Replication: OK (2 other machine(s) connected)"
  print '{"trusted_roots":1,"connected_peers":0,"admitted_peers":0}' > "${BOX}/http/v1_status"
  tool dds-verify-replication
  rc_is 0; has "Replication: OK, but no other machine is connected right now."
}

test_verify_finds_problems() {
  first_mac; print '{"trusted_roots":0,"connected_peers":3,"admitted_peers":1}' > "${BOX}/http/v1_status"
  tool dds-verify-replication
  rc_is 1; has "this Mac trusts no admin"; has "2 connected machine(s) are not admitted"
  same "${OUT##*$'\n'}" "Replication: PROBLEM (see above)"
}

test_verify_confirmed() {
  first_mac; print '{"urn":"urn:vouchsafe:t.1","jti":"J1"}' > "${BOX}/http/v1_enroll_device"
  print '{"confirmed_jtis":["J1"],"results":[]}' > "${BOX}/http/v1_replication_confirm"
  tool dds-verify-replication --enroll-test
  rc_is 0; has "CONFIRMED: another machine has received it"; has "it has no access to anything"
}

test_verify_not_confirmed_fails() {
  first_mac; print '{"urn":"urn:vouchsafe:t.1","jti":"J1"}' > "${BOX}/http/v1_enroll_device"
  print '{"confirmed_jtis":[],"results":[{"error":"epoch key missing"}]}' > "${BOX}/http/v1_replication_confirm"
  tool dds-verify-replication --enroll-test
  rc_is 1; has "NOT CONFIRMED"; has "epoch key missing"; hasnt "[OK]
  repltest"
}

test_verify_alone_cannot_confirm() {
  first_mac; print '{"trusted_roots":1,"connected_peers":1,"admitted_peers":0}' > "${BOX}/http/v1_status"
  tool dds-verify-replication --enroll-test
  rc_is 1; has "NOT CHECKED"; same "${OUT##*$'\n'}" "Replication: PROBLEM (see above)"; gone "${BOX}/http/none"; same "$(<"${BOX}/posts")" ""
}

# ---- dds-uninstall ----------------------------------------------------

sealed() { print -r -- "$1	secret" > "${BOX}/keychain"; }

test_uninstall_asks_for_the_domain_name_where_the_key_is() {
  first_mac; sealed old-hostname
  tool dds-uninstall < <(answers WIPE)
  rc_is 0; has "THE KEY OF THE DOMAIN 'acme.corp' IS ON THIS MAC"; has "Stopped. Nothing was changed."; exists "${NODE}/domain_key.bin"; not_called bootout
  tool dds-uninstall < <(answers acme.corp)
  rc_is 0; has "DDS is removed from this Mac."; has "still admitted in the domain 'acme.corp'"
  gone "${ROOT}"; gone "${BIN}/dds"; gone "${BIN}/dds-uninstall"; gone "${LIB}"; same "$(<"${BOX}/keychain")" ""
}

# The menu entry and the page before the question say that DDS itself goes.
test_decommission_says_first_that_it_uninstalls() {
  joined_mac
  tool dds-domain < <(answers 6 "" 7)
  has "6) Decommission this node (leave the domain and uninstall DDS)"
  has "This takes this Mac out of its DDS domain and uninstalls DDS:"; has "from the System Keychain, and the logs"
  has "DDS has to be installed again first."; has "Stopped. Nothing was changed."; exists "${BIN}/dds-node"; exists "${NODE}"
  tool dds-uninstall --keep-data < <(answers n)
  hasnt "it deletes"; has "Its data stays in"
}

test_uninstall_on_a_joined_mac() {
  joined_mac
  tool dds-uninstall < <(answers WIPE)
  rc_is 0; hasnt "THE KEY OF THE DOMAIN"; gone "${ROOT}"
}

test_uninstall_keep_data_keeps_what_the_identity_needs() {
  first_mac; sealed dds-node
  tool dds-uninstall --keep-data < <(answers y)
  rc_is 0; has "The data is still in"; exists "${NODE}/domain_key.bin"; gone "${BIN}/dds-node"
  file_has "${BOX}/keychain" secret
}

test_uninstall_reports_what_is_left() {
  joined_mac; on launchctl-bootout 'return 5'
  tool dds-uninstall --force
  rc_is 1; has "DDS was not removed completely:"; has "com.dds.node is still loaded"; hasnt "DDS is removed from this Mac."
}

# ---- The keychain helpers ---------------------------------------------

linux_seal_and_unseal_do_not_depend_on_the_name_of_the_mac() {
  local seal="${BOX}/usr/local/sbin/dds-keychain-seal" unseal="${BOX}/usr/local/sbin/dds-keychain-unseal" pass
  pass="$(script "${seal}")"; [[ -n "${pass}" ]] || fail "no passphrase"
  same "$(<"${BOX}/keychain")" "dds-node	${pass}"
  on hostname 'print renamed'
  same "$(script "${unseal}")" "${pass}"
}

linux_unseal_finds_the_item_of_an_older_version() {
  local unseal="${BOX}/usr/local/sbin/dds-keychain-unseal"
  sealed testmac; same "$(script "${unseal}")" secret
  sealed name-before-the-rename; same "$(script "${unseal}")" secret
}

linux_seal_never_replaces_an_existing_item() {
  sealed name-before-the-rename
  RC=0; OUT="$(script "${BOX}/usr/local/sbin/dds-keychain-seal" 2>&1)" || RC=$?
  rc_is 1; has "Nothing was changed"; same "$(<"${BOX}/keychain")" "name-before-the-rename	secret"
}

linux_wrapper_says_what_is_missing() {
  node_config ""; on dds-node 'print "started with [${DDS_NODE_PASSPHRASE:-}] $*"'
  local wrapper="${BOX}/usr/local/sbin/dds-launchd-wrapper"
  OUT="$(script "${wrapper}" 2>&1)"; has "started with [] run ${ROOT}/dds.toml"; hasnt "was not found"
  : > "${NODE}/p2p_key.bin.encrypted-marker"
  OUT="$(script "${wrapper}" 2>&1)"; has "The node key is encrypted but its passphrase was not found in the System Keychain"
  sealed dds-node
  OUT="$(script "${wrapper}" 2>&1)"; has "started with [secret]"; hasnt "was not found"
}

# ---- The watchdog -----------------------------------------------------

watchdog() { script "${BOX}/usr/local/sbin/dds-watchdog"; }
stuck() { print '{"connected_peers":2,"admitted_peers":1}' > "${BOX}/http/v1_status"; }
restarts() { grep -c kickstart "${BOX}/calls"; }

test_watchdog_restarts_after_three_polls_and_stops_after_three_restarts() {
  local i
  first_mac; stuck
  watchdog; watchdog; same "$(restarts)" 0
  watchdog; same "$(restarts)" 1; called 'logger .*user.warning .*restart 1 within'
  json "${ROOT}/watchdog-state.json" '[d.consecutive_mismatches, d.restart_timestamps_utc.length, d.prev_admitted]' '[0,1,1]'
  for i in 1 2 3 4 5 6 7 8 9; do watchdog; done
  same "$(restarts)" 3; called 'logger .*user.err .*operator intervention required'
}

test_watchdog_healthy_or_unknown_resets_the_count() {
  first_mac; stuck; watchdog; watchdog
  : > "${BOX}/node-down"; watchdog; rm "${BOX}/node-down"
  watchdog; watchdog; same "$(restarts)" 0
  # More machines admitted than before: it is getting better by itself.
  print '{"connected_peers":5,"admitted_peers":3}' > "${BOX}/http/v1_status"
  watchdog; same "$(restarts)" 0
}

test_watchdog_reads_the_state_of_the_older_version() {
  first_mac; stuck
  local recent="$(date -u -v-1H '+%Y-%m-%dT%H:%M:%S.123456+00:00')" old="$(date -u -v-30H '+%Y-%m-%dT%H:%M:%S.123456+00:00')"
  print -r -- '{"consecutive_mismatches":2,"restart_timestamps_utc":["'"${old}"'","'"${recent}"'","rubbish"],"prev_admitted":1}' > "${ROOT}/watchdog-state.json"
  watchdog; same "$(restarts)" 1; json "${ROOT}/watchdog-state.json" 'd.restart_timestamps_utc.length' 2
}

test_watchdog_failure_is_logged() {
  first_mac; stuck; print '#!/bin/sh\necho broken >&2\nexit 1' > "${BOX}/stubs/osascript"; chmod 755 "${BOX}/stubs/osascript"
  watchdog && fail "exit code 0"
  called 'logger .*user.err .*could not check the node'
}

# ---- The start of the services ----------------------------------------

agent_settings() { print -r -- '{ "DdsPolicyAgent": { "DeviceUrn": "'"$1"'", "PinnedNodePubkeyB64": "'"$2"'", "NodeBaseUrl": "'"${3:-unix:${ROOT}/dds.sock}"'" } }' > "${ROOT}/appsettings.json"; }

test_agent_waits_with_one_line_until_the_mac_is_set_up() {
  stub_tools DdsPolicyAgent.MacOS; mv "${BIN}/DdsPolicyAgent.MacOS" "${LIB}/"; on DdsPolicyAgent.MacOS 'print "agent runs"'
  relocate "${PACKAGING}/appsettings.production.json" "${ROOT}/appsettings.json"
  # The settings come in two steps, as when joining: first the key.
  on sleep 'print x >> "${box}/slept"; case "$(grep -c x "${box}/slept")" in
    5) print '"'"'{"DdsPolicyAgent":{"PinnedNodePubkeyB64":"UFVC","DeviceUrn":""}}'"'"' > "${root}/appsettings.json" ;;
    9) print '"'"'{"DdsPolicyAgent":{"PinnedNodePubkeyB64":"UFVC","DeviceUrn":"urn:vouchsafe:m.1"}}'"'"' > "${root}/appsettings.json" ;; esac'
  OUT="$(script "${BOX}/usr/local/sbin/dds-policyagent-wrapper" 2>&1)"
  same "$(wc -l <<< "${OUT}" | tr -d ' ')" 2; same "$(grep -c x "${BOX}/slept")" 9
  has "The policy agent waits, no policies are applied."; has "sudo dds-node provision <path to provision.dds>"; has "agent runs"
  called '^DdsPolicyAgent.MacOS --contentRoot'
}

test_agent_says_how_to_finish_a_half_done_setup() {
  joined_mac; agent_settings urn:vouchsafe:m.1 ""; on sleep 'kill $PPID'
  OUT="$(script "${BOX}/usr/local/sbin/dds-policyagent-wrapper" 2>&1)"; has "sudo dds-node provision --resume"
  : > "${NODE}/setup.env"
  OUT="$(script "${BOX}/usr/local/sbin/dds-policyagent-wrapper" 2>&1)"; has "sudo dds-bootstrap-domain"; hasnt "--resume"
}

linux_static_agent_service_uses_the_wrapper() {
  grep -q '<string>/usr/local/sbin/dds-policyagent-wrapper</string>' "${PACKAGING}/com.dds.policyagent.plist" || fail "the plist starts the agent directly"
  # The wrapper looks for the same two settings as the agent itself.
  local name
  for name in DeviceUrn PinnedNodePubkeyB64; do
    grep -q "config.${name})" "${PACKAGING:h}/DdsPolicyAgent/Config/StartupCheck.cs" || fail "the agent does not need ${name} any more"
    grep -q "has_setting ${name} " "${PACKAGING}/helpers/dds-policyagent-wrapper.sh" || fail "the wrapper does not look for ${name}"
  done
}

test_node_waits_with_one_line_until_there_is_a_configuration() {
  cp "${PACKAGING}/dds.toml.template" "${ROOT}/dds.toml"; on dds-node-run 'print "node runs"'
  on sleep 'print x >> "${box}/slept"; [[ "$(grep -c x "${box}/slept")" -lt 4 ]] || print "id = \"dds-dom:TEST\"" > "${root}/dds.toml"'
  OUT="$(script "${BOX}/usr/local/sbin/dds-launchd-wrapper" 2>&1)"
  same "$(wc -l <<< "${OUT}" | tr -d ' ')" 2; has "The node waits: this Mac belongs to no domain yet."; has "node runs"
}

test_node_start_does_not_mix_up_the_domain_key_and_the_node_key() {
  first_mac; : > "${NODE}/domain_key.bin.encrypted-marker"; on dds-node-run 'print "node runs"'
  OUT="$(script "${BOX}/usr/local/sbin/dds-launchd-wrapper" 2>&1)"; same "${OUT}" "node runs"
  : > "${NODE}/p2p_key.bin.encrypted-marker"
  OUT="$(script "${BOX}/usr/local/sbin/dds-launchd-wrapper" 2>&1)"; has "its passphrase was not found in the System Keychain"
}

# ---- The package ------------------------------------------------------

test_package_upgrade_starts_the_services_again() {
  joined_mac; agent_settings urn:vouchsafe:m.1 UFVC
  : > "${BOX}/loaded/com.dds.policyagent"; : > "${BOX}/loaded/com.dds.watchdog"
  script "${BOX}/preinstall"; gone "${BOX}/loaded/com.dds.node"; gone "${BOX}/loaded/com.dds.watchdog"
  OUT="$(script "${BOX}/postinstall" 2>&1)"
  exists "${BOX}/loaded/com.dds.node"; exists "${BOX}/loaded/com.dds.policyagent"; exists "${BOX}/loaded/com.dds.watchdog"
  has "DDS was upgraded to 1.8.5 and restarted."; hasnt "sudo dds-bootstrap-domain"; hasnt "No policies"; not_called 'stamp-agent-pubkey'
}

test_package_upgrade_repairs_the_agent_settings_of_an_early_version() {
  joined_mac; agent_settings urn:vouchsafe:m.1 "" http://127.0.0.1:5551; print key > "${NODE}/node_key.bin"
  print -r -- "api_addr = \"unix:${ROOT}/dds.sock\"" >> "${ROOT}/dds.toml"
  print 'dds-node	geheim' > "${BOX}/keychain"
  on dds-node-stamp-agent-pubkey '[[ "${DDS_NODE_PASSPHRASE:-}" == geheim ]] || return 1; sed -i "" "s/B64\": \"/&UFVC/" "${root}/appsettings.json"'
  OUT="$(script "${BOX}/postinstall" 2>&1)"
  json "${ROOT}/appsettings.json" '[d.DdsPolicyAgent.DeviceUrn, d.DdsPolicyAgent.PinnedNodePubkeyB64, d.DdsPolicyAgent.NodeBaseUrl.slice(-9), d.DdsPolicyAgent.NodeBaseUrl.slice(0, 6)]' '["urn:vouchsafe:m.1","UFVC","/dds.sock","unix:/"]'
  exists "${BOX}/loaded/com.dds.policyagent"; hasnt "No policies"; not_called geheim
}

test_package_upgrade_says_when_the_agent_cannot_start() {
  joined_mac; agent_settings urn:vouchsafe:m.1 "" http://127.0.0.1:5551
  OUT="$(script "${BOX}/postinstall" 2>&1)"
  # No node key: a new identity must not be made. The node listens on
  # TCP here, so the address stays.
  not_called 'stamp-agent-pubkey'; file_has "${ROOT}/appsettings.json" "http://127.0.0.1:5551"
  exists "${BOX}/loaded/com.dds.node"; gone "${BOX}/loaded/com.dds.policyagent"
  has "No policies are applied on this Mac"; has "sudo dds-node provision --resume"
}

test_package_upgrade_shortens_a_huge_agent_log() {
  joined_mac
  mkfile -n 101m "${BOX}/log/dds-policyagent.err"; print "last line" >> "${BOX}/log/dds-policyagent.err"
  script "${BOX}/postinstall" > /dev/null 2>&1
  same "$(stat -f %z "${BOX}/log/dds-policyagent.err")" 1000000; same "$(tail -n 1 "${BOX}/log/dds-policyagent.err" | tr -d '\0')" "last line"
  gone "${BOX}/log/dds-policyagent.err.short"
}

test_package_upgrade_respects_a_service_that_was_switched_off() {
  joined_mac; print '	"com.dds.node" => disabled\n	"com.dds.watchdog" => enabled' > "${BOX}/print-disabled"
  script "${BOX}/preinstall"; OUT="$(script "${BOX}/postinstall" 2>&1)"
  gone "${BOX}/loaded/com.dds.node"; exists "${BOX}/loaded/com.dds.watchdog"; gone "${BOX}/loaded/com.dds.policyagent"
}

test_package_upgrade_says_when_a_service_does_not_start() {
  joined_mac; script "${BOX}/preinstall"; on launchctl-bootstrap 'return 5'
  RC=0; OUT="$(script "${BOX}/postinstall" 2>&1)" || RC=$?
  rc_is 0; has "did not start again: com.dds.node, com.dds.watchdog."; hasnt "and restarted"
}

test_package_first_install_starts_nothing() {
  cp "${PACKAGING}/dds.toml.template" "${ROOT}/"; cp "${PACKAGING}/appsettings.production.json" "${LIB}/appsettings.json"
  OUT="$(script "${BOX}/postinstall" 2>&1)"
  has "sudo dds-bootstrap-domain"; has "sudo dds-node provision"; not_called 'launchctl'; exists "${ROOT}/dds.toml"; exists "${ROOT}/appsettings.json"
}

test_package_verify_finds_the_wrong_architecture() {
  mkdir -p "${BOX}/pkg/bin"; cp /bin/ls "${BOX}/pkg/bin/both"; print '#!/bin/sh' > "${BOX}/pkg/bin/script"
  local verify="${PACKAGING}/verify-pkg-arch.sh"
  OUT="$("${verify}" "${BOX}/pkg" x86_64 2>&1)" || fail "a universal program was refused"
  has "All 1 programs"
  lipo /bin/ls -thin arm64e -output "${BOX}/pkg/bin/one" 2>/dev/null
  RC=0; OUT="$("${verify}" "${BOX}/pkg" x86_64 2>&1)" || RC=$?
  rc_is 1; has "BAD  bin/one"; has "1 of 2 programs do not run on x86_64 Macs."
  rm "${BOX}"/pkg/bin/{one,both}
  RC=0; OUT="$("${verify}" "${BOX}/pkg" arm64 2>&1)" || RC=$?
  rc_is 1; has "no programs found"
}

test_package_builds_for_the_architecture_it_is_named_after() {
  local arch target
  for arch target in arm64 aarch64-apple-darwin x86_64 x86_64-apple-darwin; do
    OUT="$(make -n -C "${PACKAGING}" pkg ARCH="${arch}" 2>&1)" || fail "make failed"
    has "--target ${target}"; has "target/${target}/release/dds-node"; has "hostArchitectures=\"${arch}\""; hasnt "target/release/"
    has "usr/local/lib/dds/dds-common.sh"; has "osx-${${arch/x86_64/x64}}"
    [[ "${arch}" == arm64 ]] || hasnt arm64
  done
  RC=0; OUT="$(make -n -C "${PACKAGING}" pkg ARCH=ARM64 2>&1)" || RC=$?
  [[ "${RC}" != 0 ]] || fail "an unknown architecture was accepted"; has "ARCH must be arm64 or x86_64"
}

# ---- What must stay true for all scripts ------------------------------

shell_files() { print -rl -- "${PACKAGING}"/*.sh "${PACKAGING}"/helpers/*.sh "${PACKAGING}"/scripts/*; }

linux_static_scripts_are_valid() {
  local f
  for f in ${(f)"$(shell_files)"}; do
    if [[ "$(head -n 1 "${f}")" == *zsh ]]; then /bin/zsh -n "${f}" || fail "${f:t}"; else sh -n "${f}" || fail "${f:t}"; fi
  done
}

linux_static_no_python() {
  local f
  for f in ${(f)"$(shell_files)"}; do
    ! grep -vE '^[[:space:]]*#' "${f}" | grep -q python || fail "${f:t} needs python3, which a clean Mac does not have"
  done
}

linux_static_nothing_in_tmp() {
  local f
  for f in ${(f)"$(shell_files)"}; do
    ! grep -vE '^[[:space:]]*#' "${f}" | grep -q '/tmp/' || fail "${f:t} writes to the shared /tmp as root"
  done
}

linux_static_no_review_numbers_in_what_people_read() {
  local f
  for f in ${(f)"$(shell_files)"}; do
    ! grep -nE '(say|echo|die|err|ask) .*"[^"]*\b(C|H|M|L|SC|F)-[0-9]+\b' "${f}" || fail "${f:t}"
  done
}

linux_static_no_special_zsh_names() {
  # Assigning USERNAME switches the user; status is read-only.
  local f
  for f in "${PACKAGING}"/dds-*.sh; do
    ! grep -nE '(^|[[:space:];])(local[[:space:]]+)?(USERNAME|UID|EUID|GID|status|path|argv)=' "${f}" || fail "${f:t}"
  done
}

linux_static_uninstall_knows_every_program() {
  local name
  for name in $(sed -nE 's#^.*(cp|chmod).*/usr/local/s?bin/([a-z0-9-]+)"$#\2#p' "${PACKAGING}/Makefile"); do
    grep -qE "\b${name}\b" "${PACKAGING}/dds-uninstall.sh" || fail "dds-uninstall leaves ${name} behind"
  done
}
