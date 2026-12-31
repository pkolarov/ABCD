# dds-bootstrap-domain, dds-enroll-admin, dds-admit-node, dds-domain

fresh_mac() {
  node_running; rm -f "${BOX}/loaded/com.dds.node"; : > "${BOX}/node-down"
  cp "${PACKAGING}/dds.toml.template" "${ROOT}/dds.toml"
  relocate "${PACKAGING}/appsettings.production.json" "${ROOT}/appsettings.json"
  print '{"urn":"urn:vouchsafe:testmac.dev1","jti":"j1"}' > "${BOX}/http/v1_enroll_device"
}
setup_finished() {
  exists "${ROOT}/bootstrap.env"; gone "${NODE}/setup.env"; exists "${NODE}/.bootstrap"
  file_has "${ROOT}/dds.toml" 'pq_pubkey = "ccdd"'; file_has "${ROOT}/dds.toml" 'id = "dds-dom:TEST"'
  json "${ROOT}/appsettings.json" '[d.DdsPolicyAgent.DeviceUrn, d.DdsPolicyAgent.PinnedNodePubkeyB64, d.DdsPolicyAgent.PollIntervalSeconds]' '["urn:vouchsafe:testmac.dev1","UFVC",60]'
  exists "${BOX}/loaded/com.dds.node"; exists "${BOX}/loaded/com.dds.policyagent"; exists "${BOX}/loaded/com.dds.watchdog"
}

test_bootstrap_with_a_security_key() {
  fresh_mac
  tool dds-bootstrap-domain < <(answers acme.corp acme y "")
  rc_is 0; setup_finished
  called 'init-domain --name acme.corp .*--fido2'; called 'admit .*--peer-id 12D3KooWTestPeer .*--kem-pubkey 0a0b'
  json "${BOX}/posts" '[d.device_id, d.hostname, d.org_unit, d.tags]' '["DDS-MACOS-TESTMAC","testmac.local","acme",["bootstrap-node"]]'
  has "Domain 'acme.corp' is running on this Mac"; has "Back up these two files now"; has "sudo dds-enroll-admin"
  has "if that security key is lost, the domain cannot be managed any more."; has "There is no spare key."
  has "The backup is useless without the security key"; hasnt "without the domain passphrase"
  has "    ${NODE}/domain_key.bin"; has "    ${NODE}/domain.toml"
  # The join file needs the first admin in it, so it is not made here.
  not_called 'create-provision-bundle'; gone "${ROOT}/provision.dds"
}

test_bootstrap_checks_what_was_typed() {
  fresh_mac
  tool dds-bootstrap-domain < <(answers "" 'acme "corp' acme.corp "a b" acme n "" "              " "elevenchars" "first passphrase" "other passphrase" "right 12 ch\\\\" "right 12 ch\\\\")
  rc_is 0; has "for example acme.corp."; has "for example acme."
  has "The passphrase cannot be empty."; has "The two passphrases are different. Try again."
  same "$(grep -c "The passphrase cannot be empty." <<< "${OUT}")" 2
  same "$(grep -c "The passphrase is too short. Use at least 12 characters." <<< "${OUT}")" 1
  file_has "${NODE}/domain_key.bin" "nonce salt right 12 ch\\"; setup_finished
  hasnt "right 12"; has "The backup is useless without the domain passphrase."; hasnt "useless without the security key"
}

test_bootstrap_domain_step_fails() {
  fresh_mac; on dds-node-init-domain 'print "Error: no security key found" >&2; return 1'
  tool dds-bootstrap-domain < <(answers acme.corp acme y "")
  rc_is 1; has "no security key found"; has "The domain was not created."; hasnt "is running on this Mac"; gone "${ROOT}/bootstrap.env"
}

test_bootstrap_continues_after_the_node_did_not_start() {
  fresh_mac; : > "${BOX}/node-cannot-start"; print 'port 4001 is in use' > "${BOX}/log/dds/dds-node.err"
  tool dds-bootstrap-domain < <(answers acme.corp acme y "")
  rc_is 1; has "port 4001 is in use"; has "Setup stopped at step 5 of 7."; gone "${ROOT}/bootstrap.env"
  rm "${BOX}/node-cannot-start"; : > "${BOX}/calls"
  tool dds-bootstrap-domain < <(answers y)
  rc_is 0; has "Setup of domain 'acme.corp' did not finish. Continue from step 5?"
  not_called 'init-domain'; not_called '^dds-node admit'; setup_finished; file_has "${ROOT}/bootstrap.env" "ORG_HASH=acme"
}

test_bootstrap_continues_after_registration_failed() {
  fresh_mac; mv "${BOX}/http/v1_enroll_device" "${BOX}/answer"
  print '{"error":"x","message":"The store is full."}' > "${BOX}/http/v1_enroll_device"; print 500 > "${BOX}/http/v1_enroll_device.code"
  tool dds-bootstrap-domain < <(answers acme.corp acme y "")
  rc_is 1; has "Error: The store is full."; has "Setup stopped at step 6 of 7."
  rm "${BOX}/http/v1_enroll_device.code"; mv "${BOX}/answer" "${BOX}/http/v1_enroll_device"
  tool dds-bootstrap-domain < <(answers y)
  rc_is 0; has "Continue from step 6?"; setup_finished
}

test_bootstrap_wrong_passphrase_when_continuing() {
  fresh_mac; on dds-node-admit 'print "Error: disk full" >&2; return 1'
  tool dds-bootstrap-domain < <(answers acme.corp acme n "secret secret" "secret secret")
  rc_is 1; has "disk full"; has "Setup stopped at step 3 of 7."
  rm "${BOX}/on/dds-node-admit"
  tool dds-bootstrap-domain < <(answers y wrong "secret secret")
  rc_is 0; has "Continue from step 2?"; has "Wrong domain passphrase."; setup_finished
}

test_bootstrap_starts_again_when_no_key_was_made() {
  fresh_mac; print 'name = "half"' > "${NODE}/domain.toml"
  tool dds-bootstrap-domain < <(answers acme.corp acme y "")
  rc_is 0; has "stopped before the domain key was created. Starting again."; setup_finished
}

# The registration was renewed: setup.env has the ID from before.
test_bootstrap_continues_with_the_id_that_the_mac_has_now() {
  fresh_mac; on launchctl-kickstart '[[ "$*" == *policyagent* ]] && exit 1; : > "${box}/loaded/com.dds.node"; rm -f "${box}/node-down"'
  on launchctl-bootstrap '[[ "$*" == *policyagent* ]] && exit 1; : > "${box}/loaded/com.dds.node"; rm -f "${box}/node-down"'
  tool dds-bootstrap-domain < <(answers acme.corp acme y "")
  rc_is 1; has "Setup stopped at step 7 of 7."; file_has "${NODE}/setup.env" "DEVICE_URN=urn:vouchsafe:testmac.dev1"
  rm "${BOX}/on/launchctl-kickstart" "${BOX}/on/launchctl-bootstrap"; : > "${BOX}/posts"
  print '{"devices":[{"device_urn":"urn:vouchsafe:testmac.dev1","is_self":false},{"device_urn":"urn:vouchsafe:testmac.dev2","is_self":true}]}' > "${BOX}/http/v1_devices"
  tool dds-bootstrap-domain < <(answers y)
  rc_is 0; same "$(<"${BOX}/posts")" ""; file_has "${ROOT}/bootstrap.env" "DEVICE_URN=urn:vouchsafe:testmac.dev2"
  json "${ROOT}/appsettings.json" 'd.DdsPolicyAgent.DeviceUrn' '"urn:vouchsafe:testmac.dev2"'
}

test_bootstrap_twice_does_nothing() {
  first_mac; node_config ""
  tool dds-bootstrap-domain < /dev/null
  rc_is 0; has "This Mac already runs domain 'acme.corp'."; has "Next: sudo dds-enroll-admin"; not_called '^dds-node'
}

test_bootstrap_refuses_on_a_joined_mac() {
  joined_mac; relocate "${PACKAGING}/appsettings.production.json" "${ROOT}/appsettings.json"
  tool dds-bootstrap-domain < <(answers acme.corp acme y "")
  rc_is 1; has "This Mac is already a member of domain 'acme.corp'"; has "Nothing was changed."; exists "${NODE}/admission.cbor"; not_called 'init-domain'
}

test_bootstrap_never_overwrites_a_lone_domain_key() {
  fresh_mac; print secret > "${NODE}/domain_key.bin"
  tool dds-bootstrap-domain < <(answers acme.corp acme y "")
  rc_is 1; has "Do not delete the key"; has "If the very first setup was interrupted"; file_has "${NODE}/domain_key.bin" secret; not_called '^dds-node'
}

test_bootstrap_key_without_description_is_an_existing_domain() {
  first_mac; rm "${NODE}/domain.toml"
  tool dds-bootstrap-domain < /dev/null
  rc_is 1; has "the file that describes the domain is missing: domain.toml."; has "Copy domain.toml from your backup"
  hasnt "already runs domain"; hasnt "very first setup"; not_called '^dds-node'
}

test_bootstrap_ctrl_c_can_be_continued() {
  fresh_mac; on dds-node-gen-node-key "${HANG}"
  tty_start dds-bootstrap-domain
  tty_wait "Domain name"; tty_send $'acme.corp\n'
  tty_wait "Short organization name"; tty_send $'acme\n'
  tty_wait "Protect the domain key"; tty_send $'y\n'
  tty_wait "press Enter"; tty_send $'\n'
  tty_wait "[2/7]"; tty_send $'\x03'; tty_end
  rm "${BOX}/on/dds-node-gen-node-key"
  tool dds-bootstrap-domain < <(answers y)
  rc_is 0; has "Continue from step 2?"; setup_finished
}

# ---- dds-enroll-admin -------------------------------------------------

no_admin_yet() { first_mac; node_config ""; print '[]' > "${BOX}/admins.json"; print "ORG_HASH=acme" > "${ROOT}/bootstrap.env"; }
admin_setup_works() {
  on dds-fido2-admin-setup 'print "bootstrap_admin_urn = \"urn:vouchsafe:admin.first1\"" | cat - "${root}/dds.toml" > "${root}/t"; mv "${root}/t" "${root}/dds.toml"; print "  urn: urn:vouchsafe:admin.first1"'
}

test_enroll_admin() {
  no_admin_yet; admin_setup_works
  tool dds-enroll-admin < <(answers "jane smith" jane "")
  rc_is 0; has "without spaces"; called 'admin-setup .*--label jane$'
  has "jane is now the first admin of the domain"; has "sudo dds-node provision <path to provision.dds>"; has "ab12cd34"; hasnt "provision.dds.new"
  file_has "${ROOT}/provision.dds" "${FIRST}"; file_has "${ROOT}/bootstrap.env" "ADMIN_LABEL=jane"
}

test_enroll_admin_key_fails() {
  no_admin_yet; on dds-fido2-admin-setup 'print "Error: no security key found" >&2; return 1'
  tool dds-enroll-admin < <(answers jane "")
  rc_is 1; has "The admin was not created."; hasnt "is now the first admin"; not_called 'create-provision-bundle'
}

test_enroll_admin_not_recorded_is_a_failure() {
  no_admin_yet
  tool dds-enroll-admin < <(answers jane "")
  rc_is 1; has "the node did not record the new admin"; hasnt "is now the first admin"
}

test_enroll_admin_without_the_join_file_is_not_finished() {
  no_admin_yet; admin_setup_works; print old > "${ROOT}/provision.dds"
  on dds-node-create-provision-bundle 'print "Error: touch timed out" >&2; return 1'
  tool dds-enroll-admin < <(answers jane "")
  rc_is 1; has "The admin was created, but the join file was NOT updated. Do not use provision.dds yet."
  has "sudo dds-enroll-admin --update-bundle"; gone "${ROOT}/provision.dds"; exists "${ROOT}/provision.dds.outdated"
  rm "${BOX}/on/dds-node-create-provision-bundle"
  tool dds-enroll-admin --update-bundle
  rc_is 0; has "The join file is ready."; file_has "${ROOT}/provision.dds" "${FIRST}"
}

test_enroll_admin_with_a_label_from_an_earlier_setup() {
  no_admin_yet; admin_setup_works; saved_admin peter urn:vouchsafe:admin.old
  tool dds-enroll-admin < <(answers peter y "")
  rc_is 0; has "saved on this Mac from an earlier setup"; called 'admin-setup .*--label peter --force'
}

test_enroll_admin_twice() {
  first_mac
  tool dds-enroll-admin < /dev/null
  rc_is 0; has "already has its first admin"; not_called 'admin-setup'
}

test_enroll_admin_on_a_joined_mac() {
  joined_mac
  tool dds-enroll-admin < /dev/null
  rc_is 1; has "Make THIS machine able to approve things"
}

test_enroll_admin_before_bootstrap() {
  tool dds-enroll-admin < /dev/null
  rc_is 1; has "Run first: sudo dds-bootstrap-domain"
}

test_names_with_spaces_do_not_run_as_commands() {
  # Older versions wrote bootstrap.env unquoted, and other tools ran it.
  first_mac
  print "ORG_HASH=acme\nADMIN_LABEL=Jane touch ${BOX}/ran\nX=\$(touch ${BOX}/ran)" > "${ROOT}/bootstrap.env"
  tool dds-enroll-admin --update-bundle
  rc_is 0; gone "${BOX}/ran"; file_has "${ROOT}/provision.dds" "org=acme"
}

# ---- dds-admit-node ---------------------------------------------------

test_admit_from_a_file() {
  first_mac; print '\n  peer_id: 12D3KooWNewNode\n  kem_pubkey_hex: beef' > "${BOX}/join-request.txt"
  tool dds-admit-node < <(answers "${BOX}/join-request.txt" "")
  rc_is 0; called 'admit .*--peer-id 12D3KooWNewNode .*--ttl-days 365 --kem-pubkey beef'
  file_has "${ROOT}/join-WNewNode/dds.toml" "trusted_roots = [\"${FIRST}\"]"
  file_has "${ROOT}/join-WNewNode/dds.toml" 'pq_pubkey = "ccdd"'; exists "${ROOT}/join-WNewNode/domain.toml"
  has "Peer ID:   12D3KooWNewNode"; hasnt "WARNING"
}

test_admit_by_hand_checks_the_input() {
  first_mac
  tool dds-admit-node < <(answers nonsense 12D3KooWNewNode abc abcd ten 30)
  rc_is 0; has "neither a file nor a peer ID"; has "That is not complete."; has "Type a number of days"; called 'ttl-days 30 --kem-pubkey abcd'
}

test_admit_long_key_on_a_terminal() {
  # A terminal line holds 1024 characters; this key has 2432.
  first_mac
  local key="$(printf '0123456789abcdef%.0s' {1..152})"
  tty_start dds-admit-node
  tty_wait "or the peer_id"; tty_send $'12D3KooWNewNode\n'
  tty_wait "printed none"; tty_send "${key}"$'\n'
  tty_wait "Validity in days"; tty_send $'\n'
  tty_wait "Admission Certificate Issued"; called "--kem-pubkey ${key}\$"
}

test_admit_wrong_passphrase() {
  first_mac; print 'nonce salt secret' > "${NODE}/domain_key.bin"
  tool dds-admit-node < <(answers 12D3KooWNewNode "" "" a b c)
  rc_is 1; has "Wrong domain passphrase."; has "Nothing was issued."; hasnt "Certificate Issued"
  tool dds-admit-node < <(answers 12D3KooWNewNode "" "" a secret)
  rc_is 0; has "Admission Certificate Issued"
}

test_admit_without_the_domain_key() {
  joined_mac
  tool dds-admit-node < /dev/null
  rc_is 1; has "The domain key is not on this Mac."
}

# ---- dds-domain -------------------------------------------------------

test_domain_menu_returns() {
  first_mac; stub_tools dds-status dds-admit-node dds-bootstrap-domain
  tool dds-domain < <(answers 1 4 5 8 7)
  rc_is 0; has "[ran dds-bootstrap-domain]"; has "[ran dds-status]"; has "[ran dds-admit-node]"; has "Please enter a number from 1 to 7."
}

test_domain_add_a_machine_makes_a_missing_join_file() {
  first_mac
  tool dds-domain < <(answers 2 2 7)
  called 'create-provision-bundle'; same "$(grep -c create-provision-bundle "${BOX}/calls")" 1
  has "To add another Mac:"; has "ab12cd34"
}

test_domain_add_a_machine_makes_an_old_join_file_again_with_the_address() {
  first_mac; print "bundle from 1.8.4 ${FIRST}" > "${ROOT}/provision.dds"
  tool dds-domain < <(answers 2 2 7)
  has "does not say where this Mac is"; same "$(grep -c create-provision-bundle "${BOX}/calls")" 1
  file_has "${ROOT}/provision.dds" "bootstrap_peers"; has "TCP port 4001 has to be open here"
}

test_domain_add_a_machine_needs_an_admin() {
  first_mac; node_config ""
  tool dds-domain < <(answers 2 7)
  has "The domain has no admin yet."; not_called 'create-provision-bundle'
}

test_domain_join_finds_the_file_on_a_usb_stick() {
  node_running; mkdir -p "${BOX}/Volumes/MY USB"; print bundle > "${BOX}/Volumes/MY USB/provision.dds"
  tool dds-domain < <(answers 3 1 7)
  rc_is 0; has "MY USB/provision.dds"; called '^dds-node provision .*MY.*USB/provision.dds.?$'; has "Check this Mac at any time"
  has "Looking for the other machines connected."; hasnt "bootstrap_peers"
}

test_domain_join_says_when_no_other_machine_is_connected() {
  node_running; sed -i "" 's/"connected_peers":2/"connected_peers":0/' "${BOX}/http/v1_status"; print b > "${BOX}/p.dds"
  tool dds-domain < <(answers 3 "${BOX}/p.dds" 7)
  has "none is connected yet."; has "THIS new machine"; has "TCP port 4001 must be open"
  has "bootstrap_peers = [\"/ip4/192.0.2.10/tcp/4001/p2p/12D3KooW...\"]"; has "sudo launchctl kickstart -k system/com.dds.node"
  same "$(grep -c "^sleep 1" "${BOX}/calls")" 20
}

test_domain_join_with_an_address_from_the_join_file_says_which_machine_to_check() {
  node_running; sed -i "" 's/"connected_peers":2/"connected_peers":0/' "${BOX}/http/v1_status"; print b > "${BOX}/p.dds"
  on dds-node-provision 'print "bootstrap_peers = [\"/ip4/192.0.2.7/tcp/4001/p2p/12D3KooWfirst\"]" >> "${box}/Application Support/DDS/dds.toml"'
  tool dds-domain < <(answers 3 "${BOX}/p.dds" 7)
  has "This machine connects to /ip4/192.0.2.7/tcp/4001/p2p/12D3KooWfirst"; has "must be open in its firewall"
  hasnt "change the line"
}

test_domain_join_failure_is_not_success() {
  on dds-node-provision 'print "Error: Wrong domain passphrase." >&2; return 1'; print b > "${BOX}/p.dds"
  tool dds-domain < <(answers 3 /nowhere.dds "${BOX}/p.dds" 7)
  has "There is no file /nowhere.dds."; has "Joining did not finish."; hasnt "Check this Mac at any time"
}

test_domain_join_finishes_a_half_joined_mac() {
  joined_mac; relocate "${PACKAGING}/appsettings.production.json" "${ROOT}/appsettings.json"; print b > "${BOX}/p.dds"
  tool dds-domain < <(answers 3 "${BOX}/p.dds" 7)
  has "joining did not finish"; called 'provision .* --resume'
}

test_domain_join_finishes_a_mac_without_the_key_of_its_node() {
  joined_mac; agent_settings urn:vouchsafe:m.1 ""; print b > "${BOX}/p.dds"
  tool dds-domain < <(answers 3 "${BOX}/p.dds" 7)
  hasnt "Nothing to do"; called 'provision .* --resume'
  agent_settings urn:vouchsafe:m.1 UFVC
  tool dds-domain < <(answers 3 7); has "already belongs to the domain 'acme.corp'. Nothing to do."
}

test_domain_join_refused_where_the_domain_started() {
  first_mac
  tool dds-domain < <(answers 3 7)
  has "cannot join another one"; not_called 'provision'
}

# ---- Restoring from the backup ----------------------------------------
# The backup of a domain: domain_key.bin and domain.toml, nothing else.

backup() {
  print -r -- 'nonce salt secret secret' > "${BOX}/domain_key.bin"
  print -r -- $'name = "acme.corp"\nid = "dds-dom:TEST"\npubkey = "aabb"\npq_pubkey = "ccdd"' > "${BOX}/domain.toml"
}

test_restore_the_backup_is_no_join_file() {
  backup
  tool dds-domain < <(answers 3 "${BOX}/domain_key.bin" "" 7)
  has "This is the key of a domain (domain_key.bin), not a join file."
  has "sudo install -m 600 domain_key.bin \"${NODE}/\""; has "sudo install -m 600 domain_key.bin domain.toml \"${NODE}/\""
  not_called '^dds-node provision'
  # A join file has the locked domain key in it, too.
  node_running; print 'domain_name acme.corp nonce' > "${BOX}/p.dds"
  tool dds-domain < <(answers 3 "${BOX}/p.dds" 7)
  called '^dds-node provision'
}

# The first machine is lost, a member is left.
test_restore_on_a_member() {
  joined_mac; backup
  tool dds-domain < <(answers 2 7)
  has "If that machine is lost: copy domain_key.bin from the backup to this Mac"
  cp "${BOX}/domain_key.bin" "${NODE}/"
  # Choosing "Bootstrap" there must not start anything over.
  tool dds-bootstrap-domain < /dev/null
  rc_is 0; has "This Mac already runs domain 'acme.corp'."
  tool dds-domain < <(answers 2 "secret secret" 7)
  has "To add another Mac:"; has "ab12cd34"; file_has "${ROOT}/provision.dds" "org=acme bootstrap_admin_urn = \"${FIRST}\""
  tool dds-bootstrap-domain < /dev/null
  rc_is 0; not_called 'init-domain'
}

# A member on which version 1.8.4 put its own admin in the first place.
test_restore_never_names_the_wrong_first_admin() {
  mac_of_184 true; backup; cp "${BOX}/domain_key.bin" "${NODE}/"
  # Written by an earlier try; it does not make this Mac the first one.
  print "BUNDLE_FINGERPRINT=ab12" > "${ROOT}/bootstrap.env"
  tool dds-domain < <(answers 2 7)
  has "Put that right first: sudo dds-user, and choose 8."; gone "${ROOT}/provision.dds"
  tool dds-user < <(answers 8 "" 9)
  has "Done. This Mac follows laptop only as long as another admin approves it."
  tool dds-domain < <(answers 2 "secret secret" 7)
  file_has "${ROOT}/provision.dds" "${FIRST}"; file_hasnt "${ROOT}/provision.dds" "${OLD}"
}

# No machine is left.
test_restore_on_a_new_mac() {
  fresh_mac; backup; cp "${BOX}/domain_key.bin" "${BOX}/domain.toml" "${NODE}/"
  tool dds-bootstrap-domain < <(answers "")
  rc_is 0; has "This Mac has the key of the domain 'acme.corp' from a backup."; has "Nothing was changed."; hasnt "did not finish"
  gone "${NODE}/admission.cbor"
  tool dds-bootstrap-domain < <(answers y acme "secret secret")
  rc_is 0; setup_finished; not_called 'init-domain'
  same "$(<"${NODE}/domain_key.bin")" "$(<"${BOX}/domain_key.bin")"
}
