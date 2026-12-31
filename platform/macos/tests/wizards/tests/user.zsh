# dds-user

JANE="jsmith.aaa111"
crowd() {
  people "${JANE}|Jane Smith|false|false|false" "bob.bbb222|Bob Stone|true|false|false" \
    "eve.ccc333|Eve Old|false|true|false" "admin.first1|DDS Administrator|true|false|true"
}

test_user_refuses_without_root() {
  joined_mac
  TEST_EUID=501; export TEST_EUID
  tool dds-user < <(answers 10)
  rc_is 1; has "sudo dds-user"
}

test_user_on_a_mac_that_is_not_set_up() {
  tool dds-user < <(answers 10)
  rc_is 1; has "This Mac is not set up yet."; has "sudo dds-bootstrap-domain"; has "sudo dds-node provision"
}

test_user_offers_to_start_a_stopped_node() {
  joined_mac; : > "${BOX}/node-down"
  tool dds-user < <(answers y 10)
  rc_is 0; has "The DDS node on this Mac is not running."; has "ready."
}

test_user_shows_why_the_node_does_not_start() {
  joined_mac; : > "${BOX}/node-down"; : > "${BOX}/node-cannot-start"
  print 'old line\n\x1b[31mERROR\x1b[0m bad config' > "${BOX}/log/dds/dds-node.err"
  tool dds-user < <(answers y)
  rc_is 1; has "The node did not start. Last lines of"; has "    ERROR bad config"
}

test_user_menu_returns_after_an_action_and_after_a_wrong_choice() {
  first_mac; crowd
  tool dds-user < <(answers 6 x 7 10)
  rc_is 0; has "Please enter a number from 1 to 10."; has "Admins saved on this Mac:"
  same "$(grep -c '=== DDS User ===' <<< "${OUT}")" 4
}

test_user_end_of_input_does_not_loop() {
  first_mac
  tool dds-user < <(answers 6)
  rc_is 1; has "end of input"
}

test_user_list_shows_names_and_states() {
  first_mac; crowd
  tool dds-user < <(answers 6 10)
  has "Jane Smith (jsmith)"; has "Waiting for approval"; has "Removed"; has "Approved"; has "  DDS Administrator  "
}

test_user_list_cleans_names_from_other_machines() {
  first_mac
  people 'mallory.zz|Good\u001b[2J\nbad|true|false|false'
  tool dds-user < <(answers 6 10)
  has "Good [2J bad (mallory)"
  [[ "${OUT}" != *$'\x1b'* ]] || fail "an escape code reached the terminal"
}

# IDs come from other machines too. Such a row could look like another one,
# so it is not shown at all, and counted.
test_user_ids_cannot_fake_list_lines() {
  local bad n=0 fakes=()
  first_mac
  for bad in 'printer.6\nurn:vouchsafe:admin.77\u001fDDS Administrator\u001fAdmin\u001fadmin-id' 'printer\tb.6' 'printer\u001b[2J.6' \
      'printer\u2028b.6' 'printer\u202eb.6' 'printer\" --purpose dds:admin.6' 'printer\u0085b.6'; do
    fakes+=("${bad}|Printer (DDS Administrator)|false|false|false" "${bad}|Printer|true|false|true")
    n=$(( n + 2 ))
  done
  # What version 1.8.4 may have registered has to stay usable.
  people "${fakes[@]}" "old name.77|Old Name|false|false|false" "admin.new777|anna (DDS Administrator)|false|false|false"
  tool dds-user < <(answers 6 2 2 y 2 m "urn:vouchsafe:old name.77" y 3 "" 4 5 "" 10)
  hasnt "rinter"; [[ "${OUT}" != *$'\x1b'* ]] || fail "an escape code reached the terminal"
  same "$(grep -c "NOTE: ${n} entries are not shown, because the ID contains characters that DDS does not use." <<< "${OUT}")" 6
  has "2) Old Name (old name) — Waiting for approval"
  same "$(grep -c "vouch .*--subject-urn .*urn:vouchsafe:old name.77.* --purpose dds:session" "${BOX}/calls")" 2
}

test_user_enrol_and_approve_at_once() {
  first_mac
  tool dds-user < <(answers 1 jsmith "Jane Smith" y 10)
  rc_is 0
  called '^dds-fido2 new-user .*--label jsmith --display-name .?Jane'
  called '^dds-fido2 vouch .*--subject-urn urn:vouchsafe:jsmith.new123 --purpose dds:session'
  has "Done. Jane Smith (jsmith) is approved. Other machines learn"
  # No package has a login with a security key for these systems.
  hasnt "can now sign in"; has "The security key does NOT open the"
  has "Linux:  sudo passwd jsmith"; has "macOS:  sudo sysadminctl -resetPasswordFor jsmith -newPassword -"
}

test_user_enrol_checks_the_short_name() {
  first_mac
  tool dds-user < <(answers 1 "jane smith" jane "" "Jane Smith" n 10)
  has "without spaces, for example jane-smith"; has "Please enter the person's full name."
  called '^dds-fido2 new-user .*--label jane '
  has "is enrolled, but not approved yet: an admin has to do that."; not_called '^dds-fido2 vouch'
}

test_user_enrol_warns_about_the_same_name() {
  first_mac; crowd
  tool dds-user < <(answers 1 jsmith "Jane Smith" n 10)
  has "Jane Smith (jsmith) is already enrolled (Waiting for approval)."; not_called '^dds-fido2 new-user'
}

test_user_enrol_failure_is_not_success() {
  first_mac; on dds-fido2-new-user 'print "Error: no security key found" >&2; return 1'
  tool dds-user < <(answers 1 jsmith "Jane Smith" 10)
  has "Jane Smith was not enrolled."; hasnt "is enrolled"
}

test_user_approve_from_the_list() {
  first_mac; crowd
  tool dds-user < <(answers 2 7 4 y 10)
  has "There is no number 7 in the list. Enter a number from 1 to 4."
  has "Jane Smith (jsmith) — Waiting for approval"
  called "vouch .*--subject-urn urn:vouchsafe:${JANE} --purpose dds:session"
  has "Done. Jane Smith (jsmith) is approved."
}

test_user_approve_failure_is_not_success() {
  first_mac; crowd; on dds-fido2-vouch 'print "Error: not authorized" >&2; return 1'
  tool dds-user < <(answers 2 4 y 10)
  has "Jane Smith (jsmith) was NOT approved."; hasnt "Done."; hasnt "is approved"
}

test_user_approve_without_an_admin_here() {
  joined_mac; crowd
  tool dds-user < <(answers 2 4 y 10)
  has "No admin is saved on this Mac"; has "Make THIS machine able to approve things"; not_called '^dds-fido2 vouch'
}

test_user_two_admins_here_asks_which_one() {
  first_mac; crowd
  saved_admin peter "${FIRST}" anna urn:vouchsafe:admin.second2
  roots "${FIRST}:false" "urn:vouchsafe:admin.second2:true"; ready_admin urn:vouchsafe:admin.second2
  tool dds-user < <(answers 2 4 y 2 10)
  has "Which admin are you?"; called '^dds-fido2 vouch .*--label anna'
}

# An admin made on this Mac counts here only while another admin approves it.
test_user_an_admin_without_promotion_cannot_approve() {
  joined_mac; crowd; saved_admin laptop urn:vouchsafe:admin.new777; ready_admin urn:vouchsafe:admin.new777
  tool dds-user < <(answers 2 4 y 10)
  has "nothing can be approved with it"; has "'Make THIS machine able to approve things' in: sudo dds-user"; not_called '^dds-fido2 vouch'
  roots "${FIRST}:false" urn:vouchsafe:admin.new777:true
  tool dds-user < <(answers 2 4 y 10)
  called '^dds-fido2 vouch'; has "Done. Jane Smith (jsmith) is approved. Other machines learn"
}

# Version 1.8.4 made it: the node here follows it for ever, the others do not.
test_user_an_admin_of_184_counts_only_here() {
  mac_of_184 false; crowd
  tool dds-user < <(answers 2 4 y "" 10)
  has "Only this Mac still follows the admin laptop. All other machines ignore"; not_called '^dds-fido2 vouch'
  tool dds-user < <(answers 2 4 y y 10)
  called '^dds-fido2 vouch'; has "Done. Jane Smith (jsmith) is approved on this Mac, and only here."; hasnt "Other machines learn"
}

test_user_promote_picks_only_waiting_admins() {
  first_mac
  # A label other than "admin": the name tells that the last one is an admin.
  people "${JANE}|Jane Smith|true|false|false" "admin.first1|DDS Administrator|true|false|true" "admin.new777|DDS Administrator|false|false|false" \
    "laptop.old888|anna (DDS Administrator)|false|false|false"
  tool dds-user < <(answers 3 2 y 10)
  hasnt "Jane Smith"
  has "1) anna (DDS Administrator) — Waiting for approval, admin ID ending in p.old888"
  has "2) DDS Administrator — Waiting for approval, admin ID ending in n.new777"
  called 'vouch .*admin.new777 --purpose dds:admin'; has "is now an admin"
}

# The end of an ID can be forged in a day, so all of it is compared before
# the key is asked for, also for an ID that was typed.
test_user_promote_needs_the_full_id() {
  local how
  first_mac
  people "admin.new777|anna (DDS Administrator)|false|false|false" "${JANE}|Jane Smith|true|false|false"
  for how in 1 "m urn:vouchsafe:admin.new777" "m urn:vouchsafe:admin.unknown9"; do
    tool dds-user < <(answers 3 ${=how} "" 10)
    has "  Full admin ID (compare every character on both machines):"
    has "    urn:vouchsafe:admin."; has "Are both exactly the same, and shall"; has "Nobody was promoted."
    hasnt "YOUR admin security key"
  done
  tool dds-user < <(answers 3 m "urn:vouchsafe:${JANE}" y "" 10)
  has "is enrolled as a user"; has "    urn:vouchsafe:${JANE}"; has "Nobody was promoted."
  not_called '^dds-fido2 vouch'
}

test_user_promote_explains_when_nobody_waits() {
  first_mac; crowd
  tool dds-user < <(answers 3 "" 10)
  has "No new admin is waiting to be promoted."; has "On THEIR machine run: sudo dds-user"; not_called '^dds-fido2 vouch'
}

test_user_promote_warns_about_a_normal_user() {
  first_mac; crowd
  tool dds-user < <(answers 3 "urn:vouchsafe:${JANE}" "" 10)
  has "is enrolled as a user, not as an admin"; not_called '^dds-fido2 vouch'
}

test_user_demote_says_so_when_still_admin() {
  first_mac; people "admin.second2|DDS Administrator|true|false|true"
  tool dds-user < <(answers 4 1 y 10)
  has "NOT finished."; has "is still an admin"; has "Another admin promoted them too."; hasnt "is no longer an admin"
  another_admin_approved dds:admin
  tool dds-user < <(answers 4 2 y 10)
  has "Promoted also by the following, who must demote it as well (sudo dds-user, 4):
  carl (DDS Administrator), admin ID ending in n.third3"
}

# another_admin_approved PURPOSE — what dds-fido2 says then.
another_admin_approved() {
  people "bob.bbb222|Bob Stone|true|false|false" "admin.second2|anna (DDS Administrator)|true|false|true" "admin.third3|carl (DDS Administrator)|true|false|true"
  on dds-fido2-revoke-vouch 'print "Your approvals are taken back, but this person STILL HAS approvals from other admins. Ask them to take them back:\n  '"$1"'  approved by urn:vouchsafe:admin.third3  (target j1)\n  dds:x  approved by urn:vouchsafe:admin.third3  (target j2)"; return ${REVOKE_RC:-0}'
}

# Trying it with the first admin would cost a touch and always fail.
test_user_demote_never_offers_the_first_admin() {
  first_mac; people "admin.first1|DDS Administrator|true|false|true" "admin.second2|DDS Administrator|true|false|true"
  tool dds-user < <(answers 4 1 y 10)
  has "The first admin of a domain cannot be demoted and is not in the list."; hasnt "2) DDS Administrator"
  called 'revoke-vouch .*--subject-urn urn:vouchsafe:admin.second2'
  people "admin.first1|DDS Administrator|true|false|true"
  tool dds-user < <(answers 4 10)
  has "There is nobody in the list for this."
}

test_user_demote() {
  first_mac; people "admin.second2|DDS Administrator|true|false|true"
  on dds-fido2-revoke-vouch 'print "{\"users\":[]}" > "${box}/people.json"'
  tool dds-user < <(answers 4 1 y 10)
  called 'revoke-vouch .*--purpose dds:admin'; has "is no longer an admin."; has "What only this admin approved stops to count"; has "If this admin was set up with DDS 1.8.4 or older"
}

test_user_offboard() {
  first_mac; crowd
  on dds-fido2-revoke-vouch 'sed -i "" "s/\"vouched\":true,\"revoked\":false,\"is_admin\":false/\"vouched\":false,\"revoked\":true,\"is_admin\":false/" "${box}/people.json"'
  tool dds-user < <(answers 5 1 OFFBOARD 10)
  has "Done. Bob Stone (bob) has no approval any more."
  has "their passwords still work"; has "disable them with: sudo dds-account"; hasnt "still follows it"
}

test_user_offboard_not_finished_when_another_admin_approved() {
  first_mac; crowd
  tool dds-user < <(answers 5 1 OFFBOARD 10)
  has "NOT finished. Bob Stone (bob) still has access"; hasnt "has no approval any more"
  # The other admin by name, also when nothing at all was taken back.
  local rc
  another_admin_approved dds:session
  for rc in 0 1; do
    export REVOKE_RC="${rc}"
    tool dds-user < <(answers 5 2 OFFBOARD 10)
    has "NOT finished. Bob Stone (bob) still has access"; hasnt "Done."
    has "Approved also by the following, who must run Offboard as well (sudo dds-user, 5):
  carl (DDS Administrator), admin ID ending in n.third3"
    same "$(grep -c "ID ending in" <<< "${OUT}")" 1
  done
  same "$(print -l "${NODE}"/dds-tool.*(N))" ""
}

test_user_offboard_needs_the_word() {
  first_mac; crowd
  tool dds-user < <(answers 5 1 yes 10)
  has "Stopped. Nothing was changed."; not_called '^dds-fido2 revoke-vouch'
}

test_user_offboard_when_the_command_fails() {
  first_mac; crowd; on dds-fido2-revoke-vouch 'return 1'
  tool dds-user < <(answers 5 1 OFFBOARD 10)
  has "NOT finished. Bob Stone (bob) still has access."; hasnt "Done."
}

test_user_saved_admins_show_their_standing() {
  first_mac
  saved_admin peter "${FIRST}" old urn:vouchsafe:admin.gone9
  tool dds-user < <(answers 7 10)
  has "peter                    can approve"; has "old                      cannot approve: no other admin approves it"
  has "Jane Smith  first admin"
}

# ---- Make THIS machine able to approve things ------------------------

NEW=urn:vouchsafe:admin.new777
# What the node and dds-fido2 do when admin setup succeeds.
setup_works() {
  on dds-fido2-admin-setup '
    grep -q "trusted_roots = \[\]" "${root}/dds.toml" || { print "Error: an admin exists" >&2; exit 1; }
    [[ -e "${node}/.bootstrap" ]] || { print "Error: not opened" >&2; exit 1; }
    sed -i "" "s/trusted_roots = \[\]/trusted_roots = [\"'"${NEW}"'\"]/" "${root}/dds.toml"
    print "bootstrap_admin_urn = \"'"${NEW}"'\"" | cat - "${root}/dds.toml" > "${root}/t"; mv "${root}/t" "${root}/dds.toml"
    rm -f "${node}/.bootstrap"
    mkdir -p "${node}/admin_keys"; : > "${node}/admin_keys/$(printf %s "'"${NEW}"'" | shasum -a 256 | cut -c1-64).key"
    print "[{\"label\":\"$(option --label "$@")\",\"urn\":\"'"${NEW}"'\"}]" > "${box}/admins.json"
    print "  urn: '"${NEW}"'"'
}
# dds.toml is what it was, and nothing of an unfinished setup is left.
BEFORE=""
config_restored() {
  same "$(<"${ROOT}/dds.toml")" "${BEFORE}"
  gone "${ROOT}/dds.toml.before-approver"; gone "${NODE}/.bootstrap"; gone "${BOX}/node-down"
}
ready_mac() { joined_mac; setup_works; BEFORE="$(<"${ROOT}/dds.toml")"; }
knows_new() { people "admin.new777|DDS Administrator|false|false|false"; }

test_approver_happy_path() {
  ready_mac
  tool dds-user < <(answers 8 "" y n 10)
  rc_is 0; has "Step 1 is done: the admin testmac-admin exists on this Mac."
  has "STEP 2 of 2"; hasnt "Promoted."
  # The same words as where it is promoted.
  has "  Full admin ID (compare every character on both machines):
    ${NEW}"
  has "Make this person an admin"
  config_restored
  local p
  for p in dds:session dds:admin dds:policy-publisher-macos; do
    called "^dds-fido2 vouch .*--subject-urn ${NEW} --purpose dds:admin-vouch:${p} --label testmac-admin"
  done
  file_has "${ROOT}/approver.env" "LOCAL_ADMIN=${NEW}"
}

test_approver_promoted_only_when_an_admin_approved() {
  ready_mac
  # The approval arrives while the tool waits.
  on sleep '[[ -e "${root}/approver.env" ]] && print "{\"roots\":[{\"urn\":\"urn:vouchsafe:admin.first1\",\"is_bootstrap\":true},{\"urn\":\"'"${NEW}"'\",\"has_active_admin_vouch\":true}]}" > "${box}/http/v1_admin_roots"; return 0'
  tool dds-user < <(answers 8 mac2-admin y y 10)
  has "Promoted. This Mac can now approve, promote and offboard people."
}

test_approver_again_while_waiting_does_not_start_over() {
  joined_mac; saved_admin mac2-admin "${NEW}"; ready_admin "${NEW}"; knows_new
  tool dds-user < <(answers 8 n 10)
  has "no other admin approves it"; not_called 'admin-setup'; not_called 'kickstart'
}

test_approver_a_forgotten_admin_is_replaced() {
  # Nobody approved it for 30 days: the node does not know it any more.
  ready_mac; saved_admin testmac-admin urn:vouchsafe:admin.gone9; ready_admin urn:vouchsafe:admin.gone9
  tool dds-user < <(answers 8 "" y n 10)
  has "Name for this admin [testmac-admin-2]"; has "Step 1 is done: the admin testmac-admin-2 exists on this Mac."; config_restored
}

test_approver_nothing_to_do_when_ready() {
  joined_mac; saved_admin mac2-admin "${NEW}"; ready_admin "${NEW}"; roots "${FIRST}:true" "${NEW}:true"
  tool dds-user < <(answers 8 10)
  has "This Mac can already approve things, as mac2-admin."
  has "For a second admin use ANOTHER machine of this domain"; not_called 'admin-setup'
}

test_approver_no_is_no() {
  joined_mac
  BEFORE="$(<"${ROOT}/dds.toml")"
  tool dds-user < <(answers 8 "" n 10)
  has "Nothing was changed."; same "$(<"${ROOT}/dds.toml")" "${BEFORE}"; not_called 'kickstart'
}

test_approver_key_step_fails() {
  joined_mac; on dds-fido2-admin-setup 'print "Error: no security key found" >&2; return 1'
  BEFORE="$(<"${ROOT}/dds.toml")"
  tool dds-user < <(answers 8 "" y 10)
  has "Setup did not finish. This Mac trusts the same admins as before."
  config_restored
}

test_approver_success_message_without_an_admin_is_a_failure() {
  # dds-fido2 says yes, but the node recorded nothing.
  joined_mac; BEFORE="$(<"${ROOT}/dds.toml")"
  tool dds-user < <(answers 8 "" y 10)
  has "Setup did not finish."; config_restored
}

test_approver_node_does_not_come_back() {
  joined_mac; : > "${BOX}/node-cannot-start"
  tool dds-user < <(answers 8 "" y 10)
  has "The node did not start"; not_called 'admin-setup'
  file_has "${ROOT}/dds.toml" "\"${FIRST}\""; gone "${ROOT}/dds.toml.before-approver"; gone "${NODE}/.bootstrap"
}

test_approver_ctrl_c_restores_the_admins() {
  joined_mac; on dds-fido2-admin-setup "${HANG}"
  BEFORE="$(<"${ROOT}/dds.toml")"
  tty_start dds-user
  tty_wait "Choice [1-10]"; tty_send $'8\n'
  tty_wait "Name for this admin"; tty_send $'\n'
  tty_wait "Continue?"; tty_send $'y\n'
  tty_wait "STEP 1 of 2"; file_has "${ROOT}/dds.toml" "trusted_roots = []"
  tty_send $'\x03'
  tty_wait "This Mac trusts the same admins as before."; tty_wait "when you are ready."; tty_end
  config_restored
}

# The admin exists, but its rights are not all written down.
test_approver_ctrl_c_at_the_rights_and_on_again() {
  ready_mac; on dds-fido2-vouch "${HANG}"
  tty_start dds-user
  tty_wait "Choice [1-10]"; tty_send $'8\n'
  tty_wait "Name for this admin"; tty_send $'\n'
  tty_wait "Continue?"; tty_send $'y\n'
  tty_wait "Right 1 of 3"; tty_send $'\x03'
  tty_wait "when you are ready."; tty_end
  config_restored; gone "${ROOT}/approver.env"
  # The next run goes on with the same admin.
  rm "${BOX}/on/dds-fido2-vouch"; knows_new
  tool dds-user < <(answers 8 y n 10)
  has "The admin testmac-admin was created here already, but its setup was not finished."
  has "Step 1 is done"; same "$(grep -c admin-setup "${BOX}/calls")" 1; config_restored
  file_has "${ROOT}/approver.env" "LOCAL_ADMIN=${NEW}"
}

test_approver_a_wrong_pin_can_be_tried_again() {
  ready_mac
  on dds-fido2-vouch '[[ -e "${box}/once" ]] && return 0; : > "${box}/once"; print "Error: wrong PIN" >&2; return 1'
  tool dds-user < <(answers 8 "" y y n 10)
  has "That did not work (see above). Try again?"; has "Step 1 is done"; config_restored
}

test_approver_of_184_approved_is_put_right() {
  mac_of_184 true
  : > "${ROOT}/dds.sock"
  tool dds-status
  has "follows the admin that was made on it for ever"
  tool dds-user < <(answers 8 "" 10)
  has "follows laptop for ever"; has "Done. This Mac follows laptop only as long as another admin approves it."
  same "$(grep -c '^dds-fido2 vouch .*dds:admin-vouch:' "${BOX}/calls")" 3
  file_has "${ROOT}/dds.toml" "trusted_roots = [\"${FIRST}\"]"; file_has "${ROOT}/dds.toml" "bootstrap_admin_urn = \"${FIRST}\""
  file_hasnt "${ROOT}/dds.toml" "${OLD}"; file_has "${ROOT}/dds.toml" "[domain]"; gone "${ROOT}/dds.toml.before-approver"
  tool dds-status
  hasnt "for ever"
}

test_approver_of_184_demoted_is_put_right_without_a_key() {
  mac_of_184 false
  tool dds-user < <(answers 8 "" 10)
  has "No other admin approves laptop"; has "Done. This Mac follows the admins of the domain only."; not_called '^dds-fido2 vouch'
  file_has "${ROOT}/dds.toml" "bootstrap_admin_urn = \"${FIRST}\""; file_hasnt "${ROOT}/dds.toml" "${OLD}"
}

test_approver_of_184_never_guesses_the_first_admin() {
  mac_of_184 false; roots "${OLD}:false"; BEFORE="$(<"${ROOT}/dds.toml")"
  tool dds-user < <(answers 8 "" 10)
  has "cannot tell for sure who the first admin of the domain is"; config_restored; not_called 'kickstart'
  # The backup of the old version knows it.
  print "trusted_roots = [\"${FIRST}\"]\nbootstrap_admin_urn = \"${FIRST}\"" > "${ROOT}/dds.toml.bak-20260101-000000"
  tool dds-user < <(answers 8 "" 10)
  has "Done. This Mac follows the admins of the domain only."; file_has "${ROOT}/dds.toml" "bootstrap_admin_urn = \"${FIRST}\""
}

test_approver_the_first_mac_is_not_taken_for_one_of_184() {
  first_mac; rm "${NODE}/domain_key.bin"; : > "${ROOT}/dds.sock"
  tool dds-status
  hasnt "for ever"
}

test_approver_interrupted_by_184_is_repaired() {
  joined_mac; cp "${ROOT}/dds.toml" "${ROOT}/dds.toml.bak-20260101-000000"; BEFORE="$(<"${ROOT}/dds.toml")"
  node_config ""
  tool dds-user < <(answers "" 10)
  has "This Mac trusts its previous admins again."; config_restored
}

test_approver_killed_is_repaired_at_the_next_start() {
  joined_mac; on dds-fido2-admin-setup 'kill -9 $PPID; exit 1'
  BEFORE="$(<"${ROOT}/dds.toml")"
  tool dds-user < <(answers 8 "" y 10)
  exists "${ROOT}/dds.toml.before-approver"; file_has "${ROOT}/dds.toml" "trusted_roots = []"
  tool dds-user < <(answers 10)
  rc_is 0; has "was interrupted"; has "This Mac trusts its previous admins again."
  config_restored
}

test_approver_lists_over_several_lines() {
  joined_mac; setup_works
  node_config $'\n  "'"${FIRST}"$'",\n  "urn:vouchsafe:admin.second2",\n' "${FIRST}"
  BEFORE="$(<"${ROOT}/dds.toml")"
  tool dds-user < <(answers 8 "" y n 10)
  has "Step 1 is done"; config_restored
}

test_approver_name_must_be_free() {
  joined_mac; setup_works; roots "${FIRST}:true"
  print '[{"label":"testmac-admin","urn":"urn:vouchsafe:admin.old"}]' > "${BOX}/admins.json"
  tool dds-user < <(answers 8 testmac-admin "" n 10)
  has "An admin named 'testmac-admin' is already saved"; has "Name for this admin [testmac-admin-2]"
}

test_approver_first_mac_without_admin_goes_to_enroll() {
  first_mac; node_config ""; print '[]' > "${BOX}/admins.json"
  tool dds-user < <(answers 8 10)
  has "Run: sudo dds-enroll-admin"; not_called 'admin-setup'
}

test_user_renews_their_own_registration() {
  first_mac; crowd
  tool dds-user < <(answers 9 10)
  has "This renews YOUR OWN registration as an admin"
  called '^dds-fido2 renew-admin --node-url'
  has "Renewed: your registration is now valid until 2027-12-31."
}

test_user_says_when_the_renewal_did_not_go_through() {
  first_mac; crowd; on dds-fido2-renew-admin 'print "Error: no security key found" >&2; return 1'
  tool dds-user < <(answers 9 10)
  has "no security key found"; has "The renewal did not go through (see above)."
}

# The first admin gives the second one another year.
test_user_approves_an_admin_again() {
  first_mac
  people "admin.first1|DDS Administrator|true|false|true" "admin.second2|anna (DDS Administrator)|true|false|true"
  tool dds-user < <(answers 3 1 y 10)
  has "No new admin is waiting to be promoted."
  has "1) anna (DDS Administrator) — an admin already: approve again for another year, ID ending in .second2"
  hasnt "2) DDS Administrator"
  called 'vouch .*admin.second2 --purpose dds:admin'
  has "Done: anna (DDS Administrator) is approved as an admin again."
}

test_user_approving_an_admin_again_can_be_refused() {
  first_mac
  people "admin.first1|DDS Administrator|true|false|true" "admin.second2|anna (DDS Administrator)|true|false|true"
  tool dds-user < <(answers 3 1 "" 10)
  has "Nothing was changed."
  not_called '^dds-fido2 vouch'
}
