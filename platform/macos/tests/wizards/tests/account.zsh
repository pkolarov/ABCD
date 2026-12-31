# dds-account

MAC_A=urn:vouchsafe:mac-a.aaa
MAC_B=urn:vouchsafe:mac-b.bbb
fleet() {
  first_mac
  print -r -- '[{"device_urn":"'"${MAC_A}"'","device_id":"a","hostname":"mac-a","os":"macOS","os_version":"15.1","org_unit":"acme","tags":["laptops"],"enrolled_at":1767000000,"is_self":true},
    {"device_urn":"'"${MAC_B}"'","device_id":"b","hostname":"mac-b","os":"macOS","os_version":"15.0","tags":[],"enrolled_at":1767000000},
    {"device_urn":"urn:vouchsafe:pc.ccc","device_id":"c","hostname":"win-c","os":"Windows 11","tags":["desks"]}]' > "${BOX}/devices.json"
}
# policy ID VERSION ENFORCEMENT ACCOUNTS-JSON [SCOPE-JSON]
policy() {
  local scope="${5:-}"
  [[ -n "${scope}" ]] || scope='{"device_tags":["laptops"],"org_units":[],"identity_urns":[]}'
  print -r -- '{"found":true,"platform":"macos","policy_id":"'"$1"'","version":'"$2"',"enforcement":"'"$3"'","document":{"policy_id":"'"$1"'","display_name":"Staff","version":'"$2"',"scope":'"${scope}"',"settings":[{"keep":"me"}],"enforcement":"'"$3"'","_note":"by hand","macos":{"local_accounts":'"$4"',"preferences":[{"domain":"x"}]}}}' > "${BOX}/policies/${1//\//_}"
  print -r -- '{"policies":[{"policy_id":"'"$1"'"}]}' > "${BOX}/device-policies.json"
}
ALICE='{"username":"alice","action":"Create","full_name":"Alice A","shell":"/bin/zsh","admin":true,"hidden":false}'
BOB='{"username":"bob","action":"Create","full_name":"Bob B","shell":"/bin/bash","admin":false,"hidden":false}'
published() { json "${BOX}/published.json" "$1" "$2"; }
nothing_published() { gone "${BOX}/published.json"; }

test_account_create_in_a_new_policy() {
  fleet
  # create, name, policy id, display name, full name, shell, admin, hidden, tags, units, list, macs, enforce, publish
  tool dds-account < <(answers 1 1 jsmith "" "" "Jane Smith" "" "" "" "" "" y 1,2 "" y 3)
  rc_is 0
  published d.policy_id '"accounts/jsmith"'; published d.version 1; published d.enforcement '"Enforce"'
  published d.macos.local_accounts '[{"username":"jsmith","action":"Create","full_name":"Jane Smith","shell":"/bin/zsh","admin":false,"hidden":false}]'
  published d.scope.identity_urns "[\"${MAC_A}\",\"${MAC_B}\"]"
  has "Applies to:   mac-a, mac-b"; has "Published version 1 of accounts/jsmith."
  has "It applies to 2 machines: mac-a, mac-b."
  has "random password that nobody knows"; has "sudo sysadminctl -resetPasswordFor jsmith -newPassword -"
  has "sudo dds-status"
}

test_account_create_in_an_existing_policy_keeps_the_others() {
  fleet; policy accounts/eng 4 Audit "[${ALICE}]"
  tool dds-account < <(answers 1 1 bob accounts/eng "Bob B" /bin/bash n n "" "" y 3)
  published d.version 5; published d.enforcement '"Audit"'
  published 'd.macos.local_accounts.map(a => a.username + ":" + a.action)' '["alice:Create","bob:Create"]'
  published 'd.macos.local_accounts[0]' "${ALICE}"
  published d.macos.preferences '[{"domain":"x"}]'; published d._note '"by hand"'; published d.settings '[{"keep":"me"}]'
  published d.scope.device_tags '["laptops"]'
  has "alice — Create (Alice A, /bin/zsh, administrator)"; has "Accounts after this change:"; has "bob — Create (Bob B, /bin/bash)"; hasnt "random password"
}

test_account_create_twice_is_refused() {
  fleet; policy accounts/alice 1 Enforce "[${ALICE}]"
  tool dds-account < <(answers 1 1 alice "" n 3)
  has "It already has: alice — Create."; has "choose Modify"; nothing_published
}

test_account_same_action_can_change_only_the_target() {
  fleet; policy accounts/alice 1 Enforce "[${ALICE}]"
  tool dds-account < <(answers 1 1 alice "" y n desks y "" n "" y 3)
  has "No Mac has 'desks' yet. Use it anyway?"; has "will DISABLE the accounts"
  published d.macos.local_accounts "[${ALICE}]"; published d.scope.device_tags '["desks"]'
}

# No Mac sees a switched-off policy, so its version must come from the node:
# published again as version 1 it would be ignored everywhere.
test_account_switched_off_policy_gets_the_next_version() {
  fleet; policy accounts/alice 3 Disabled "[${ALICE}]"
  print -r -- '{"policies":[]}' > "${BOX}/device-policies.json"
  tool dds-account < <(answers 1 1 alice "" y y 1 y 3)
  has "'accounts/alice' exists: version 3 (Disabled)"; has "The policy is now: Disabled"
  published d.version 4; published d.enforcement '"Enforce"'; published d.macos.local_accounts "[${ALICE}]"
  has "Published version 4 of accounts/alice."
}

test_account_modify_changes_only_what_was_answered() {
  fleet; policy accounts/eng 2 Enforce "[${ALICE},${BOB}]"
  tool dds-account < <(answers 1 2 alice "" "" "" n "" y "" y 3)
  has "alice is managed by: accounts/eng"; published d.version 3
  published 'd.macos.local_accounts[0]' '{"username":"alice","action":"Create","full_name":"Alice A","shell":"/bin/zsh","admin":false,"hidden":false}'
  published 'd.macos.local_accounts[1]' "${BOB}"
}

test_account_the_check_shows_what_changes() {
  fleet; policy accounts/eng 2 Enforce "[${ALICE},{\"username\":\"carl\",\"action\":\"Modify\",\"admin\":true}]"
  tool dds-account < <(answers 1 2 carl "" "" "" n "" y "" N 3)
  has "carl — Modify (administrator)"; has "carl — Modify (not administrator)"; nothing_published
}

# IDs come from other machines too. An ID with a comma used to add a second
# machine to the target.
test_account_ids_cannot_fake_list_lines() {
  first_mac
  print -r -- '[{"device_urn":"'"${MAC_A}"'","hostname":"mac-a","os":"macOS"},
    {"device_urn":"urn:vouchsafe:evil.6\nurn:vouchsafe:mac-b.bbb\u001fmac-b","hostname":"evil-1","os":"macOS"},
    {"device_urn":"urn:vouchsafe:evil\u202e.6","hostname":"evil-2","os":"macOS"},
    {"device_urn":"urn:vouchsafe:old name.7,urn:vouchsafe:mac-b.bbb","hostname":"old","os":"macOS"}]' > "${BOX}/devices.json"
  print -r -- '{"policies":[{"policy_id":"good/one"},{"policy_id":"evil\npolicy"}]}' > "${BOX}/device-policies.json"
  tool dds-account < <(answers 1 1 jsmith "" "" "Jane Smith" "" "" "" "" "" y 2,1 "" y 3)
  has "NOTE: 2 entries are not shown, because the ID contains characters that DDS does not use."; hasnt "evil"; has "good/one"
  published d.scope.identity_urns "[\"urn:vouchsafe:old name.7,urn:vouchsafe:mac-b.bbb\",\"${MAC_A}\"]"
}

test_account_macs_with_the_same_name_can_be_told_apart() {
  fleet; sed -i '' 's/"hostname":"mac-b"/"hostname":"mac-a"/' "${BOX}/devices.json"
  tool dds-account < <(answers 1 1 jsmith "" "" "Jane Smith" "" "" "" "" "" y 2 "" N 3)
  has "1) mac-a [ID ...-a.aaa]  15.1"; has "2) mac-a [ID ...-b.bbb]  15.0"; has "Applies to:   mac-a [ID ...-b.bbb]"
}

test_account_modify_nothing_publishes_nothing() {
  fleet; policy accounts/eng 2 Enforce "[${ALICE}]"
  tool dds-account < <(answers 1 2 alice "" "" "" "" "" 3)
  has "Nothing to change. Nothing was published."; nothing_published
}

test_account_disable_and_enable_bring_the_account_back() {
  fleet; policy accounts/eng 2 Enforce "[${ALICE},${BOB}]"
  tool dds-account < <(answers 1 4 alice "" y "" y 3)
  published 'd.macos.local_accounts.map(a => a.username + ":" + a.action)' '["alice:Disable","bob:Create"]'
  policy accounts/eng 3 Enforce "$(osascript -l JavaScript -e 'function run(a) { return JSON.stringify(JSON.parse(a[0]).macos.local_accounts); }' -- "$(<"${BOX}/published.json")")"
  tool dds-account < <(answers 1 5 alice "" y "" y 3)
  published 'd.macos.local_accounts.slice(0, 2)' "[${ALICE},{\"username\":\"alice\",\"action\":\"Enable\"}]"
  published 'd.macos.local_accounts[2]' "${BOB}"
}

test_account_delete_warns_first() {
  fleet; policy accounts/eng 2 Enforce "[${ALICE},${BOB}]"
  tool dds-account < <(answers 1 3 alice n 3)
  has "This deletes the account alice on every machine in the scope."; has "To block sign-in only, choose Disable."; nothing_published
  tool dds-account < <(answers 1 3 alice y "" y "" y 3)
  published 'd.macos.local_accounts' "[{\"username\":\"alice\",\"action\":\"Delete\"},${BOB}]"
}

test_account_no_target_needs_the_word_all() {
  fleet
  tool dds-account < <(answers 1 1 jsmith "" "" Jane "" "" "" "" "" n "" 3)
  has "No target chosen: this will apply to ALL 2 Macs in the domain"; has "Stopped. Nothing was published."; nothing_published
  tool dds-account < <(answers 1 1 jsmith "" "" Jane "" "" "" "" "" n ALL "" y 3)
  published d.scope '{"device_tags":[],"org_units":[],"identity_urns":[]}'; has "Applies to:   ALL Macs in the domain"
}

test_account_wrong_mac_number_asks_again() {
  fleet
  tool dds-account < <(answers 1 1 jsmith "" "" Jane "" "" "" "" "" y 9 1,x 2 "" y 3)
  has "There is no Mac 9. Enter numbers from 1 to 2."; has "There is no Mac x."
  published d.scope.identity_urns "[\"${MAC_B}\"]"; has "1 other machines are not Macs"
}

test_account_bad_usernames() {
  fleet
  tool dds-account < <(answers 1 1 root _spotlight "Jane Smith" "" 3)
  has "The root account cannot be managed by DDS."; has "system account"; has "Username must be lower-case letters"; nothing_published
}

test_account_current_policy_unreadable_publishes_nothing() {
  fleet; on dds-policy-current 'print "Error: the node did not answer" >&2; return 1'
  tool dds-account < <(answers 1 1 jsmith "" 3)
  has "Could not read the current policy 'accounts/jsmith' from the node. Nothing was published."; nothing_published
}

test_account_somebody_else_published() {
  fleet; policy accounts/eng 4 Enforce "[${ALICE}]"
  on dds-policy-publish-macos 'print "Error: Version 5 is not newer than the published version 5." >&2; return 1'
  tool dds-account < <(answers 1 1 bob accounts/eng "Bob B" "" n n "" "" y 3)
  rc_is 0; has "Version 5 is not newer"; has "Nothing was published."; has "start again"; hasnt "Published version"
}

test_account_no_means_no() {
  fleet
  tool dds-account < <(answers 1 1 jsmith "" "" Jane "" "" "" "" "" y 1 "" v n 3)
  has '"policy_id": "accounts/jsmith"'; has "Stopped. Nothing was published."; nothing_published
}

test_account_result_without_a_matching_machine() {
  fleet; print '{"version":1,"outcome":"published","matching_devices":0,"matching_hostnames":[],"warnings":["The scope is unusual."]}' > "${BOX}/publish-result"
  tool dds-account < <(answers 1 1 jsmith "" "" Jane "" "" "" laptops "" n "" y 3)
  has "WARNING: no machine matches this target yet"; has "Note: The scope is unusual."
}

test_account_unchanged_is_said() {
  fleet; print '{"version":1,"outcome":"unchanged","matching_devices":1}' > "${BOX}/publish-result"
  tool dds-account < <(answers 1 1 jsmith "" "" Jane "" "" "" laptops "" n "" y 3)
  has "Nothing changed: exactly this policy was already published."; hasnt "Published version"
}

not_a_publisher() { print 'Node URN: urn:vouchsafe:node.aaa\nCan publish: NO' > "${BOX}/publisher-status"; }

test_account_authorize_this_mac() {
  fleet; not_a_publisher
  on dds-fido2-vouch 'print "Node URN: urn:vouchsafe:node.aaa\nCan publish: YES" > "${box}/publisher-status"'
  tool dds-account < <(answers 2 y 3)
  called 'vouch .*--subject-urn urn:vouchsafe:node.aaa --purpose dds:policy-publisher-macos'; has "Done. This Mac may now publish macOS policy."
}

test_account_authorized_by_an_admin_who_counts_only_here() {
  fleet; rm "${ROOT}/bootstrap.env" "${NODE}/domain_key.bin"; not_a_publisher
  on dds-fido2-vouch 'print "Node URN: urn:vouchsafe:node.aaa\nCan publish: YES" > "${box}/publisher-status"'
  tool dds-account < <(answers 2 y y 3)
  has "Only this Mac still follows the admin"; has "but only this Mac follows it."
}

test_account_authorize_fails_and_stops() {
  fleet; not_a_publisher; on dds-fido2-vouch 'print "Error: not authorized" >&2; return 1'
  tool dds-account < <(answers 1 y 3)
  has "This Mac is still not allowed to publish account changes."; hasnt "What should happen?"; hasnt "Done."; nothing_published
}

test_account_authorize_is_checked_not_assumed() {
  # The vouch succeeds, but the node does not accept it.
  fleet; not_a_publisher
  tool dds-account < <(answers 2 y 3)
  has "This Mac is still not allowed to publish account changes."; hasnt "Done."
}

test_account_authorize_without_an_admin_here() {
  fleet; not_a_publisher; print '[]' > "${BOX}/admins.json"
  tool dds-account < <(answers 2 y 3)
  has "No admin is saved on this Mac"; has "sudo dds-fido2 vouch --subject-urn urn:vouchsafe:node.aaa --purpose dds:policy-publisher-macos"
}

test_account_without_the_device_list_ids_can_be_typed() {
  fleet; on dds-platform-devices 'return 1'
  tool dds-account < <(answers 1 1 jsmith "" "" Jane "" "" "" "" "" y "${MAC_A}" "" y 3)
  published d.scope.identity_urns "[\"${MAC_A}\"]"
}
