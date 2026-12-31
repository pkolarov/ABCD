#!/usr/bin/env bash
# dds-user: enroll, approve, promote, demote, offboard.
. "$(dirname "$0")/lib.sh"

approved() { look "[u['vouched'] for u in s['users'] if u['subject_urn'] == '$1'][0]"; }
OTHER_ADMIN="urn:vouchsafe:admin.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
second_admin_identity() { # [NAME]
  state "s['users'].append({'subject_urn': '${OTHER_ADMIN}', 'display_name': '${1:-anna (DDS Administrator)}', 'vouched': False, 'revoked': False})"
}

enroll_and_approve() {
  first_machine
  state 's["admitted"] = 2'
  answers 1 "two words" jdoe "" "John Doe" "" 10
  run dds-user
  exits 0
  says "without spaces"
  says "John Doe's OWN security key"
  says "John Doe is registered, but not approved yet"
  says "Now the ADMIN's security key is needed (peter)"
  says "John Doe is approved."
  # No package has a login with a security key for these systems.
  never_says "can now log in"
  says "The security key does NOT open the"
  says "Linux:  sudo passwd jdoe"
  says "macOS:  sudo sysadminctl -resetPasswordFor jdoe -newPassword -"
  says "Other machines learn this within about a minute."
  is "vouched" "$(look '[u["vouched"] for u in s["users"] if u["display_name"] == "John Doe"]')" "[True]"
}
check "enrolling and approving a person is one run" enroll_and_approve

approve_by_number() {
  first_machine
  answers 2 7 1 10
  run dds-user
  says "1) Jane Smith (jsmith) - waiting for approval"
  never_says ") Bob Brown"
  says "There is no '7' in the list"
  called "dds-fido2 vouch --node-url unix:${DATA}/dds.sock --subject-urn ${JANE} --purpose dds:session"
  says "No other DDS machine is connected right now"
  is "Jane is approved" "$(approved "${JANE}")" True
}
check "approving is picking a number from who waits" approve_by_number

approve_by_id() {
  first_machine
  answers 2 a "${JANE}" 10
  run dds-user
  says "Bob Brown (bob) - approved"
  called "--subject-urn ${JANE} --purpose dds:session"
}
check "everyone can be listed and an ID can still be typed" approve_by_id

approve_fails() {
  first_machine
  state 's["fail"] = ["vouch"]'
  answers 2 1 10
  run dds-user
  exits 0
  says "Jane Smith was NOT approved."
  never_says "is approved."
  is "times the menu was shown" "$(grep -c '=== DDS User' <<<"${OUT}")" 2
}
check "a failed approval is said clearly and the menu stays" approve_fails

enroll_fails() {
  first_machine
  state 's["fail"] = ["new-user"]'
  answers 1 jdoe "John Doe" 10
  run dds-user
  says "John Doe was NOT registered."
  never_called " vouch "
}
check "a failed registration ends there" enroll_fails

enroll_twice() {
  first_machine
  answers 1 jsmith "Jane Smith" n 10
  run dds-user
  says "Already registered: Jane Smith (waiting for approval)"
  never_called new-user
  answers 1 jsmith "Jane Smith" y n 10
  run dds-user
  called "--allow-duplicate"
}
check "registering the same person again is asked first" enroll_twice

no_admin_here() {
  joined_machine
  answers 2 10
  run dds-user
  says "This machine has no admin key yet"
  says "Make THIS machine able to approve things"
  never_called " vouch "
}
check "without an admin on the machine it says so before any touch" no_admin_here

several_admins() {
  first_machine
  store_admin paul urn:vouchsafe:admin.cc
  # paul was made here but nobody approved him.
  answers 2 2 10
  run dds-user
  says "Which admin are you?"
  says "2) paul - cannot approve"
  says "To see how to finish that, choose 8 (Make THIS machine able to approve things)."
  never_called " vouch "
  answers 2 1 1 10
  run dds-user
  called "--purpose dds:session --label peter"
}
check "with several admins the signer is asked and passed on" several_admins

promote_normal_user() {
  first_machine
  answers 3 a 2 n 10
  run dds-user
  says "No new admin is waiting."
  says "is a person's own ID, not an admin made on a machine"
  says "Nothing was changed."
  never_called "--purpose dds:admin"
}
check "promoting a normal user is stopped with the right way" promote_normal_user

promote_admin_identity() {
  first_machine
  second_admin_identity
  answers 3 1 y 10
  run dds-user
  says "1) anna (DDS Administrator) - admin ID ending in bbbbbbbb"
  never_says ") Jane"
  called "--subject-urn ${OTHER_ADMIN} --purpose dds:admin"
  says "Promoted: anna (DDS Administrator) is an admin of this domain now."
}
check "promote lists the admins that wait" promote_admin_identity

# The end of an ID can be forged in a day, so all of it is compared before
# anything is signed, also for an ID that was typed.
promote_needs_the_full_id() {
  local how
  first_machine
  second_admin_identity
  for how in 1 "${OTHER_ADMIN}"; do
    answers 3 "${how}" "" 10
    run dds-user
    says "Full admin ID (compare every character on both machines):
    ${OTHER_ADMIN}"
    says "Are both exactly the same"
    says "Nobody was promoted."
    never_says "Now the ADMIN's security key is needed"
    never_called " vouch "
  done
}
check "nobody is promoted before the full ID was compared" promote_needs_the_full_id

admin_names() {
  local name
  first_machine
  for name in "DDS Administrator" "DDS Administrator (DDS Administrator)" "anna.b (DDS Administrator)"; do
    # A label other than "admin": only the name tells that this is an admin.
    state "s['users'] = [u for u in s['users'] if 'laptop' not in u['subject_urn']] + [{'subject_urn': 'urn:vouchsafe:laptop.77', 'display_name': '${name}', 'vouched': False}]"
    answers 3 "" 2 "" 10
    run dds-user
    says "1) ${name} - admin ID ending in aptop.77"
    never_says "2) ${name}"
  done
}
check "an admin that waits is recognised by the end of the name" admin_names

# The node shows a demoted admin as removed. They can be promoted again.
promote_again() {
  first_machine
  second_admin_identity
  state "s['users'][-1]['revoked'] = True; s['users'].append({'subject_urn': 'urn:vouchsafe:admin.new77777', 'display_name': 'carl (DDS Administrator)', 'vouched': False})"
  answers 3 2 y 10
  run dds-user
  says "1) carl (DDS Administrator) - admin ID ending in new77777"
  says "2) anna (DDS Administrator) - admin ID ending in bbbbbbbb (demoted earlier)"
  says "Promoted: anna (DDS Administrator) is an admin of this domain now."
}
check "a demoted admin can be promoted again" promote_again

renewal() {
  first_machine
  answers 9 10
  run dds-user
  says "This renews YOUR OWN registration as an admin"
  called "renew-admin --node-url unix:${DATA}/dds.sock"
  says "Your registration is now valid until 2027-12-31."
  state "s['fail'] = ['renew-admin']"
  answers 9 10
  run dds-user
  says "The renewal did not go through (see above)."
}
check "an admin renews their own registration" renewal

admin_approved_again() {
  first_machine
  second_admin_identity
  state "s['admin_vouches'] = ['${OTHER_ADMIN}']"
  answers 3 1 y 10
  run dds-user
  says "1) anna (DDS Administrator) - admin ID ending in bbbbbbbb - an admin already: approve again for another year"
  says "anna (DDS Administrator) is an admin already."
  called "--subject-urn ${OTHER_ADMIN} --purpose dds:admin"
  says "Done: anna (DDS Administrator) is approved as an admin again."
  # The same through the list of everyone, and saying no.
  answers 3 a 4 "" 10
  run dds-user
  says "4) anna (DDS Administrator) - admin"
  says "Approve anna (DDS Administrator) as an admin again? [y/N]: Nothing was changed."
  never_says "a person's own ID"
}
check "an admin can be approved again for another year" admin_approved_again

demote() {
  first_machine
  second_admin_identity
  state "s['admin_vouches'] = ['${OTHER_ADMIN}']"
  answers 4 1 10
  run dds-user
  never_says "aaaaaaaa"
  called "revoke-vouch --node-url unix:${DATA}/dds.sock --subject-urn ${OTHER_ADMIN} --purpose dds:admin"
  says "is no longer an admin"
}
check "demote lists only admins that can be demoted" demote

demote_foreign() {
  first_machine
  second_admin_identity
  state "s['admin_vouches'] = ['${OTHER_ADMIN}']; s['foreign'] = ['${OTHER_ADMIN}']"
  answers 4 1 10
  run dds-user
  says "IS STILL AN ADMIN"
  never_says "no longer an admin"
  says "Another admin approved this admin too"
  state "s['other_admin'] = '${ADMIN_A}'"
  run dds-user
  says "Promoted also by the following, who must demote it as well:
  DDS Administrator, admin ID ending in aaaaaaaa"
}
check "a demotion that changed nothing is not a success" demote_foreign

demote_nobody() {
  first_machine
  answers 4 10
  run dds-user
  says "The first admin of a domain cannot be demoted."
}
check "demote with only the first admin explains itself" demote_nobody

offboard() {
  first_machine
  answers 5 1 no 5 1 OFFBOARD 10
  run dds-user
  says "Nothing was changed."
  is "times it was sent" "$(calls | grep -c revoke-vouch)" 1
  called "--subject-urn ${BOB}"
  says "Done. Bob Brown has no approval any more."
  says "their passwords still work"
  says "sudo dds-account"
  is "Bob is approved" "$(approved "${BOB}")" False
}
check "offboarding needs the word and names what is left to do" offboard

offboard_foreign() {
  first_machine
  state "s['foreign'] = ['${BOB}']"
  answers 5 1 OFFBOARD 10
  run dds-user
  says "NOT FINISHED: Bob Brown STILL HAS ACCESS."
  says "That admin has to run Offboard as well"
  never_says "Done."
  # The other admin by name, also when nothing at all was taken back.
  local only
  second_admin_identity
  for only in False True; do
    state "s['other_admin'] = '${OTHER_ADMIN}'; s['only_foreign'] = ${only}"
    run dds-user
    says "NOT FINISHED: Bob Brown STILL HAS ACCESS."
    says "Approved also by the following, who must run Offboard as well:
  anna (DDS Administrator), admin ID ending in bbbbbbbb"
  done
  is "temporary files" "$(find "${NODE}" -name 'dds-user*')" ""
}
check "offboarding with another admin's approval left is unmistakable" offboard_foreign

offboard_fails() {
  first_machine
  state 's["fail"] = ["revoke-vouch"]'
  answers 5 1 OFFBOARD 10
  run dds-user
  says "NOT FINISHED: Bob Brown STILL HAS ACCESS."
}
check "a failed offboarding is unmistakable" offboard_fails

node_stops() {
  first_machine
  state 's["stop_after"] = "revoke-vouch"'
  answers 5 1 OFFBOARD 2 10
  run dds-user
  says "The approvals were removed, but this machine could not check the result."
  says "Look at 6 (List enrolled people): Bob Brown must be shown as Removed."
  # The next choice names the reason, not a wrong one about the first admin.
  says "sudo systemctl start dds-node"
  never_says "no other admin has approved it yet"
}
check "the service stops while people are managed" node_stops

list_down() {
  first_machine
  state 's["fail"] = ["cp enrolled-users"]'
  answers 2 nonsense "${JANE}" 10
  run dds-user
  says "fake failure of cp enrolled-users"
  says "is not a DDS ID"
  called "--subject-urn ${JANE}"
}
check "without the list the ID can be typed" list_down

evil_names() {
  first_machine
  state "s['users'][1]['display_name'] = 'Jane\x1b[2J\n 9) Bob\tx'"
  answers 2 "" 10
  run dds-user
  says "1) Jane [2J 9) Bob x (jsmith) - waiting for approval"
}
check "names cannot fake list lines or control the terminal" evil_names

# IDs come from other machines too. An ID with a line break used to add a
# second line that looked like the honest admin and had the attacker's ID.
FORGED="printer.666\nurn:vouchsafe:printer.666\tDDS Administrator\tDDS Administrator - admin ID ending in bbbbbbbb"
evil_ids() {
  local bad n=0
  first_machine
  second_admin_identity
  for bad in "${FORGED}" 'a\tb.6' 'a\x1b[2J.6' 'a\u2028b.6' 'a\u202eb.6' 'a" --purpose dds:admin.6' 'a\x85b.6'; do
    state "s['users'].append({'subject_urn': 'urn:vouchsafe:' + '${bad}', 'display_name': 'DDS Administrator', 'vouched': False, 'revoked': False})"
    n=$((n + 1))
  done
  # What version 1.8.4 may have registered has to stay usable.
  state "s['users'].append({'subject_urn': 'urn:vouchsafe:old name.77', 'display_name': 'Old Name', 'vouched': False, 'revoked': False})"
  answers 3 "" 2 2 10
  run dds-user
  says "1) anna (DDS Administrator) - admin ID ending in bbbbbbbb"
  never_says "2) DDS Administrator"
  never_says "printer"
  says "NOTE: ${n} entries are not shown, because the ID contains characters that DDS does not use."
  says "2) Old Name (old name) - waiting for approval"
  called "--subject-urn urn:vouchsafe:old name.77 --purpose dds:session"

  # The same for the admins to demote.
  add_people
  second_admin_identity
  state "s['users'].append({'subject_urn': 'urn:vouchsafe:' + '${FORGED}', 'display_name': 'x'}); s['admin_vouches'] = ['${OTHER_ADMIN}', 'urn:vouchsafe:' + '${FORGED}']"
  answers 4 "" 10
  run dds-user
  says "1) anna (DDS Administrator)"
  never_says "2) "$'\n'
  never_says "printer"
  says "NOTE: 1 entry is not shown"
}
check "IDs cannot fake list lines or control the terminal" evil_ids

lists() {
  first_machine
  answers 6 7 10
  run dds-user
  says "Jane Smith  Waiting for approval"
  says "peter  ${ADMIN_A}"
}
check "the lists show people and admins" lists

node_down() {
  first_machine
  state 's["services"] = {}'
  run dds-user
  exits 1
  says "sudo systemctl start dds-node"
}
check "a stopped service is named with the remedy" node_down

# The guide sends people to these words, on macOS and Linux alike.
menu_words() {
  local guide="${PACKAGING}/../../../docs/DDS-Start-Here.md" menu exit_choice name count=0
  first_machine
  for menu in dds-user:10 dds-domain:7 dds-account:3; do
    exit_choice="${menu#*:}" menu="${menu%:*}"
    answers "${exit_choice}"
    run "${menu}"
    while IFS= read -r name; do
      says ") ${name}"
      count=$((count + 1))
    done < <(grep -oE "\`sudo ${menu}\` → \*\*[^*]+\*\*" "${guide}" | sed -E 's/.*\*\*([^*]+)\*\*/\1/' | sort -u)
  done
  [[ ${count} -ge 6 ]] || bad "only ${count} menu names were found in the guide"
  answers 10
  run dds-user
  says "1) Enrol a new person (register their security key)"
  says "6) List enrolled people"
  says "7) List admins saved on this machine"
  answers 7
  run dds-domain
  says "6) Decommission this node (leave the domain; DDS stays installed)"
}
check "the menus use the words of DDS-Start-Here.md" menu_words

finish
