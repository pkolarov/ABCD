#!/usr/bin/env bash
# dds-account: changing one account without touching anybody else.
. "$(dirname "$0")/lib.sh"

ALICE="{'username': 'alice', 'action': 'Create', 'shell': '/bin/zsh', 'groups': ['sudo', 'docker'], 'full_name': 'Alice A', 'claim_subject_urn': '${BOB}'}"
CAROL="{'username': 'carol', 'action': 'Create', 'shell': '/bin/bash'}"
ready() {
  first_machine
  state 's["can_publish"] = True'
}
# publish NAME VERSION ENTRIES [ENFORCEMENT] [TAGS]
publish() {
  state "s.setdefault('policies', {})['$1'] = {'policy_id': '$1', 'display_name': 'My accounts', 'version': $2,
    'scope': {'device_tags': [${5:-'bootstrap-node'}], 'org_units': [], 'identity_urns': []},
    'settings': [], 'enforcement': '${4:-Enforce}', 'linux': {'local_users': [$3], 'sudoers': [{'filename': 'ops'}]}}"
}
version_of() { look "s['policies'].get('$1', {}).get('version')"; }
actions_of() { look "[e['action'] for e in s['policies']['$1']['linux']['local_users'] if e['username'] == '$2']"; }
field_of() { look "s['policies']['$1']['linux']['local_users'][[e['username'] for e in s['policies']['$1']['linux']['local_users']].index('$2')].get('$3')"; }
TEAM="bootstrap-node"
TEAM="'${TEAM}'"

create() {
  ready
  # create, bad names, default policy, one machine, fields, who logs in, for real, publish
  answers 1 1 root 'a b' Dave dave "" 1 9 1 "Dave D" zsh "" "" docker 1 "" y 3
  run dds-account
  exits 0
  says "The account root cannot be managed"
  says "has no capitals"
  says "There is no machine '9' in the list."
  never_says "macOS"
  says "Type a full path, for example /bin/bash."
  says "Account:   dave will be created"
  says "Machines:  1 now (box1)"
  says "Published as version 1."
  says "1 machine will apply it within about two minutes: box1."
  says "on each machine:  sudo passwd dave"
  # The key opens no account here, so nothing may sound like that.
  says "Optional: link 'dave' to a person in DDS."
  says "It does not let the security key in by itself."
  never_says "Who may log in"
  says "sudo dds-status"
  is "actions" "$(actions_of accounts/dave dave)" "['Create']"
  is "shell" "$(field_of accounts/dave dave shell)" /bin/bash
  is "groups" "$(field_of accounts/dave dave groups)" "['docker']"
  is "who logs in" "$(field_of accounts/dave dave claim_subject_urn)" "${BOB}"
  is "machines" "$(look "s['policies']['accounts/dave']['scope']['identity_urns']")" "['urn:vouchsafe:box1.d1']"
}
check "creating an account, with every wrong answer asked again" create

# dds-verify-replication registers test devices with the name of the machine.
test_devices() {
  ready
  state "s['devices'].insert(0, {'device_urn': 'urn:vouchsafe:repltest-1.d9', 'hostname': 'box2', 'os': 'Linux', 'os_version': 'unknown', 'tags': ['replication-test'], 'enrolled_at': 1700000000})"
  answers 1 1 dave "" 1 1,2 "" "" "" "" "" "" y 3
  run dds-account
  exits 0
  never_says "replication-test"
  says "Machines:  2 now (box1, box2)"
  is "machines" "$(look "s['policies']['accounts/dave']['scope']['identity_urns']")" "['urn:vouchsafe:box1.d1', 'urn:vouchsafe:box2.d2']"
  answers 1 1 erin "" 4 ALL "" "" "" "" "" "" y 3
  run dds-account
  says "Machines:  2 now (box1, box2)"
}
check "test devices are neither offered nor counted as machines" test_devices

# The IDs of machines come from the machines.
evil_devices() {
  local forged='urn:vouchsafe:printer.6\nurn:vouchsafe:printer.6\tbox1  Linux' comma='urn:vouchsafe:old,urn:vouchsafe:printer.6'
  ready
  state "s['devices'] = [{'device_urn': '${forged}', 'hostname': 'x', 'os': 'Linux'}, {'device_urn': '${comma}', 'hostname': 'old box', 'os': 'Linux', 'tags': []}] + s['devices']"
  answers 1 1 dave "" 1 1,2 "" "" "" "" "" "" y 3
  run dds-account
  exits 0
  never_says "printer"
  says "NOTE: 1 entry is not shown"
  is "machines" "$(look "s['policies']['accounts/dave']['scope']['identity_urns']")" "['${comma}', 'urn:vouchsafe:box1.d1']"
}
check "IDs of machines cannot fake list lines or add other machines" evil_devices

second_person() {
  ready
  publish accounts/team 4 "${ALICE}, ${CAROL}" Enforce "${TEAM}"
  answers 1 1 bob accounts/team "" "Bob B" "" "" "" "" "" y 3
  run dds-account
  exits 0
  says "It also manages: alice, carol. They stay as they are."
  says "Unchanged: alice, carol"
  says "Published as version 5."
  is "accounts" "$(look "[e['username'] for e in s['policies']['accounts/team']['linux']['local_users']]")" "['alice', 'carol', 'bob']"
  is "alice" "$(field_of accounts/team alice groups)" "['sudo', 'docker']"
  is "other parts" "$(look "s['policies']['accounts/team']['linux']['sudoers']")" "[{'filename': 'ops'}]"
  is "name" "$(look "s['policies']['accounts/team']['display_name']")" "My accounts"
}
check "adding a second person keeps the first" second_person

modify_keeps() {
  ready
  publish accounts/team 4 "${ALICE}, ${CAROL}" Enforce "${TEAM}"
  answers 1 2 alice "" "Alice New" "" "" "" "" y 3
  run dds-account
  says "managed by the policy 'accounts/team'"
  says "Full name [Alice A]:"
  says "Shell [/bin/zsh]:"
  is "actions" "$(actions_of accounts/team alice)" "['Create', 'Modify']"
  is "name" "$(field_of accounts/team alice full_name)" "Alice New"
  is "shell" "$(field_of accounts/team alice shell)" /bin/zsh
  is "groups" "$(field_of accounts/team alice groups)" "['sudo', 'docker']"
  is "who logs in" "$(field_of accounts/team alice claim_subject_urn)" "${BOB}"
  is "carol" "$(actions_of accounts/team carol)" "['Create']"

  # Clearing is possible, but only when asked for.
  answers 1 2 alice "" "" "" - y "" "" y 3
  run dds-account
  is "groups" "$(field_of accounts/team alice groups)" None
  is "who logs in" "$(field_of accounts/team alice claim_subject_urn)" None
  is "name" "$(field_of accounts/team alice full_name)" "Alice New"
}
check "modify keeps everything that was not answered" modify_keeps

disable_enable() {
  ready
  publish accounts/team 4 "${ALICE}, ${CAROL}" Enforce "${TEAM}"
  answers 1 4 alice "" "" y 3
  run dds-account
  says "alice will be disabled"
  # A Create next to it would still allow signing in.
  is "actions" "$(actions_of accounts/team alice)" "['Disable']"
  answers 1 2 alice 3
  run dds-account
  says "is disabled. Enable it first."
  answers 1 5 alice "" "" y 3
  run dds-account
  is "actions" "$(actions_of accounts/team alice)" "['Create', 'Modify', 'Enable']"
  is "who logs in" "$(field_of accounts/team alice claim_subject_urn)" "${BOB}"
  is "shell" "$(field_of accounts/team alice shell)" /bin/zsh
  is "version" "$(version_of accounts/team)" 6
}
check "disable and enable bring the account back as it was" disable_enable

delete() {
  ready
  publish accounts/team 4 "${ALICE}, ${CAROL}" Enforce "${TEAM}"
  answers 1 3 alice "" "" y 3
  run dds-account
  says "Nothing was published."
  is "version" "$(version_of accounts/team)" 4
  answers 1 3 alice "" "" "DELETE alice" 3
  run dds-account
  says "The files in its home directory stay."
  says "choose Disable"
  is "actions" "$(actions_of accounts/team alice)" "['Delete']"
  is "carol" "$(actions_of accounts/team carol)" "['Create']"
}
check "delete needs the typed name and says what stays" delete

all_machines() {
  ready
  answers 1 1 dave "" 4 no 4 ALL "" "" "" "" "" "" y 3
  run dds-account
  says "This reaches EVERY Linux machine."
  says "Machines:  2 now (box1, box2)"
  is "scope" "$(look "s['policies']['accounts/dave']['scope']")" "{'device_tags': [], 'org_units': [], 'identity_urns': []}"
}
check "all machines needs the word ALL" all_machines

no_machine_matches() {
  ready
  answers 1 1 dave "" 2 nosuchtag "" "" "" "" "" "" y 3
  run dds-account
  says "NOTE: no registered Linux machine matches"
  says "No enrolled Linux machine matches, so nothing happens yet."
}
check "a scope without machines is pointed out" no_machine_matches

disabled_policy() {
  ready
  publish accounts/alice 6 "${ALICE}" Disabled "${TEAM}"
  answers 1 5 alice "" "" y y 3
  run dds-account
  says "(version 6)"
  says "set to 'Disabled', so the machines do not apply it"
  is "version" "$(version_of accounts/alice)" 7
  is "enforcement" "$(look "s['policies']['accounts/alice']['enforcement']")" Enforce
}
check "a switched-off policy is found with its version" disabled_policy

current_unknown() {
  ready
  publish accounts/alice 6 "${ALICE}" Disabled "${TEAM}"
  state 's["fail"] = ["policy current"]'
  answers 1 5 alice "" 3
  run dds-account
  says "could not be read, so it cannot be changed safely"
  is "version" "$(version_of accounts/alice)" 6
  never_called publish-linux
}
check "an unreadable current policy stops, it is never replaced" current_unknown

race() {
  ready
  publish accounts/team 4 "${ALICE}" Enforce "${TEAM}"
  state 's["fail"] = ["race"]'
  answers 1 4 alice "" "" y 3
  run dds-account
  says "is not newer than the published version"
  says "Nothing was published"
  never_says "Published as"
}
check "a change somebody else made meanwhile is not overwritten" race

authorize() {
  first_machine
  answers 2 y 3
  run dds-account
  exits 0
  called "vouch --node-url unix:${DATA}/dds.sock --subject-urn urn:vouchsafe:node.77 --purpose dds:policy-publisher-linux"
  says "is allowed to publish account policies now"
}
check "allowing this machine to publish" authorize

no_admin_here() {
  joined_machine
  answers 1 y 3
  run dds-account
  says "This machine has no admin key yet"
  says "run  sudo dds-user  and choose 8"
  says "(Make THIS machine able to approve things)"
  never_called " vouch "
}
check "without an admin here it names the command and the menu text" no_admin_here

authorize_fails() {
  first_machine
  state 's["fail"] = ["vouch"]'
  answers 1 y 1 dave 3
  run dds-account
  says "This machine is still not allowed to publish account policies. Nothing was published."
  never_says "What do you want to do with the account?"
  state 's["fail"] = ["policy publisher-init"]'
  answers 1 y 3
  run dds-account
  never_says "What do you want to do with the account?"
}
check "a failed authorization stops before all questions" authorize_fails

audit() {
  ready
  answers 1 1 dave "" 1 1 "" "" "" "" "" n y 3
  run dds-account
  says "Audit only"
  says "will only report what they would do"
  is "enforcement" "$(look "s['policies']['accounts/dave']['enforcement']")" Audit
}
check "audit is said to change nothing" audit

two_policies() {
  ready
  publish accounts/a 1 "${ALICE}" Enforce "${TEAM}"
  publish accounts/b 1 "${ALICE}" Enforce "${TEAM}"
  answers 1 4 alice 2 "" "" y 3
  run dds-account
  says "Several policies manage the account 'alice'"
  is "a" "$(version_of accounts/a)" 1
  is "b" "$(version_of accounts/b)" 2
}
check "with two policies for one account it asks which" two_policies

create_twice() {
  ready
  publish accounts/team 4 "${ALICE}" Enforce "${TEAM}"
  answers 1 1 alice 1 4 "" 3
  run dds-account
  says "already creates 'alice'. Choose Modify"
  is "times the menu was shown" "$(grep -c '=== DDS Account' <<<"${OUT}")" 3
}
check "creating twice points to modify, going back keeps the menu" create_twice

leaves_nothing() {
  ready
  answers 1 1 dave "" 1
  run dds-account
  is "leftover files" "$(find "${NODE}" -name 'dds-account.*')" ""
}
check "a lost terminal leaves no temporary files" leaves_nothing

finish
