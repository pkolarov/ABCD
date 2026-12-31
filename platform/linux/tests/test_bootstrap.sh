#!/usr/bin/env bash
# dds-bootstrap-domain: happy paths, a failure at every step, re-runs.
. "$(dirname "$0")/lib.sh"

# name, org, security key?, first admin now?
KEY_ANSWERS=(acme.corp acme "" n)
complete() {
  exits 0
  says "DDS Domain Bootstrap Complete"
  exists "${NODE}/domain_key.bin"
  exists "${NODE}/admission.cbor"
  exists "${NODE}/.bootstrap"
  is "node service" "$(look 's["services"]["dds-node"]')" active
  is "number of registered machines" "$(look 'len(s["devices"])')" 1
  grep -q '^DEVICE_URN=urn:' "${DATA}/bootstrap.env" || bad "DEVICE_URN is not noted"
}

with_security_key() {
  answers "${KEY_ANSWERS[@]}"
  run dds-bootstrap-domain
  complete
  says "You will touch it 3 times"
  called "dds-node init-domain --name acme.corp --dir ${NODE} --fido2"
  called "--ttl-days 3650 --kem-pubkey c0ffee"
  says "Policy agent: running"
  # Before the question: what it means to lose the key.
  [[ "${OUT%%Protect domain key with FIDO2*}" == *"There is no spare key."* ]] || bad "the question does not say that there is no spare key"
  says "Back up these two files"
  says "The backup is useless without the security key that you touched for the domain."
  says "scheme:      v2 hybrid"
  never_says "40a1edcf"
  # A missing pq_pubkey would silently weaken the checks of dds-node.
  grep -q '^pq_pubkey = "bb22"' "${DATA}/dds.toml" || bad "pq_pubkey was not carried over"
  is "agent settings" "$("${PYTHON}" -I -c 'import json,sys; c=json.load(open(sys.argv[1])); s=c["DdsPolicyAgent"]; print(s["DeviceUrn"][:4], s["PinnedNodePubkeyB64"], sorted(c))' "${SANDBOX}/etc/dds/policy-agent.json")" \
    "urn: UFVCS0VZ ['DdsPolicyAgent']"
}
check "bootstrap with a security key" with_security_key
check "bootstrap with a security key on OpenRC" with_security_key openrc

watchdog_on_openrc() {
  answers "${KEY_ANSWERS[@]}"
  run dds-bootstrap-domain
  is "crontab" "$(look 's["cron"].strip()')" "*/5 * * * * ${SANDBOX}/usr/bin/dds-watchdog"
  called "rc-update add dds-node default"
  called "rc-update add dds-policy-agent default"
}
check "OpenRC: services start at boot and cron runs the watchdog" watchdog_on_openrc openrc

with_passphrase() {
  answers acme.corp acme n "" "             " "eleven char" "one one one one" "two two two two" "secret secret" "secret secret" n
  run dds-bootstrap-domain
  complete
  is "times it was empty" "$(grep -c "The passphrase cannot be empty." <<<"${OUT}")" 2
  # The words of the setup on Windows.
  says "The passphrase is too short. Use at least 12 characters."
  says "The two passphrases do not match."
  is "passphrase" "$(look 's["passphrase"]')" "secret secret"
  never_says "secret secret"
  says "The backup is useless without the domain passphrase."
  never_says "security key that you touched"
  never_says "DDS_DOMAIN_PASSPHRASE"
}
check "bootstrap with a passphrase asks for it twice" with_passphrase

no_key_support() {
  state 's["version"] = "dds-node 9.9.9 (security keys: no)"'
  answers acme.corp acme "secret secret" "secret secret" n
  run dds-bootstrap-domain
  complete
  says "cannot use security keys"
  never_called "--fido2"
}
check "a build without security keys goes straight to the passphrase" no_key_support

bad_names() {
  answers "" 'a"b' 'My Domain' 'two words' acme n 'secret secret' 'secret secret' n
  run dds-bootstrap-domain
  complete
  says "for example acme.corp"
  says "without spaces"
  grep -q '^DOMAIN_NAME=My Domain$' "${DATA}/bootstrap.env" || bad "the name was not noted"
}
check "names that would break the settings are asked again" bad_names

no_touch() {
  state 's["fail"] = ["init-domain"]'
  answers "${KEY_ANSWERS[@]}"
  run dds-bootstrap-domain
  exits 1
  says "The domain was not created and nothing was changed."
  gone "${NODE}/domain.toml"
  state 's["fail"] = []'
  run dds-bootstrap-domain
  complete
}
check "a missed touch leaves nothing behind, the next run works" no_touch

leftover_of_old_version() {
  printf 'name = "acme.corp"\n' >"${NODE}/domain.toml"
  answers "${KEY_ANSWERS[@]}"
  run dds-bootstrap-domain
  complete
  never_says "already"
}
check "a domain.toml without key from version 1.8.4 does not block" leftover_of_old_version

# Fail at one step, repair, run again: the second run finishes the first.
fails_then_continues() { # WHAT-FAILS "text"
  state "s['fail'] = ['$1']"
  answers "${KEY_ANSWERS[@]}"
  run dds-bootstrap-domain
  exits 1
  says "$2"
  says "nothing needs to be deleted"
  says "It continues from here."
  never_says "Bootstrap Complete"
  cp "${NODE}/domain_key.bin" "${SANDBOX}/key-before"
  state 's["fail"] = []'
  answers "" n
  run dds-bootstrap-domain
  complete
  says "did not finish last time"
  cmp -s "${SANDBOX}/key-before" "${NODE}/domain_key.bin" || bad "the domain key was made again"
  is "domains created" "$(calls | grep -c 'init-domain')" 1
}
fail_identity() { fails_then_continues gen-node-key "Setup stopped at: creating this machine's identity"; }
fail_admit() { fails_then_continues admit "Setup stopped at: admitting this machine"; }
fail_start() { fails_then_continues "start dds-node" "the DDS service did not start"; }
fail_enroll() { fails_then_continues enroll "The disk of this machine is full."; }
check "stops at the identity, then continues" fail_identity
check "stops at the admission, then continues" fail_admit
check "stops at the service start, then continues" fail_start
check "stops at the registration, then continues" fail_enroll
check "stops at the service start on OpenRC, then continues" fail_start openrc

registers_once() {
  state 's["fail"] = ["gen-node-key"]'
  answers "${KEY_ANSWERS[@]}"
  run dds-bootstrap-domain
  add_machines
  state 's["fail"] = []'
  answers "" n
  run dds-bootstrap-domain
  exits 0
  is "number of registered machines" "$(look 'len(s["devices"])')" 3
}
check "a machine that is registered already is not registered again" registers_once

agent_stops() {
  state 's["fail"] = ["start dds-policy-agent"]'
  answers "${KEY_ANSWERS[@]}"
  run dds-bootstrap-domain
  exits 0
  says "Policy agent: DID NOT START"
  says "journalctl -u dds-policy-agent"
}
check "a policy agent that does not start is reported" agent_stops

agent_ends_at_once() {
  bash -c 'exit 78' &
  mkdir -p "${SANDBOX}/run/openrc/options/dds-policy-agent"
  echo $! >"${SANDBOX}/run/openrc/options/dds-policy-agent/child_pid"
  wait $!
  answers "${KEY_ANSWERS[@]}"
  run dds-bootstrap-domain
  exits 0
  says "Policy agent: DID NOT START"
}
check "a policy agent that ends at once is reported on OpenRC" agent_ends_at_once openrc

already_done() {
  first_machine
  run dds-bootstrap-domain
  exits 1
  says "already runs the DDS domain 'acme.corp'. Nothing was changed."
  never_called "init-domain"
}
check "a finished domain is left alone" already_done

# Version 1.8.4 wrote no settings for the policy agent, or wrote the IDs next
# to the section that the agent reads. bootstrap.env has the ID of the first
# registration (urn:x); after a renewal only the node knows the right one.
agent_of_old_version() {
  local cfg="${SANDBOX}/etc/dds/policy-agent.json" old
  for old in none misplaced; do
    first_machine
    rm "${cfg}"
    [[ "${old}" == "misplaced" ]] && printf \
      '{"DeviceUrn": "urn:x", "DdsPolicyAgent": {"DeviceUrn": "__DEVICE_URN__", "PinnedNodePubkeyB64": "__NODE_PUBKEY_B64__", "AuditOnly": true}}' >"${cfg}"
    run dds-bootstrap-domain
    exits 0
    says "its policy agent"
    says "Policy agent: running"
    is "agent settings" "$("${PYTHON}" -I -c 'import json,sys; s=json.load(open(sys.argv[1]))["DdsPolicyAgent"]; print(s["DeviceUrn"], s["PinnedNodePubkeyB64"], s["AuditOnly"])' "${cfg}")" \
      "urn:vouchsafe:box1.d1 UFVCS0VZ $([[ "${old}" == "misplaced" ]] && echo True || echo False)"
    if [[ "${old}" == "misplaced" ]]; then says '"AuditOnly": false'; else never_says "AuditOnly"; fi
    is "number of registered machines" "$(look 'len(s["devices"])')" 3
    never_called "init-domain"
    run dds-bootstrap-domain
    exits 1
    says "Nothing was changed."
  done
}
check "after an upgrade from 1.8.4 it sets up the policy agent" agent_of_old_version
check "after an upgrade from 1.8.4 on OpenRC" agent_of_old_version openrc

is_a_member() {
  joined_machine
  run dds-bootstrap-domain
  exits 1
  says "already belongs to the DDS domain 'acme.corp'"
  never_called "init-domain"
}
check "a joined machine cannot start a new domain" is_a_member

lost_domain_toml() {
  first_machine
  cp "${NODE}/domain_key.bin" "${SANDBOX}/key-before"
  rm "${NODE}/domain.toml"
  local setup
  for setup in complete half; do
    [[ "${setup}" == "half" ]] && rm "${DATA}/bootstrap.env"
    run dds-bootstrap-domain
    exits 1
    says "domain.toml is missing, but this machine has the key of a DDS domain"
    says "Do NOT delete"
    says "from any other machine of this domain"
    never_says "already runs"
    never_called "init-domain"
    cmp -s "${SANDBOX}/key-before" "${NODE}/domain_key.bin" || bad "the domain key was changed"
  done
}
check "a missing domain.toml never leads to deleting the key" lost_domain_toml

no_service_manager() {
  rm "${SANDBOX}/fakes/systemctl"
  run dds-bootstrap-domain
  exits 1
  says "neither systemd nor OpenRC"
  says "Nothing was changed."
  never_called "init-domain"
}
check "without a service manager it refuses before any change" no_service_manager

not_root() {
  TEST_EUID=1000
  run dds-bootstrap-domain
  exits 1
  says "Run: sudo dds-bootstrap-domain"
}
check "without sudo it says so" not_root

shell_in_name() {
  first_machine
  printf 'DOMAIN_NAME=$(touch %s/owned)\nORG_HASH=a b\n' "${SANDBOX}" >"${DATA}/bootstrap.env"
  run dds-bootstrap-domain
  gone "${SANDBOX}/owned"
}
check "notes in bootstrap.env are never run as commands" shell_in_name

finish
