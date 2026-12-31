#!/usr/bin/env bash
# dds-domain (menu) and dds-admit-node.
. "$(dirname "$0")/lib.sh"

stays_open() {
  first_machine
  api_socket
  answers 9 4 4 7
  run dds-domain
  exits 0
  says "There is no choice '9'"
  is "status shown" "$(grep -c '=== DDS status' <<<"${OUT}")" 2
}
check "the menu comes back until Exit" stays_open

add_machine() {
  first_machine
  answers 2 7
  run dds-domain
  says "${DATA}/provision.dds"
  says "sudo dds-node provision /path/to/provision.dds"
  says "Continue only if it is exactly this one"
  exists "${DATA}/provision.dds"
  # The second time the file is there and nobody has to touch a key.
  answers 2 7
  run dds-domain
  says "sudo dds-node provision"
  is "times the file was made" "$(calls | grep -c create-provision-bundle)" 1
}
check "adding a machine is one file and one command" add_machine

add_machine_old_file() {
  first_machine
  state 's["devices"] = []'
  answers 2 7
  run dds-domain
  says "TCP port 4001 has to be open here"
  # As 1.8.4 made it: without the address.
  "${PYTHON}" -I -c 'import sys; a = sys.argv[2].encode(); open(sys.argv[1], "wb").write(b"\x73bootstrap_admin_urn\x78" + bytes([len(a)]) + a)' \
    "${DATA}/provision.dds" "${ADMIN_A}"
  answers 2 7
  run dds-domain
  says "does not say where this machine is"
  grep -qa bootstrap_peers "${DATA}/provision.dds" || bad "the join file was not made again"
}
check "a join file from an older version is made again, with the address" add_machine_old_file

add_without_admin() {
  write_toml "trusted_roots = []"
  printf '\xa2\x61v\x01' >"${NODE}/domain_key.bin"
  start_node
  answers 2 7
  run dds-domain
  says "sudo dds-enroll-admin"
  never_called create-provision-bundle
}
check "without an admin no useless join file is made" add_without_admin

add_on_member() {
  joined_machine
  answers 2 7
  run dds-domain
  says "This is not the first machine of the domain"
}
check "a member machine says where to go" add_on_member

join() {
  : >"${SANDBOX}/tmp/provision.dds"
  answers 3 /nowhere "${SANDBOX}/tmp/provision.dds" 7
  run dds-domain
  says "There is no file /nowhere."
  called "dds-node provision ${SANDBOX}/tmp/provision.dds"
  # Nothing is connected (the fake machine has no node), and that is said.
  is "seconds waited" "$(look 's["sleeps"]')" 20
  says "none is connected yet"
  says "THIS new machine"
  says "bootstrap_peers = [\"/ip4/192.0.2.10/tcp/4001/p2p/12D3KooW...\"]"
  says "TCP port 4001 must be open"
  says "sudo systemctl restart dds-node"
  never_called "--resume"
  says "sudo dds-status"
}
check "joining asks for the file and runs one command" join

join_connected() {
  joined_machine
  state 's["devices"] = []; s["connected"] = 1'
  answers 3 7
  run dds-domain
  called "dds-node provision --resume"
  says "Looking for the other machines connected."
  never_says "bootstrap_peers"
}
check "after joining it says when another machine is connected" join_connected

join_told_where() {
  joined_machine
  printf 'bootstrap_peers = ["/ip4/192.0.2.7/tcp/4001/p2p/12D3KooWfirst"]\n' >>"${DATA}/dds.toml"
  state 's["devices"] = []'
  answers 3 7
  run dds-domain
  says "This machine connects to /ip4/192.0.2.7/tcp/4001/p2p/12D3KooWfirst"
  says "must be open in its firewall"
  never_says "change the line"
}
check "with an address from the join file it says which machine to check" join_told_where

# The backup of a domain: domain_key.bin and domain.toml, nothing else.
backup() {
  printf '\xa2\x61v\x02\x63key\x41\x00' >"${SANDBOX}/tmp/domain_key.bin"
  printf 'name = "acme.corp"\nid = "dds-dom:abc"\npubkey = "aa11"\npq_pubkey = "bb22"\n' >"${SANDBOX}/tmp/domain.toml"
  state 's["passphrase"] = "secret secret"'
}

join_with_domain_key() {
  backup
  answers 3 "${SANDBOX}/tmp/domain_key.bin" "" 7
  run dds-domain
  says "This is the key of a domain (domain_key.bin), not a join file."
  says "sudo install -m 0600 domain_key.bin ${NODE}/"
  says "sudo install -m 0600 domain_key.bin domain.toml ${NODE}/"
  never_called "provision"
}
check "the backup given as a join file is answered with the way to restore" join_with_domain_key

# The first machine is lost, a member is left.
restore_on_member() {
  joined_machine
  state 's["connected"] = 1'
  backup
  answers 2 7
  run dds-domain
  says "If that machine is lost: copy domain_key.bin from the backup to this machine"
  cp "${SANDBOX}/tmp/domain_key.bin" "${NODE}/"
  answers 2 "secret secret" 1 7
  run dds-domain
  says "To add another machine:"
  # The new machine must follow the first admin that the domain always had.
  is "admin in the join file" "$(in_sandbox python3 -I "${SANDBOX}/usr/share/dds/dds-helper.py" bundle-info "${DATA}/provision.dds" | cut -f2)" "${ADMIN_A}"
  called "create-provision-bundle --dir ${NODE} --org acme"
  # Choosing "Bootstrap" here must not start anything over.
  says "already runs the DDS domain 'acme.corp'. Nothing was changed."
  never_called init-domain
}
check "restore: a member with the domain key adds machines" restore_on_member

# A member on which version 1.8.4 put its own admin in the first place.
restore_on_member_of_184() {
  machine_of_184
  state "s['admin_vouches'] = ['${ADMIN_B}']"
  backup
  cp "${SANDBOX}/tmp/domain_key.bin" "${NODE}/"
  answers 2 7
  run dds-domain
  says "Put that right first:  sudo dds-user  and choose 8."
  gone "${DATA}/provision.dds"
  answers 8 y 9
  run dds-user
  says "Done. This machine follows 'box1-admin' only as long as another admin approves it."
  answers 2 "secret secret" 7
  run dds-domain
  is "admin in the join file" "$(in_sandbox python3 -I "${SANDBOX}/usr/share/dds/dds-helper.py" bundle-info "${DATA}/provision.dds" | cut -f2)" "${ADMIN_A}"
}
check "restore: a join file never names the wrong first admin of 1.8.4" restore_on_member_of_184

# No machine is left.
restore_on_new_machine() {
  backup
  cp "${SANDBOX}/tmp/domain_key.bin" "${SANDBOX}/tmp/domain.toml" "${NODE}/"
  answers 1 "" 1 y acme "secret secret" y anna "secret secret" 7
  run dds-domain
  says "This machine has the key of the domain 'acme.corp' from a backup."
  says "Nothing was changed."
  never_says "did not finish last time"
  says "DDS Domain Bootstrap Complete"
  says "Admin Enrollment Complete"
  says "To add another machine:"
  never_called init-domain
  cmp -s "${SANDBOX}/tmp/domain_key.bin" "${NODE}/domain_key.bin" || bad "the domain key was changed"
  grep -q '^pq_pubkey = "bb22"' "${DATA}/dds.toml" || bad "pq_pubkey was not carried over"
}
check "restore: a new machine goes on with the domain" restore_on_new_machine

join_resume() {
  joined_machine
  state 's["devices"] = []'
  answers 3 7
  run dds-domain
  called "dds-node provision --resume"
  never_says "Path to provision.dds"
}
check "an unfinished join is resumed" join_resume

join_fails() {
  state 's["fail"] = ["provision"]'
  : >"${SANDBOX}/tmp/p"
  answers 3 "${SANDBOX}/tmp/p" 7
  run dds-domain
  exits 0
  says "Joining did not finish."
}
check "a failed join says so and keeps the menu open" join_fails

join_twice() {
  joined_machine
  answers 3 7
  run dds-domain
  says "already belongs to the domain 'acme.corp'"
  never_called provision
  first_machine
  answers 3 7
  run dds-domain
  says "cannot join another one"
}
check "a machine with a domain does not join again" join_twice

PEER=12D3KooWAbcdefghijkmnop
admit() {
  first_machine
  answers nonsense "${PEER}" xyz c0ffee 0 365
  run dds-admit-node
  exits 0
  says "That is not a peer ID."
  says "That is not complete."
  local dir="${DATA}/join-ghijkmnop"
  dir="${DATA}/join-${PEER: -8}"
  exists "${dir}/admission.cbor"
  exists "${dir}/domain.toml"
  grep -q '^pq_pubkey = "bb22"' "${dir}/dds.toml" || bad "pq_pubkey is missing in the new machine's settings"
  grep -qF "trusted_roots = [\"${ADMIN_A}\"]" "${dir}/dds.toml" || bad "the admin is missing in the new machine's settings"
  called "--kem-pubkey c0ffee"
  says "install -m 0600 admission.cbor domain.toml ${NODE}/"
  says "systemctl enable --now dds-node"
}
check "admitting by peer ID gives all files and the exact commands" admit

admit_fails() {
  first_machine
  state 's["fail"] = ["admit"]'
  answers "${PEER}" "" ""
  run dds-admit-node
  exits 1
  says "No certificate was issued."
  never_says "Certificate Issued"
}
check "a failed admission is no success" admit_fails

lost_domain_toml() {
  first_machine
  rm "${NODE}/domain.toml"
  answers 2 7
  run dds-domain
  says "domain.toml is missing, but this machine has the key of a DDS domain"
  says "from any other machine of this domain"
  never_called "create-provision-bundle"
  run dds-admit-node
  exits 1
  says "from any other machine of this domain"
}
check "adding a machine without domain.toml says where to get it" lost_domain_toml

finish
