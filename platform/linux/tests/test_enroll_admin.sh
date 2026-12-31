#!/usr/bin/env bash
# dds-enroll-admin: the first admin, and the join file that carries it.
. "$(dirname "$0")/lib.sh"

# A finished bootstrap without an admin. $1: key kind (1 none, 2 passphrase).
fresh_domain() {
  write_toml "trusted_roots = []"
  printf '\xa2\x61v\x0'"$1"'\x63key\x41\x00' >"${NODE}/domain_key.bin"
  printf 'DOMAIN_NAME=acme.corp\nORG_HASH=acme\nDEVICE_URN=urn:x\n' >"${DATA}/bootstrap.env"
  : >"${NODE}/.bootstrap"
  start_node
}
noted_admin() { sed -n 's/^ADMIN_URN=//p' "${DATA}/bootstrap.env"; }
admin_in_bundle() { "${PYTHON}" -I "${SANDBOX}/usr/share/dds/dds-helper.py" bundle-info "${DATA}/provision.dds" | cut -f2; }

works() {
  fresh_domain 1
  answers peter
  run dds-enroll-admin
  exits 0
  says "Admin Enrollment Complete"
  is "admin in the join file" "$(admin_in_bundle)" "$(noted_admin)"
  says "sudo dds-node provision /path/to/provision.dds"
  says "abababab"
  says "sudo dds-user"
  never_says "dds-admit-node"
  is "leftover setup logs" "$(find "${NODE}" -name 'enroll-admin-*')" ""
}
check "the first admin is made and is in the join file" works
check "the same on OpenRC" works openrc

passphrase_domain() {
  fresh_domain 2
  state 's["passphrase"] = "secret"'
  # The old file, made before there was an admin, must not survive.
  echo old >"${DATA}/provision.dds"
  answers peter secret
  run dds-enroll-admin
  exits 0
  says "This needs the domain passphrase."
  is "admin in the join file" "$(admin_in_bundle)" "$(noted_admin)"
}
check "a passphrase domain gets the admin into the join file too" passphrase_domain

wrong_passphrase() {
  fresh_domain 2
  state 's["passphrase"] = "secret"'
  echo old >"${DATA}/provision.dds"
  answers peter wrong
  run dds-enroll-admin
  exits 1
  says "NOT FINISHED: you are an admin now"
  says "No machine can join until you run"
  never_says "Enrollment Complete"
  gone "${DATA}/provision.dds"
  gone "${DATA}/provision.dds.new"
  [[ -n "$(noted_admin)" ]] || bad "the admin was not noted"

  # The menu makes the file afterwards.
  answers 2 secret 7
  run dds-domain
  is "admin in the join file" "$(admin_in_bundle)" "$(noted_admin)"
}
check "a join file that fails is no success, and dds-domain makes it later" wrong_passphrase

ceremony_fails() {
  fresh_domain 1
  state 's["fail"] = ["admin-setup"]'
  answers peter
  run dds-enroll-admin
  exits 1
  says "The admin was not created."
  exists "${NODE}/.bootstrap"
  state 's["fail"] = []'
  run dds-enroll-admin
  exits 0
}
check "after a failed touch it can be repeated" ceremony_fails

second_admin() {
  first_machine
  answers paul
  run dds-enroll-admin
  exits 1
  says "already has an admin. Nothing was changed."
  says "Make THIS machine able to approve things"
  never_called "admin-setup"
}
check "with an admin present it explains how to add another" second_admin

too_early() {
  run dds-enroll-admin
  exits 1
  says "sudo dds-bootstrap-domain"
}
check "without a domain it points to the bootstrap" too_early

no_fido2_tool() {
  fresh_domain 1
  mv "${SANDBOX}/usr/bin/dds-fido2" "${SANDBOX}/usr/bin/away"
  run dds-enroll-admin
  mv "${SANDBOX}/usr/bin/away" "${SANDBOX}/usr/bin/dds-fido2"
  exits 1
  says "dds-fido2 is not installed"
  says "Install the full dds-linux package."
}
check "a missing dds-fido2 is named with the remedy" no_fido2_tool

node_down() {
  fresh_domain 1
  state 's["services"] = {}'
  run dds-enroll-admin
  exits 1
  says "is not running"
  says "sudo systemctl start dds-node"
}
check "a stopped service is named with the remedy" node_down

finish
