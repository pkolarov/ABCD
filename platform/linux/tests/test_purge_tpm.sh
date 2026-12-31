#!/usr/bin/env bash
# dds-purge-node-identity, dds-tpm-seal and dds-tpm-unseal.
. "$(dirname "$0")/lib.sh"

leftovers() {
  mkdir -p "${DATA}/policy-agent" "${DATA}/join-abc"
  touch "${DATA}/admin-fido2-credentials.toml" "${DATA}/dds.toml.bak-1" "${DATA}/provision.dds" "${DATA}/admission-x.cbor"
}
emptied() {
  exits 0
  says "This machine is not part of a DDS domain any more."
  is "what is left" "$(ls -A "${DATA}" | grep -v -e admin-credentials.json)" ""
}

member() {
  joined_machine
  leftovers
  "${PYTHON}" -I -c 'import json,sys; json.dump({"DdsPolicyAgent": {"DeviceUrn": "urn:x", "PinnedNodePubkeyB64": "k", "PollIntervalSeconds": 7}}, open(sys.argv[1], "w"))' "${SANDBOX}/etc/dds/policy-agent.json"
  answers WIPE
  run dds-purge-node-identity
  emptied
  never_says "root key"
  says "Accounts that DDS made on this machine stay"
  says "The DDS programs stay installed"
  local unit
  for unit in dds-node dds-policy-agent dds-watchdog; do
    [[ -e "${SANDBOX}/fakes/systemctl" ]] && called "systemctl disable --now ${unit}"
    [[ ! -e "${SANDBOX}/fakes/systemctl" && "${unit}" != dds-watchdog ]] && called "rc-update del ${unit} default"
  done
  is "agent settings" "$("${PYTHON}" -I -c 'import json,sys; print(sorted(json.load(open(sys.argv[1]))["DdsPolicyAgent"].values(), key=str))' "${SANDBOX}/etc/dds/policy-agent.json")" \
    "[7, '__DEVICE_URN__', '__NODE_PUBKEY_B64__']"
}
check "purge empties a member machine and its services stay off" member
check "purge on OpenRC" member openrc

first() {
  first_machine
  leftovers
  # One question only: the name of the domain, not WIPE first.
  local word
  for word in "" WIPE wrong; do
    answers "${word}" acme.corp
    run dds-purge-node-identity
    says "root key of the domain 'acme.corp'"
    says "Nothing was deleted."
    exists "${NODE}/domain_key.bin"
    never_called "systemctl disable"
  done
  answers acme.corp
  run dds-purge-node-identity
  never_says "WIPE"
  emptied
}
check "the domain's root key needs its own confirmation" first

forced() {
  first_machine
  run dds-purge-node-identity --force
  exits 1
  says "--delete-domain-key"
  exists "${NODE}/domain_key.bin"
  run dds-purge-node-identity --force --delete-domain-key
  emptied
}
check "--force alone does not delete the root key" forced

will_not_stop() {
  joined_machine
  state 's["fail"] = ["disable dds-node"]'
  answers WIPE
  run dds-purge-node-identity
  exits 1
  says "still running, so nothing was deleted"
  exists "${NODE}/admission.cbor"
}
check "with the node still running nothing is deleted" will_not_stop

# Fake TPM tools: the "sealed" file is the content itself.
fake_tpm() {
  local name
  for name in tpm2_createprimary tpm2_create tpm2_load tpm2_unseal; do
    cat >"${SANDBOX}/fakes/${name}" <<TPM
#!/bin/sh
[ ! -e "${SANDBOX}/tmp/${name}-fails" ] || exit 1
while [ \$# -gt 0 ]; do
  case "\$1" in
    -c) context="\$2" ;; -i) input="\$2" ;; -u) public="\$2" ;; -r) private="\$2" ;;
  esac
  shift
done
case ${name} in
  tpm2_createprimary) echo p >"\$context" ;;
  tpm2_create) cp "\$input" "\$private"; echo p >"\$public" ;;
  tpm2_load) cp "\$private" "\$context" ;;
  tpm2_unseal) cat "\$context" ;;
esac
TPM
    chmod +x "${SANDBOX}/fakes/${name}"
  done
}

seal() {
  fake_tpm
  run dds-tpm-seal
  exits 0
  local pass="${OUT}"
  is "length of the passphrase" "${#pass}" 44
  cp "${NODE}/seal.priv" "${SANDBOX}/tmp/first"
  run dds-tpm-unseal
  is "passphrase" "${OUT}" "${pass}"
  run dds-tpm-unseal --env-file "${SANDBOX}/tmp/pass.env"
  exits 0
  is "file" "$(cat "${SANDBOX}/tmp/pass.env")" "DDS_NODE_PASSPHRASE=${pass}"

  run dds-tpm-seal
  exits 1
  says "Nothing was changed."
  cmp -s "${NODE}/seal.priv" "${SANDBOX}/tmp/first" || bad "the seal was replaced"
  EXTRA_ENV=(FORCE=1)
  run dds-tpm-seal
  exits 0
  ! cmp -s "${NODE}/seal.priv" "${SANDBOX}/tmp/first" || bad "FORCE=1 did not replace the seal"
}
check "sealing twice is refused, unsealing gives the passphrase" seal

seal_fails() {
  fake_tpm
  run dds-tpm-seal
  cp "${NODE}/seal.priv" "${SANDBOX}/tmp/first"
  : >"${SANDBOX}/tmp/tpm2_create-fails"
  EXTRA_ENV=(FORCE=1)
  run dds-tpm-seal
  [[ "${RC}" != 0 ]] || bad "a failed seal reported success"
  cmp -s "${NODE}/seal.priv" "${SANDBOX}/tmp/first" || bad "the old seal is gone"
  is "leftovers" "$(find "${NODE}" -name '*.new')" ""
}
check "a failed seal keeps the old one" seal_fails

unseal_fails() {
  fake_tpm
  run dds-tpm-seal
  local tool
  for tool in tpm2_createprimary tpm2_load tpm2_unseal; do
    : >"${SANDBOX}/tmp/${tool}-fails"
    echo "DDS_NODE_PASSPHRASE=old" >"${SANDBOX}/tmp/pass.env"
    run dds-tpm-unseal --env-file "${SANDBOX}/tmp/pass.env"
    exits 1
    says "the TPM could not unlock the node passphrase"
    gone "${SANDBOX}/tmp/pass.env"
    rm "${SANDBOX}/tmp/${tool}-fails"
  done
  : >"${NODE}/seal.priv"
  run dds-tpm-unseal
  exits 1
}
check "a failed unseal never passes on an empty passphrase" unseal_fails

no_tpm() {
  rm "${SANDBOX}/dev/tpm0"
  fake_tpm
  run dds-tpm-unseal
  exits 1
  is "output" "${OUT}" ""
  run dds-tpm-seal
  exits 1
  says "this machine has no TPM"
}
check "without a TPM unsealing is skipped quietly" no_tpm

finish
