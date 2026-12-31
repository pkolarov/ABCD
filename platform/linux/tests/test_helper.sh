#!/usr/bin/env bash
# dds-helper.py: the decisions that the wizard tests do not reach.
. "$(dirname "$0")/lib.sh"

helper() { OUT="$("${PYTHON}" -I "${PACKAGING}/scripts/dds-helper.py" "$@" 2>&1)"; RC=$?; }

agent_settings() {
  local cfg="${SANDBOX}/tmp/etc/agent.json" template="${PACKAGING}/config/policy-agent.json"
  export DDS_DEVICE_URN=urn:new DDS_NODE_PUBKEY=newkey
  helper stamp-agent "${cfg}" /nowhere "${template}"
  exits 0
  grep -q '__' "${cfg}" && bad "a placeholder is left"
  # What version 1.8.4 wrote: the values next to the section.
  echo '{"DeviceUrn": "urn:old", "PinnedNodePubkeyB64": "old", "Logging": {"a": 1}, "DdsPolicyAgent": {"PollIntervalSeconds": 5, "AuditOnly": true}}' >"${cfg}"
  helper stamp-agent "${cfg}" "${template}"
  is "answer" "${OUT}" audit
  is "settings" "$("${PYTHON}" -I -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1])), sort_keys=True))' "${cfg}")" \
    '{"DdsPolicyAgent": {"AuditOnly": true, "DeviceUrn": "urn:new", "PinnedNodePubkeyB64": "newkey", "PollIntervalSeconds": 5}, "Logging": {"a": 1}}'
  echo '{broken' >"${cfg}"
  helper stamp-agent "${cfg}" "${template}"
  exits 1
  says "is not valid JSON"
  is "the broken file" "$(cat "${cfg}")" "{broken"
  rm "${cfg}"
  helper stamp-agent "${cfg}" /nowhere
  exits 1
  says "Reinstall the dds-linux package"
  unset DDS_DEVICE_URN DDS_NODE_PUBKEY
}
check "agent settings: section, template, old and broken files" agent_settings

admin_list() {
  local toml="${SANDBOX}/tmp/t" backup="${SANDBOX}/tmp/b"
  printf 'a = 1\ntrusted_roots = [\n  "urn:1", # "urn:not"\n  "urn:2"\n]\nbootstrap_admin_urn = "urn:1"\n[domain]\nname = "x"\n' >"${toml}"
  cp "${toml}" "${backup}"
  helper roots-show "${toml}"
  is "admins" "${OUT}" "$(printf 'urn:1\nurn:2')"
  helper roots-only "${toml}"
  is "nobody" "$(cat "${toml}")" "$(printf 'a = 1\ntrusted_roots = []\n[domain]\nname = "x"')"
  helper roots-only "${toml}" urn:9
  is "one admin" "$(cat "${toml}")" "$(printf 'a = 1\ntrusted_roots = ["urn:9"]\nbootstrap_admin_urn = "urn:9"\n[domain]\nname = "x"')"
  helper roots-restore "${toml}" "${backup}"
  cmp -s "${toml}" "${backup}" || bad "not restored exactly"
  : >"${toml}"
  helper roots-restore "${toml}" "${backup}"
  cmp -s "${toml}" "${backup}" || bad "an emptied file was not restored"
  helper set-first-admin "${toml}" urn:2 urn:1
  is "the other first admin" "$(sed -n 2,3p "${toml}")" "$(printf 'trusted_roots = ["urn:2"]\nbootstrap_admin_urn = "urn:2"')"
  echo 'x = 1' >"${backup}"
  helper roots-restore "${toml}" "${backup}"
  exits 1
}
check "the list of admins: read, change, restore" admin_list

first_admin_of_the_domain() {
  local own='{"urn":"urn:own","is_bootstrap":true}' first='{"urn":"urn:first"}' other='{"urn":"urn:other","has_active_admin_vouch":true}'
  find_first() { OUT="$(printf '{"roots":[%s]}' "$1" | "${PYTHON}" -I "${PACKAGING}/scripts/dds-helper.py" find-first-admin urn:own)"; }
  find_first "${own},${first},${other}"
  is "first admin" "${OUT}" urn:first
  # Nobody, or two that nobody approved: better no answer than a wrong one.
  find_first "${own},${other}"
  is "without a first admin" "${OUT}" ""
  find_first "${own},${first},{\"urn\":\"urn:x\"}"
  is "with two" "${OUT}" ""
}
check "the first admin of the domain is found only when it is certain" first_admin_of_the_domain

errors() {
  OUT="$(printf '{"error":"already_enrolled","message":"Jane is registered\n already."}' | "${PYTHON}" -I "${PACKAGING}/scripts/dds-helper.py" error-text)"
  OUT="$(printf '{"error":"already_enrolled","message":"Jane is registered already."}' | "${PYTHON}" -I "${PACKAGING}/scripts/dds-helper.py" error-text)"
  is "with a message" "${OUT}" "Jane is registered already."
  OUT="$(printf '{"error":"not_authorized"}' | "${PYTHON}" -I "${PACKAGING}/scripts/dds-helper.py" error-text)"
  is "with a code" "${OUT}" "This action needs administrator rights. Run it with sudo."
  OUT="$(printf 'oops' | "${PYTHON}" -I "${PACKAGING}/scripts/dds-helper.py" error-text)"
  is "without anything" "${OUT}" "The DDS service refused the request."
}
check "answers of the node become sentences" errors

key_kinds() {
  local kind file="${SANDBOX}/tmp/k"
  for kind in 01:none 02:passphrase 03:security-key 04:none 05:passphrase; do
    printf "\\xa2\\x61v\\x${kind%%:*}\\x63key" >"${file}"
    helper key-kind "${file}"
    is "kind ${kind%%:*}" "${OUT}" "${kind#*:}"
  done
  helper key-kind /nowhere
  is "no file" "${OUT}" unknown
}
check "how the domain key is protected" key_kinds

local_admin_states() {
  local a="${SANDBOX}/tmp/a" r="${SANDBOX}/tmp/r"
  echo '[{"label": "me", "urn": "urn:m"}, {"label": "old"}]' >"${a}"
  states() { "${PYTHON}" -I "${PACKAGING}/scripts/dds-helper.py" local-admins "${a}" "${r}" | cut -f3 | tr '\n' ' '; }
  echo '{"roots": []}' >"${r}"
  is "not in the list" "$(states)" "pending unknown "
  # Version 1.8.4 made an admin of a joined machine the first admin there.
  echo '{"roots": [{"urn": "urn:m", "is_bootstrap": true, "has_active_admin_vouch": false}]}' >"${r}"
  is "real first admin" "$(states)" "trusted unknown "
  is "own first admin on a joined machine" "$(export DDS_OWN_FIRST_ADMIN=urn:m; states)" "here-only unknown "
  echo '{"roots": [{"urn": "urn:m", "is_bootstrap": true, "has_active_admin_vouch": true}]}' >"${r}"
  is "the same, approved" "$(export DDS_OWN_FIRST_ADMIN=urn:m; states)" "trusted unknown "
  echo '{"roots": [{"urn": "urn:m", "has_active_admin_vouch": true}]}' >"${r}"
  is "approved" "$(export DDS_READY_ADMIN=urn:m; states)" "trusted unknown "
  is "approved, but without rights" "$(states)" "no-rights unknown "
}
check "whose approvals count" local_admin_states

accounts() {
  "${PYTHON}" -I - "${PACKAGING}/scripts/dds-helper.py" <<'PY' || bad "account rules"
import importlib.util, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("h", sys.argv[1])
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)
def go(action, old, **changes):
    entries = [dict({"username": "a", "action": x}, **f) for x, f in old]
    new = h.account_entries("a", action, entries, changes)
    return [e["action"] for e in new], new[-1]
full = {"shell": "/bin/zsh", "claim_subject_urn": "urn:b"}
cases = [
    # an account this policy did not create is only changed, never created
    ("Modify", [], ["Modify"]),
    ("Enable", [], ["Enable"]),
    ("Enable", [("Disable", {})], ["Enable"]),
    ("Create", [("Modify", full)], ["Create", "Modify"]),
    ("Create", [("Delete", {})], ["Create"]),
    # machines that join later still have to get the account
    ("Modify", [("Create", full)], ["Create", "Modify"]),
    ("Modify", [("Create", full), ("Modify", full), ("Enable", full)], ["Create", "Modify", "Enable"]),
    ("Enable", [("Disable", full)], ["Create", "Modify", "Enable"]),
    # sign-in is allowed by any entry but these
    ("Disable", [("Create", full), ("Modify", full)], ["Disable"]),
    ("Delete", [("Create", full)], ["Delete"]),
]
for action, old, want in cases:
    got, last = go(action, old)
    assert got == want, (action, old, got)
    if action == "Delete":
        assert set(last) == {"username", "action"}, last
    elif old and old[0][1] and action != "Create":
        assert last["shell"] == "/bin/zsh" and last["claim_subject_urn"] == "urn:b", last
_, last = go("Modify", [("Create", full)], claim_subject_urn=None, shell="/bin/sh")
assert "claim_subject_urn" not in last and last["shell"] == "/bin/sh", last
PY
}
check "account entries for every action" accounts

finish
