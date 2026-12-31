# shellcheck shell=bash
# Test support for the Linux operator commands. Sourced by test_*.sh.
#
# Each test works in its own sandbox: the real scripts, installed by the
# real install-files.sh into a temporary folder, with the fixed paths
# (/var/lib/dds, /usr/bin/dds..., /etc/dds) rewritten to point there. PATH
# holds only fakes for the outside world (see fake.py) and links to a few
# plain tools, so nothing on the machine that runs the tests can be
# reached. Works with bash 3.2 (macOS) and later.
# shellcheck disable=SC2034  # variables are used by the tests

set -uo pipefail

TESTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKAGING="$(cd "${TESTS}/../packaging" && pwd)"
PYTHON="$(command -v python3)"
FAKES="curl sleep hostname logger journalctl"
TOOLS="awk base64 basename bash cat chmod cp cut date dd dirname env find grep head id install ln ls mkdir mktemp mv ps rm sed sh sort tail tee touch tr uname wc"

PASSED=0
FAILED=0
PROBLEMS=0
OUT=""
RC=0

# One folder per test file and kind of machine. The programs in it are used
# by all tests of the file (macOS inspects every new program for a while on
# its first start); everything a test can change is made new for each test.
BOXES="$(mktemp -d "${TMPDIR:-/tmp}/ddst.XXXXXX")"
trap 'rm -rf "${BOXES}"' EXIT

# new_sandbox systemd|openrc
new_sandbox() {
  SANDBOX="${BOXES}/$1"
  export SANDBOX
  DATA="${SANDBOX}/var/lib/dds"
  NODE="${DATA}/node"
  [[ -d "${SANDBOX}/usr" ]] || install_programs "$1"
  rm -rf "${SANDBOX}/var" "${SANDBOX}/etc" "${SANDBOX}/dev" "${SANDBOX}/tmp" "${SANDBOX}/fakes" "${SANDBOX}/run" \
    "${SANDBOX}/state.json" "${SANDBOX}/reached"
  mkdir -p "${NODE}" "${SANDBOX}/dev" "${SANDBOX}/tmp" "${SANDBOX}/fakes"
  cp -R "${SANDBOX}/etc-clean" "${SANDBOX}/etc"
  # Links, so that a test can take a command away.
  ln -s "${SANDBOX}"/fakes-all/* "${SANDBOX}/fakes/"
  : >"${SANDBOX}/dev/tpm0"
  : >"${SANDBOX}/calls.log"
}

install_programs() {
  local init="$1" name file all="${SANDBOX}/fakes-all"
  mkdir -p "${all}" "${SANDBOX}/tools" "${SANDBOX}/agent"

  local fakes="${FAKES} systemctl"
  [[ "${init}" == "openrc" ]] && fakes="${FAKES/ journalctl/} rc-service rc-update crontab"
  for name in ${fakes} dds-node dds dds-fido2; do
    printf '#!/bin/sh\nexec "%s" -I "%s/fake.py" %s "$@"\n' "${PYTHON}" "${TESTS}" "${name}" >"${all}/${name}"
    chmod +x "${all}/${name}"
  done
  for name in ${TOOLS}; do ln -s "$(command -v "${name}")" "${SANDBOX}/tools/${name}"; done
  ln -s "${PYTHON}" "${SANDBOX}/tools/python3"
  cp "${all}/dds" "${SANDBOX}/agent/DdsPolicyAgent.Linux"

  "${PACKAGING}/install-files.sh" --root "${SANDBOX}" --init "${init}" --node "${all}/dds-node" \
    --cli "${all}/dds" --fido2 "${all}/dds-fido2" --agent-dir "${SANDBOX}/agent" || exit 1
  rm -f "${all}/dds" "${all}/dds-node" "${all}/dds-fido2"
  mv "${SANDBOX}/etc" "${SANDBOX}/etc-clean"

  # Rewrite the fixed paths, and let the scripts think they run as root.
  for file in "${SANDBOX}"/usr/bin/dds-* "${SANDBOX}"/usr/local/sbin/dds-* "${SANDBOX}/usr/share/dds/dds-common.sh"; do
    [[ -L "${file}" ]] && continue
    case "${file}" in */dds-node | */dds-fido2) continue ;; esac
    sed -e "s#/var/lib/dds#${DATA}#g" -e "s#/usr/bin/dds#${SANDBOX}/usr/bin/dds#g" \
      -e "s#/usr/share/d#${SANDBOX}/usr/share/d#g" -e "s#/usr/local/sbin/dds#${SANDBOX}/usr/local/sbin/dds#g" \
      -e "s#/etc/dds#${SANDBOX}/etc/dds#g" -e "s#/etc/init.d#${SANDBOX}/etc/init.d#g" \
      -e "s#/run/openrc#${SANDBOX}/run/openrc#g" -e "s#/dev/tpm#${SANDBOX}/dev/tpm#g" -e "s#\\\$EUID -eq 0#\${TEST_EUID:-0} -eq 0#" \
      -e "s#i < 60#i < 4#" "${file}" >"${SANDBOX}/rewritten"
    cat "${SANDBOX}/rewritten" >"${file}"
  done
}

# Replaces the current shell; in_sandbox is the normal way.
enter_sandbox() { exec env -i PATH="${SANDBOX}/fakes:${SANDBOX}/tools" HOME="${SANDBOX}" TMPDIR="${SANDBOX}/tmp" \
  SANDBOX="${SANDBOX}" TEST_EUID="${TEST_EUID:-0}" ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"} "$@"; }
in_sandbox() { (enter_sandbox "$@"); }
EXTRA_ENV=()

# run COMMAND [ARG...] with the answers in ANSWERS (one per line).
# Afterwards OUT holds everything it printed and RC its exit code.
run() {
  local path="${SANDBOX}/usr/bin/$1"
  [[ -e "${path}" ]] || path="${SANDBOX}/usr/local/sbin/$1"
  shift
  OUT="$(printf '%s' "${ANSWERS:-}" | in_sandbox "${path}" "$@" 2>&1)"
  RC=$?
}

# answers LINE...: what the person types, in order.
answers() { ANSWERS="$(printf '%s\n' "$@"; echo x)"; ANSWERS="${ANSWERS%x}"; }

# state 'PYTHON': change the fake node, for example state 's["connected"] = 2'
state() {
  "${PYTHON}" -I - "${SANDBOX}/state.json" "$1" <<'PY'
import json, os, sys
path, code = sys.argv[1:]
s = json.load(open(path)) if os.path.exists(path) else {}
s.setdefault("fail", []); s.setdefault("hang", [])
exec(code)
json.dump(s, open(path, "w"), indent=1)
PY
}

# look 'PYTHON expression' on the state of the fake node.
look() { "${PYTHON}" -I -c 'import json, sys; s = json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "${SANDBOX}/state.json" "$1"; }

calls() { cat "${SANDBOX}/calls.log"; }
api_socket() { (cd "${DATA}" && "${PYTHON}" -I -c 'import socket; socket.socket(socket.AF_UNIX).bind("dds.sock")'); }

# --------------------------------------------------------------- the checks

bad() {
  PROBLEMS=$((PROBLEMS + 1))
  echo "    WRONG: $*"
}
says() { [[ "${OUT}" == *"$1"* ]] || bad "the output does not contain: $1"; }
never_says() { [[ "${OUT}" != *"$1"* ]] || bad "the output contains: $1"; }
exits() { [[ "${RC}" == "$1" ]] || bad "exit code ${RC}, expected $1"; }
called() { calls | grep -qF -- "$1" || bad "was not called: $1"; }
never_called() { ! calls | grep -qF -- "$1" || bad "was called: $1"; }
is() { [[ "$2" == "$3" ]] || bad "$1 is '$2', expected '$3'"; }
exists() { [[ -e "$1" ]] || bad "missing: ${1#"${SANDBOX}"}"; }
gone() { [[ ! -e "$1" ]] || bad "still there: ${1#"${SANDBOX}"}"; }

# check "what is tested" FUNCTION [systemd|openrc]
check() {
  local before=${PROBLEMS}
  EXTRA_ENV=()
  TEST_EUID=0
  ANSWERS=""
  OUT=""
  new_sandbox "${3:-systemd}"
  "$2"
  if [[ ${PROBLEMS} -eq ${before} ]]; then
    PASSED=$((PASSED + 1))
    echo "ok    $1"
  else
    FAILED=$((FAILED + 1))
    echo "FAIL  $1"
    printf '%s\n' "${OUT}" | sed 's/^/    | /'
  fi
}

finish() {
  echo "# ${PASSED} passed, ${FAILED} failed"
  [[ ${FAILED} -eq 0 ]]
}

# --------------------------------------------------------- ready-made nodes

ADMIN_A="urn:vouchsafe:admin.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
JANE="urn:vouchsafe:jsmith.1111111111111111111111111111111111111111"
BOB="urn:vouchsafe:bob.2222222222222222222222222222222222222222"

add_people() {
  state "s['users'] = [
    {'subject_urn': '${ADMIN_A}', 'display_name': 'DDS Administrator', 'vouched': False, 'revoked': False, 'is_admin': True},
    {'subject_urn': '${JANE}', 'display_name': 'Jane Smith', 'vouched': False, 'revoked': False},
    {'subject_urn': '${BOB}', 'display_name': 'Bob Brown', 'vouched': True, 'revoked': False}]"
}

add_machines() {
  state "s['devices'] = [
    {'device_urn': 'urn:vouchsafe:box1.d1', 'hostname': 'box1', 'os': 'Linux', 'os_version': 'Debian 12', 'tags': ['bootstrap-node'], 'org_unit': 'acme', 'enrolled_at': 1700000000, 'is_self': True},
    {'device_urn': 'urn:vouchsafe:box2.d2', 'hostname': 'box2', 'os': 'Linux', 'os_version': 'Debian 12', 'tags': ['joined-node'], 'org_unit': 'acme', 'enrolled_at': 1700000000, 'is_self': False},
    {'device_urn': 'urn:vouchsafe:mac.d3', 'hostname': 'mac', 'os': 'macOS', 'os_version': '15', 'tags': [], 'enrolled_at': 1700000000, 'is_self': False}]"
}

# write_toml ADMIN-LINES
write_toml() {
  printf 'data_dir = "%s"\norg_hash = "acme"\n%s\n\n[domain]\nname = "acme.corp"\nid = "dds-dom:abc"\npubkey = "aa11"\npq_pubkey = "bb22"\n' \
    "${NODE}" "$1" >"${DATA}/dds.toml"
  printf 'name = "acme.corp"\nid = "dds-dom:abc"\npubkey = "aa11"\npq_pubkey = "bb22"\n' >"${NODE}/domain.toml"
  echo "pq_kem_pubkey" >"${NODE}/admission.cbor"
}

start_node() { in_sandbox "$(command -v env)" "${SANDBOX}/fakes/$([[ -e "${SANDBOX}/fakes/systemctl" ]] && echo systemctl || echo rc-service)" \
  "$([[ -e "${SANDBOX}/fakes/systemctl" ]] && echo restart || echo dds-node)" "$([[ -e "${SANDBOX}/fakes/systemctl" ]] && echo dds-node.service || echo restart)"; }

# agent_config [AUDIT-ONLY]: settings of a policy agent that is set up.
agent_config() {
  printf '{\n  "DdsPolicyAgent": {\n    "DeviceUrn": "urn:x",\n    "PinnedNodePubkeyB64": "UFVCS0VZ",\n    "AuditOnly": %s\n  }\n}\n' \
    "${1:-false}" >"${SANDBOX}/etc/dds/policy-agent.json"
}

store_admin() { # LABEL URN
  mkdir -p "${NODE}/admin_keys"
  "${PYTHON}" -I - "${DATA}/admin-credentials.json" "${NODE}/admin_keys" "$1" "$2" <<'PY'
import hashlib, json, os, sys
store, keys, label, urn = sys.argv[1:]
admins = json.load(open(store)) if os.path.exists(store) else []
admins.append({"label": label, "urn": urn, "credential_id": "x", "created_at": 1})
json.dump(admins, open(store, "w"))
open(keys + "/" + hashlib.sha256(urn.encode()).hexdigest() + ".key", "w").close()
PY
}

# The first machine of a domain, with its first admin.
first_machine() {
  write_toml "trusted_roots = [\"${ADMIN_A}\"]
bootstrap_admin_urn = \"${ADMIN_A}\""
  printf '\xa2\x61v\x01\x63key\x41\x00' >"${NODE}/domain_key.bin"
  printf 'DOMAIN_NAME=acme.corp\nORG_HASH=acme\nDEVICE_URN=urn:x\nADMIN_URN=%s\n' "${ADMIN_A}" >"${DATA}/bootstrap.env"
  store_admin peter "${ADMIN_A}"
  agent_config
  add_people
  add_machines
  start_node
}

# A machine that joined. It trusts the first admin but has no admin itself.
joined_machine() {
  write_toml "trusted_roots = [
  \"${ADMIN_A}\", # first admin
]
bootstrap_admin_urn = \"${ADMIN_A}\""
  agent_config
  add_people
  add_machines
  start_node
}

# A joined machine on which version 1.8.4 made the admin ADMIN_B: it took the
# place of the first admin of the domain. No other admin approves it.
ADMIN_B="urn:vouchsafe:admin.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
machine_of_184() {
  joined_machine
  write_toml "trusted_roots = [\"${ADMIN_B}\", \"${ADMIN_A}\"]
bootstrap_admin_urn = \"${ADMIN_B}\""
  store_admin box1-admin "${ADMIN_B}"
  state "s['users'].append({'subject_urn': '${ADMIN_B}', 'display_name': 'DDS Administrator', 'vouched': False, 'revoked': False})"
  start_node
}
