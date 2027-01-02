#!/usr/bin/env bash
# A phone joins a domain: the real dds-node on an Android emulator, and one
# on this computer that started the domain. The phone makes its own keys and
# hands over only public values; the domain key never reaches it. Then both
# learn from each other, the phone goes on alone, and it must hear of a
# removal that happened while it was off.
#
#   join-test.sh
#   ANDROID_SERIAL=<emulator-NNNN>        default: the only one that runs
#   DDS_BIN=<folder with dds, dds-node>   default: target/debug
#   DDS_ANDROID_BIN=<the same for Android>
#                                         default: target/aarch64-linux-android/release
#   KEEP=1                                leaves the files of both in place
#
# The node runs as the user "shell", without root. That is not the sandbox of
# an app, which has other rules. One of them matters here: "shell" may not
# create a Unix socket in its folder (SELinux). So the API of the phone is on
# 127.0.0.1 inside the emulator, open to every app there while the test runs.
# An app must use a socket in its private folder instead. Everything on the
# emulator is in one folder below /data/local/tmp; no setting is changed.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
DDS_BIN="${DDS_BIN:-${ROOT}/target/debug}"
DDS_ANDROID_BIN="${DDS_ANDROID_BIN:-${ROOT}/target/aarch64-linux-android/release}"
for file in "${DDS_BIN}/dds" "${DDS_BIN}/dds-node" "${DDS_ANDROID_BIN}/dds-node"; do
  [[ -x "${file}" ]] || { echo "Not found: ${file}. See README.md for how to build it." >&2; exit 2; }
done
ADB="$(command -v adb || echo "${ANDROID_HOME:-${HOME}/Library/Android/sdk}/platform-tools/adb")"
SERIAL="${ANDROID_SERIAL:-$("${ADB}" devices | awk '$1 ~ /^emulator-/ && $2 == "device" { print $1 }')}"
# 10.0.2.2, this computer as the phone sees it, exists only on an emulator.
[[ "${SERIAL}" =~ ^emulator-[0-9]+$ ]] || { echo "This needs exactly one running emulator, or ANDROID_SERIAL. Found: ${SERIAL:-none}" >&2; exit 2; }

# shellcheck source=../../linux/e2e/two-admins-lib.sh
. "${ROOT}/platform/linux/e2e/two-admins-lib.sh"

PHONE="/data/local/tmp/dds-join-test.$$"
PHONE_API="$((20000 + RANDOM % 10000))"
phone() { "${ADB}" -s "${SERIAL}" shell "cd ${PHONE} || exit 1; $1" </dev/null; }
phone_start() {
  # Nothing of the node may hold on to the connection, or adb waits for it.
  phone "DDS_NODE_PASSPHRASE='only for this test' HOME=${PHONE} nohup ./dds-node run dds.toml >>node.log 2>&1 </dev/null & echo \$! >node.pid"
  wait_up phone
}
phone_stop() {
  # shellcheck disable=SC2016
  phone '[ -f node.pid ] || exit 0; pid=$(cat node.pid); kill $pid 2>/dev/null; while kill -0 $pid 2>/dev/null; do sleep 0.1; done; rm node.pid'
}
finish() {
  phone_stop
  "${ADB}" -s "${SERIAL}" forward --remove "localfilesystem:${WORK}/phone/D/dds.sock" 2>/dev/null
  if [[ -n "${KEEP:-}" ]]; then echo "Kept on ${SERIAL}: ${PHONE}"; else "${ADB}" -s "${SERIAL}" shell "rm -rf ${PHONE}" </dev/null; fi
  cleanup
}
trap finish EXIT

WRONG=0
wrong() { WRONG=$((WRONG + 1)); echo "WRONG: $*"; }
step() { echo "- $*"; }
give_up() { echo "$*"; echo "--- phone"; phone 'tail -n 25 node.log' 2>/dev/null; echo "--- computer"; tail -n 10 "${WORK}/one/node.log"; exit 1; }
value() { awk -v name="$1:" '$1 == name { print $2; exit }'; }

status() { api "$1" /v1/status | read_json "d[\"$2\"]"; }
# linked MACHINE: another node is connected and has passed the admission check.
linked() { [[ "$(status "$1" admitted_peers)" -ge 1 ]] 2>/dev/null; }
is_state() { [[ "$(state "$1" "$2")" == "$3" ]]; }
has_device() { api "$1" /v1/devices | grep -qF "$2"; }
# person NAME: registered on the computer and approved there. Prints the URN.
person() {
  local urn
  urn="$(on one dds-fido2 new-user --label "$1" --display-name "$1 Test" | value urn)"
  on one dds-fido2 vouch --label peter --subject-urn "${urn}" --purpose dds:session >/dev/null || return 1
  echo "${urn}"
}
remove() { on one dds-fido2 revoke-vouch --label peter --subject-urn "$1" --purpose dds:session >/dev/null; }
# expect SECONDS WHAT COMMAND...
expect() {
  local seconds="$1" what="$2" begin="${SECONDS}"
  shift 2
  if within "${seconds}" "$@"; then echo "    ${what} (after $((SECONDS - begin)) s)"; else wrong "not within ${seconds} s: ${what}"; fi
}

step "the computer starts a domain and approves ann"
machine one linux
first_machine one || give_up "the computer's node did not start"
FIRST="$(admin_of one)"
ANN="$(person ann)" || give_up "ann was not approved"

step "the phone makes its keys; the computer issues its certificate"
"${ADB}" -s "${SERIAL}" shell "mkdir -m 700 ${PHONE}" </dev/null
"${ADB}" -s "${SERIAL}" push "${DDS_ANDROID_BIN}/dds-node" "${PHONE}/" >/dev/null 2>&1 || give_up "no room on the emulator?"
KEYS="$(phone "export DDS_NODE_PASSPHRASE='only for this test'; ./dds-node gen-node-key --data-dir node && ./dds-node provision-admission-key --data-dir node" 2>&1)"
PEER="$(value peer_id <<<"${KEYS}")"
KEM="$(value kem_pubkey_hex <<<"${KEYS}")"
PROOF="$(value pubkey_hex <<<"${KEYS}")"
[[ -n "${PEER}" && -n "${KEM}" && -n "${PROOF}" ]] || give_up "the phone made no keys: ${KEYS}"
mkdir -p "${WORK}/phone/D"
echo "${WORK}/phone/D" >"${WORK}/phone/data"
DDS_DOMAIN_PASSPHRASE="${DOMAIN_PASSPHRASE}" on one dds-node admit --domain-key "$(node_data one)/domain_key.bin" --domain "$(node_data one)/domain.toml" \
  --peer-id "${PEER}" --kem-pubkey "${KEM}" --admission-pubkey "${PROOF}" --ttl-days 30 --out "${WORK}/phone/admission.cbor" >"${WORK}/phone/admit.log" 2>&1 ||
  give_up "no certificate: $(cat "${WORK}/phone/admit.log")"
cat >"${WORK}/phone/dds.toml" <<TOML
data_dir = "${PHONE}/node"
org_hash = "acme"
trusted_roots = ["${FIRST}"]
bootstrap_admin_urn = "${FIRST}"

[network]
listen_addr = "/ip4/0.0.0.0/tcp/0"
bootstrap_peers = ["/ip4/10.0.2.2/tcp/$(cat "${WORK}/one/port")/p2p/$(status one peer_id)"]
mdns_enabled = false
api_addr = "127.0.0.1:${PHONE_API}"

[network.api_auth]
trust_loopback_tcp_admin = true

$(printf '[domain]\n'; grep -E '^(name|id|pubkey|pq_pubkey) ' "$(node_data one)/domain.toml")
admission_path = "${PHONE}/node/admission.cbor"
audit_log_enabled = false
TOML
"${ADB}" -s "${SERIAL}" push "${WORK}/phone/dds.toml" "${PHONE}/" >/dev/null 2>&1
"${ADB}" -s "${SERIAL}" push "${WORK}/phone/admission.cbor" "${PHONE}/node/" >/dev/null 2>&1
"${ADB}" -s "${SERIAL}" forward "localfilesystem:${WORK}/phone/D/dds.sock" "tcp:${PHONE_API}" >/dev/null

step "the phone joins"
phone_start || give_up "the phone's node did not start"
[[ "$(status phone peer_id)" == "${PEER}" ]] || wrong "the phone has another ID than in its certificate"
expect 30 "the phone accepts the computer" linked phone
expect 30 "the computer accepts the phone" linked one
trusts phone "${FIRST}" || wrong "the phone does not trust the first admin"
expect 30 "the phone knows ann, approved before it joined" is_state phone "${ANN}" approved

step "news goes both ways"
BOB="$(person bob)" || wrong "bob was not approved"
expect 90 "bob, approved just now, arrives on the phone" is_state phone "${BOB}" approved
DDS_NODE_URL="unix:${WORK}/phone/D/dds.sock" "${DDS_BIN}/dds" enroll device --label phone --device-id "emulator-$$" --hostname "phone-$$" --os Android \
  --os-version "$(phone 'getprop ro.build.version.release')" >/dev/null || wrong "the phone could not register itself"
expect 90 "the phone's registration arrives on the computer" has_device one "phone-$$"

step "without the computer the phone still knows who is approved"
on one service stop
is_state phone "${ANN}" approved || wrong "ann is not known offline"
phone_stop
on one service start
wait_up one || give_up "the computer's node did not start again"

step "ann is removed while the phone is off, and the phone comes back without a connection"
remove "${ANN}" || wrong "ann could not be removed"
on one service stop
phone_start || give_up "the phone's node did not start again"
[[ "$(status phone peer_id)" == "${PEER}" ]] || wrong "after a restart the phone has another ID"
# It cannot know better yet. How long an app may rely on such old knowledge
# is not decided; when it is, this is the line to change.
is_state phone "${ANN}" approved || wrong "offline, the phone says that ann is '$(state phone "${ANN}")'"
# Long enough for the phone's first attempt to connect to run out. From then
# on it tries again every 30 seconds.
sleep 12
is_state phone "${ANN}" approved || wrong "offline, the phone forgot ann"
on one service start
wait_up one || give_up "the computer's node did not start again"
expect 90 "connected again, the phone hears that ann was removed" is_state phone "${ANN}" removed
is_state phone "${BOB}" approved || wrong "bob is not approved on the phone any more"

if [[ ${WRONG} -eq 0 ]]; then echo "OK (Android $(phone 'getprop ro.build.version.release'), ${SERIAL})"; else
  echo "${WRONG} wrong"
  echo "--- phone"
  phone 'tail -n 40 node.log'
  exit 1
fi
