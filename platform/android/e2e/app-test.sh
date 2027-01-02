#!/usr/bin/env bash
# The app on an Android emulator, from joining a domain to leaving it, against a
# domain on this computer that is reached over HTTPS only: the computer's node
# listens with a plain WebSocket on 127.0.0.1, tls-proxy.py stands in for the
# tunnel with a certificate of a test authority, and the phone dials
# /dns4/localhost/tcp/<port>/wss through "adb reverse", so that Android itself
# looks the name up. The screens are driven by the instrumented test
# (app/src/androidTest); this script does what happens on the computer, between
# and during its steps.
#
#   app-test.sh
#   ANDROID_SERIAL=<emulator-NNNN>        default: the only one that runs
#   DDS_BIN=<folder with dds, dds-node>   default: target/debug
#   SHOTS=<folder>                        keeps a picture of each main screen,
#                                         taken by the emulator console
#   KEEP=1                                leaves the computer's files in place
#   DDS_CLEAR=1                           also when the app has joined a domain
#
# Build first: (cd platform/android && ./gradlew assembleDebug assembleDebugAndroidTest)
#
# The data of com.dds.android on the emulator is erased, before and after.
# Nothing else on it is touched and none of its settings are changed. The test
# allows the app's notifications when Android asks for them.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "${HERE}/../../.." && pwd)"
DDS_BIN="${DDS_BIN:-${ROOT}/target/debug}"
APKS="${ROOT}/platform/android/app/build/outputs/apk"
APP_APK="${APKS}/debug/app-debug.apk"
TEST_APK="${APKS}/androidTest/debug/app-debug-androidTest.apk"
for file in "${DDS_BIN}/dds" "${DDS_BIN}/dds-node" "${APP_APK}" "${TEST_APK}"; do
  [[ -f "${file}" ]] || { echo "Not found: ${file}. See README.md for how to build it." >&2; exit 2; }
done
ADB="$(command -v adb || echo "${ANDROID_HOME:-${HOME}/Library/Android/sdk}/platform-tools/adb")"
SERIAL="${ANDROID_SERIAL:-$("${ADB}" devices | awk '$1 ~ /^emulator-/ && $2 == "device" { print $1 }')}"
[[ "${SERIAL}" =~ ^emulator-[0-9]+$ ]] || { echo "This needs exactly one running emulator, or ANDROID_SERIAL. Found: ${SERIAL:-none}" >&2; exit 2; }

# shellcheck source=../../linux/e2e/two-admins-lib.sh
. "${ROOT}/platform/linux/e2e/two-admins-lib.sh"

PKG=com.dds.android
adb_() { "${ADB}" -s "${SERIAL}" "$@"; }
# in_app COMMAND: in the app's private folder. No single quotes in COMMAND.
in_app() { adb_ shell "run-as ${PKG} sh -c '$1'" </dev/null; }

PROXY_PID="" PROXY_PORT="" PHASE="" PHASE_PID="" OURS=""
finish() {
  [[ -n "${PHASE_PID}" ]] && kill "${PHASE_PID}" 2>/dev/null
  if [[ -n "${OURS}" ]]; then
    adb_ shell am force-stop "${PKG}" </dev/null
    adb_ shell pm clear "${PKG}" </dev/null >/dev/null
    adb_ uninstall "${PKG}.test" >/dev/null 2>&1
  fi
  [[ -n "${PROXY_PORT}" ]] && adb_ reverse --remove "tcp:${PROXY_PORT}" >/dev/null 2>&1
  [[ -n "${PROXY_PID}" ]] && { kill "${PROXY_PID}" && wait "${PROXY_PID}"; } 2>/dev/null
  cleanup
}
trap finish EXIT

WRONG=0
wrong() { WRONG=$((WRONG + 1)); echo "WRONG: $*"; }
step() { echo "- $*"; }
give_up() {
  echo "$*"
  if [[ -n "${PHASE}" ]]; then
    echo "--- the step on the phone"
    grep -v '^[[:space:]]*at ' "${WORK}/${PHASE}.log" 2>/dev/null | head -n 30
    echo "--- the phone's node"
    in_app 'tail -n 30 no_backup/node/node.log' 2>/dev/null
  fi
  echo "--- the computer's node"
  tail -n 15 "${WORK}/one/node.log" 2>/dev/null
  echo "--- the proxy"
  tail -n 10 "${WORK}/proxy.log" 2>/dev/null
  exit 1
}

status() { api "$1" /v1/status | read_json "d[\"$2\"]"; }
linked() { [[ "$(status "$1" admitted_peers)" -ge 1 ]] 2>/dev/null; }
alone() { [[ "$(status "$1" admitted_peers)" -eq 0 ]] 2>/dev/null; }
is_state() { [[ "$(state "$1" "$2")" == "$3" ]]; }
has_device() { api "$1" /v1/devices | grep -qF "$2"; }
# account NAME URN: the computer holds the policy of the Windows account.
account() {
  [[ "$(api one "/v1/policy/current?platform=windows&policy_id=windows%2Fclaim%2F$1" |
    read_json 'd["found"] and d["document"]["windows"]["local_accounts"][0]["claim_subject_urn"] == a[0]' "$2")" == True ]]
}
# expect SECONDS WHAT COMMAND...
expect() {
  local seconds="$1" what="$2" begin="${SECONDS}"
  shift 2
  if within "${seconds}" "$@"; then echo "    ${what} (after $((SECONDS - begin)) s)"; else wrong "not within ${seconds} s: ${what}"; fi
}

# ---- the steps of the test on the phone ----

# phase METHOD [ARGUMENT...]: starts one step of the test.
phase() {
  PHASE="$1"
  shift
  in_app 'mkdir -p cache/e2e && rm -f cache/e2e/wait-* cache/e2e/go-* cache/e2e/shot' || give_up "the app's folder cannot be written"
  [[ -n "${SHOTS:-}" ]] && set -- -e shots 1 "$@"
  adb_ shell am instrument -w -e class "${PKG}.e2e.AppE2eTest#${PHASE}" -e dds_e2e 1 "$@" \
    "${PKG}.test/androidx.test.runner.AndroidJUnitRunner" </dev/null >"${WORK}/${PHASE}.log" 2>&1 &
  PHASE_PID=$!
}
# reached NAME: waits until the step waits there, and sets SAID to what it says.
reached() {
  while ! in_app "test -f cache/e2e/wait-$1 && echo y" 2>/dev/null | grep -q y; do
    if ! kill -0 "${PHASE_PID}" 2>/dev/null; then give_up "the step ${PHASE} ended before $1"; fi
    picture
    sleep 0.3
  done
  sleep 0.2
  SAID="$(in_app "cat cache/e2e/wait-$1")"
}
# release NAME [VALUE]: lets the step go on.
release() { in_app "echo ${2:-ok} >cache/e2e/go-$1"; }
ended() {
  while kill -0 "${PHASE_PID}" 2>/dev/null; do
    picture
    sleep 0.3
  done
  wait "${PHASE_PID}"
  PHASE_PID=""
  grep -q '^OK (1 test)' "${WORK}/${PHASE}.log" || give_up "the step ${PHASE} failed"
  PHASE=""
}
# Takes the picture the step asks for, if it does. Only while the app, or
# Android's question about its notifications, is in front: no other app is shown.
picture() {
  [[ -n "${SHOTS:-}" ]] || return 0
  local name windows
  name="$(in_app 'cat cache/e2e/shot 2>/dev/null' 2>/dev/null)"
  [[ "${name}" =~ ^[a-z0-9-]+$ ]] || return 0
  # Read whole first: grep that stops early would fail the pipe.
  windows="$(adb_ shell dumpsys window </dev/null)"
  # A menu is a window of its own with no package in its name: its app is the
  # focused one.
  if grep -Eq "mCurrentFocus=.*(${PKG}/|permissioncontroller)|mFocusedApp=.* ${PKG}/" <<<"${windows}"; then
    mkdir -p "${WORK}/shot" "${SHOTS}"
    adb_ emu screenrecord screenshot "${WORK}/shot" </dev/null >/dev/null 2>&1
    mv "${WORK}"/shot/*.png "${SHOTS}/${name}.png" 2>/dev/null || echo "    no picture of ${name}"
  else
    echo "    no picture of ${name}: another app is in front"
  fi
  in_app 'rm -f cache/e2e/shot'
}

# What Android's autofill service was asked about this app, as its history has
# it. It is empty, too, on a phone with no autofill service.
autofill_requests() {
  local dump
  dump="$(adb_ shell dumpsys autofill </dev/null)"
  grep -E "a=\{?${PKG}/" <<<"${dump}" | sort
}

# ---- the computer ----

step "the computer starts a domain, reached through a tunnel only"
machine one linux
first_machine one || give_up "the computer's node did not start"
on one service stop
WS_PORT="$(cat "${WORK}/one/port")"
PROXY_PORT="$(free_port)"

cat >"${WORK}/ca.cnf" <<'CNF'
[req]
distinguished_name = name
prompt = no
x509_extensions = authority
[name]
CN = DDS test authority
[authority]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
CNF
printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n' >"${WORK}/server.ext"
{
  openssl ecparam -name prime256v1 -genkey -noout -out "${WORK}/ca.key" &&
    openssl req -x509 -new -key "${WORK}/ca.key" -days 30 -config "${WORK}/ca.cnf" -out "${WORK}/ca.pem" &&
    openssl ecparam -name prime256v1 -genkey -noout -out "${WORK}/server.key" &&
    openssl req -new -key "${WORK}/server.key" -subj /CN=localhost -out "${WORK}/server.csr" &&
    openssl x509 -req -in "${WORK}/server.csr" -CA "${WORK}/ca.pem" -CAkey "${WORK}/ca.key" -set_serial 2 -days 30 \
      -extfile "${WORK}/server.ext" -out "${WORK}/server.pem"
} >"${WORK}/openssl.log" 2>&1 || give_up "no certificates: $(cat "${WORK}/openssl.log")"

python3 -I - "$(data one)/dds.toml" "${WS_PORT}" "${PROXY_PORT}" "${WORK}/ca.pem" <<'PY' || give_up "dds.toml"
import re, sys
path, node, proxy, authority = sys.argv[1:]
lines = 'listen_addr = "/ip4/127.0.0.1/tcp/%s/ws"\n' % node
lines += 'advertise_addrs = ["/dns4/localhost/tcp/%s/wss"]\n' % proxy
lines += 'tls_extra_ca_path = "%s"' % authority
text, found = re.subn(r"(?m)^listen_addr = .*$", lambda _: lines, open(path).read())
assert found == 1
open(path, "w").write(text)
PY
on one service start
wait_up one || give_up "the computer's node did not start again"
python3 -I "${HERE}/tls-proxy.py" "${PROXY_PORT}" "${WS_PORT}" "${WORK}/server.pem" "${WORK}/server.key" >"${WORK}/proxy.log" 2>&1 &
PROXY_PID=$!
within 10 grep -q '^listening' "${WORK}/proxy.log" || give_up "the proxy did not start"

# The only port of the computer's node: no peer port 4001, nothing over UDP.
NODE_PID="$(cat "${WORK}/one/node.pid")"
LISTENS="$(lsof -nP -a -p "${NODE_PID}" -iTCP -sTCP:LISTEN -Fn | sed -n 's/^n//p')"
[[ "${LISTENS}" == "127.0.0.1:${WS_PORT}" ]] || wrong "the computer's node listens on: ${LISTENS}"
[[ -z "$(lsof -nP -a -p "${NODE_PID}" -iUDP -Fn | sed -n 's/^n//p')" ]] || wrong "the computer's node uses UDP"
echo "    the computer listens on ws 127.0.0.1:${WS_PORT} only; the tunnel is https on ${PROXY_PORT}"

AUTOFILL_BEFORE="$(autofill_requests)"

step "the app is installed with no data"
adb_ install -r "${APP_APK}" </dev/null >"${WORK}/install.log" 2>&1 || give_up "the app could not be installed: $(cat "${WORK}/install.log")"
if [[ -z "${DDS_CLEAR:-}" ]] && in_app 'test -f no_backup/node/dds.toml && echo y' 2>/dev/null | grep -q y; then
  give_up "The app on ${SERIAL} has joined a domain. DDS_CLEAR=1 erases it."
fi
OURS=1
adb_ install -r -t "${TEST_APK}" </dev/null >"${WORK}/install.log" 2>&1 || give_up "the test could not be installed: $(cat "${WORK}/install.log")"
adb_ shell pm clear "${PKG}" </dev/null >/dev/null || give_up "the app's data could not be erased"
adb_ reverse "tcp:${PROXY_PORT}" "tcp:${PROXY_PORT}" >/dev/null || give_up "adb reverse failed"

step "the app's theme takes the kind of dialog Android 8 shows for a fingerprint"
phase p00_theThemeTakesAnAppCompatDialog
ended

step "the phone makes its request file"
phase p01_joinRequest
ended

step "the computer answers it with a join file"
adb_ exec-out run-as "${PKG}" cat cache/e2e/request.ddsreq </dev/null >"${WORK}/e2e-phone.ddsreq"
# The phase above checked that the screen shows the ID the file has.
PHONE_ID="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["peer_id"])' "${WORK}/e2e-phone.ddsreq")"
DDS_DOMAIN_PASSPHRASE="${DOMAIN_PASSPHRASE}" on one dds-node admit-device "${WORK}/e2e-phone.ddsreq" \
  --config "$(data one)/dds.toml" --out "${WORK}/e2e-phone.ddsjoin" --peer-id "${PHONE_ID}" >"${WORK}/admit.log" 2>&1 || give_up "admit-device: $(cat "${WORK}/admit.log")"
CODE="$(awk '$1 == "sha256:" { print $2 }' "${WORK}/admit.log")"
[[ "${#CODE}" == 64 ]] || give_up "admit-device printed no code: $(cat "${WORK}/admit.log")"
COMPUTER="$(status one peer_id)"
python3 -I - "${WORK}/e2e-phone.ddsjoin" "/dns4/localhost/tcp/${PROXY_PORT}/wss/p2p/${COMPUTER}" <<'PY' || wrong "the join file is not as expected"
import json, sys
file = json.load(open(sys.argv[1]))
assert file["bootstrap_peers"] == [sys.argv[2]], file["bootstrap_peers"]
assert "BEGIN CERTIFICATE" in file["tls_extra_ca_pem"] and "PRIVATE" not in file["tls_extra_ca_pem"]
PY
adb_ exec-in "run-as ${PKG} sh -c 'cat >cache/e2e/phone.ddsjoin'" <"${WORK}/e2e-phone.ddsjoin"

step "the phone compares the code, joins and registers itself"
phase p02_join -e code "${CODE}"
reached device
expect 60 "the computer knows the phone as a device" has_device one "${SAID}"
expect 30 "the computer has admitted the phone" linked one
release device
ended

step "jane registers her security key on the phone"
phase p03_register
reached person
JANE="${SAID}"
expect 60 "the computer sees jane, waiting" is_state one "${JANE}" waiting
release person
ended

step "the phone is made able to approve; the computer grants dds:admin"
phase p04_adminKey
reached admin
ADMIN="${SAID}"
expect 60 "the computer sees the phone's admin ID" is_state one "${ADMIN}" waiting
on one dds-fido2 vouch --label peter --subject-urn "${ADMIN}" --purpose dds:admin >/dev/null || wrong "dds:admin was not granted"
expect 30 "the computer holds the grant" promoted one "${ADMIN}"
release admin
ended

step "jane is approved on the phone"
phase p05_approve
reached approved
expect 30 "the computer sees jane approved" is_state one "${JANE}" approved
release approved
ended

step "the phone publishes a Windows account for jane"
phase p06_publishAccount
reached policy
expect 30 "the computer holds the account policy" account jane "${JANE}"
release policy
ended

step "jane is removed on the phone"
phase p07_offboard
reached removed
expect 60 "the computer sees jane removed" is_state one "${JANE}" removed
release removed
ended

step "status and replication check"
phase p08_status -e version "$(cat "${ROOT}/VERSION")"
reached connected
expect 30 "the computer is connected to the phone" linked one
release connected
ended

step "Stay connected: the app is left, the service goes on"
phase p09_stayConnected
reached background
# Past the 20 s for which the closed app still holds the node.
sleep 25
BOB="$(on one dds-fido2 new-user --label bob --display-name "Bob Test" | awk '$1 == "urn:" { print $2 }')"
on one dds-fido2 vouch --label peter --subject-urn "${BOB}" --purpose dds:session >/dev/null || wrong "bob was not approved"
expect 30 "the computer is still connected to the phone" linked one
release background "${BOB}"
ended

step "the same without the test: the app is opened and left"
expect 30 "the computer has lost the phone" alone one
adb_ shell am start -W -n "${PKG}/.MainActivity" </dev/null >/dev/null || wrong "the app did not open"
expect 60 "the opened app is connected" linked one
adb_ shell input keyevent KEYCODE_HOME </dev/null
sleep 40
services="$(adb_ shell dumpsys activity services "${PKG}/.bg.NodeService" </dev/null)"
grep -q 'isForeground=true' <<<"${services}" || wrong "40 s after the app was left, no service runs in the foreground"
linked one && echo "    40 s after the app was left the service holds the connection" || wrong "the connection is gone"
in_app 'cat no_backup/node/node.log' >"${WORK}/phone-node.log" 2>/dev/null

step "Android's autofill was never asked about what is typed in the app"
new="$(comm -13 <(printf '%s\n' "${AUTOFILL_BEFORE}") <(autofill_requests))"
if [[ -n "${new}" ]]; then
  wrong "autofill was asked about the app's fields, so a password manager can be offered a PIN: $(head -n 3 <<<"${new}")"
else
  echo "    no request for the app in Android's autofill history"
fi

step "the phone leaves the domain"
phase p10_leave
reached left
expect 30 "the computer has lost the phone" alone one
release left
ended

# Android looked the name up, and the tunnel was told the name.
grep -q "^request sni=localhost host=localhost:${PROXY_PORT} " "${WORK}/proxy.log" ||
  wrong "the proxy saw no connection for localhost: $(head -n 5 "${WORK}/proxy.log")"
echo "    through the tunnel: $(grep -c '^request ' "${WORK}/proxy.log") connection(s), $(grep '^request ' "${WORK}/proxy.log" | head -n 1)"
grep -E ' (ERROR|WARN) ' "${WORK}/phone-node.log" >"${WORK}/phone-warnings.log"
[[ -s "${WORK}/phone-warnings.log" ]] && { echo "Warnings in the phone's log:"; cut -c 1-260 "${WORK}/phone-warnings.log" | head -n 20; }

if [[ ${WRONG} -eq 0 ]]; then
  echo "OK (Android $(adb_ shell getprop ro.build.version.release </dev/null), ${SERIAL})"
else
  echo "${WRONG} wrong"
  exit 1
fi
