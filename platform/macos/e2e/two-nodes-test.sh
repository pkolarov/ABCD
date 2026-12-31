#!/bin/zsh
# DDS macOS two-node test on one Mac
#
# Runs the node part of the two-machine runbook (README.md) with both
# "machines" on this Mac: loopback only, no sudo, no policy agent. It
# keeps the scripts of the runbook working, which otherwise nobody notices
# until two real Macs are on the table.
#
# Usage:
#   cargo build -p dds-node --bin dds-node --bin dds-macos-e2e
#   platform/macos/e2e/two-nodes-test.sh
#
# Exit code 0 = both nodes accepted the policy, and a node that does not
# trust the publisher was reported.
set -euo pipefail

E2E="${0:A:h}"
BINARIES="${E2E}/../../../target/debug"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/dds-two-nodes.XXXXXX")"
WORK="${WORK:A}"

cleanup() {
  local pid_file
  for pid_file in "${WORK}"/*/node.pid(N); do kill "$(<"${pid_file}")" 2>/dev/null || true; done
  [[ -n "${DDS_SMOKE_KEEP:-}" ]] || rm -rf "${WORK:?}"
}
trap cleanup EXIT
fail() { print -r -- "FAIL: $*" >&2; tail -n 20 "${WORK}"/*/logs/node.log >&2 2>/dev/null || true; exit 1; }

zmodload zsh/net/tcp
# Six different ports nobody listens on. Good enough for a test on one Mac.
typeset -aU ports
while (( ${#ports} < 6 )); do
  port=$(( 20000 + RANDOM % 20000 ))
  if ztcp 127.0.0.1 "${port}" 2>/dev/null; then ztcp -c "${REPLY}"; else ports+=("${port}"); fi
done
P2P_A="${ports[1]}" P2P_B="${ports[2]}" API_A="${ports[3]}" API_B="${ports[4]}"
P2P_C="${ports[5]}" API_C="${ports[6]}"
A="${WORK}/a" B="${WORK}/b" C="${WORK}/c"

print "=== Domain, publisher and two nodes"
"${E2E}/init-machine.sh" --machine-id mac-a --advertise-ip 127.0.0.1 --listen-port "${P2P_A}" --run-root "${A}" > /dev/null
"${E2E}/init-machine.sh" --machine-id mac-b --advertise-ip 127.0.0.1 --listen-port "${P2P_B}" --run-root "${B}" > /dev/null
"${BINARIES}/dds-node" init-domain --name macos-e2e.local --dir "${A}/domain" > /dev/null
PUBLISHER="$("${BINARIES}/dds-macos-e2e" gen-publisher-seed --out "${A}/publisher-seed.hex" | awk '/^urn:/ { print $2 }')"

start() { # start RUN_ROOT P2P_PORT API_PORT PEER TRUSTED_ROOT NAME
  "${BINARIES}/dds-node" admit --domain-key "${A}/domain/domain_key.bin" --domain "${A}/domain/domain.toml" \
    --peer-id "$(<"$1/peer-id.txt")" --out "$1/admission.cbor" > /dev/null
  "${E2E}/write-node-config.sh" --domain-file "${A}/domain/domain.toml" --admission-file "$1/admission.cbor" \
    --listen-ip 127.0.0.1 --listen-port "$2" --api-port "$3" --bootstrap-peer "$4" --trusted-root "$5" --run-root "$1" > /dev/null
  "${E2E}/start-node.sh" --run-root "$1" --api-port "$3" > /dev/null || fail "node $6 did not start"
  "${E2E}/enroll-device.sh" --machine-id "$6" --node-url "http://127.0.0.1:$3" --run-root "$1" > /dev/null || fail "$6 was not enrolled"
}
start "${A}" "${P2P_A}" "${API_A}" "$(cat "${B}/bootstrap-peer.txt")" "${PUBLISHER}" mac-a
start "${B}" "${P2P_B}" "${API_B}" "$(cat "${A}/bootstrap-peer.txt")" "${PUBLISHER}" mac-b
for run_root in "${A}" "${B}"; do
  grep -qE '^DdsPolicyAgent__PinnedNodePubkeyB64=.+' "${run_root}/agent.env" || fail "agent.env has no node key"
  grep -qE '^pq_pubkey = "' "${run_root}/dds.toml" || fail "dds.toml has no pq_pubkey"
done

publish() { # publish RUN_ROOT API_PORT [OPTION...]
  local run_root="$1" port="$2"
  shift 2
  "${E2E}/build-marker-package.sh" --version 1.0.0 --run-root "${run_root}" > /dev/null
  "${E2E}/publish-fixture.sh" --domain-key "${A}/domain/domain_key.bin" --domain-file "${A}/domain/domain.toml" \
    --bootstrap-peer-file "${run_root}/bootstrap-peer.txt" --node-url "http://127.0.0.1:${port}" --run-root "${run_root}" "$@" \
    > "${WORK}/publish.log" 2>&1
}
received() { # received API_PORT RUN_ROOT
  curl -sf "http://127.0.0.1:$1/v1/macos/policies?device_urn=$(<"$2/device-urn.txt")" \
    | plutil -extract payload_b64 raw -o - - 2>/dev/null | base64 -D 2>/dev/null | grep -q 'e2e/macos-two-machine'
}

print "=== Publish on A, receive on B"
publish "${A}" "${API_A}" || { cat "${WORK}/publish.log" >&2; fail "node A did not accept the policy"; }
for (( i = 0; i < 90; i++ )); do
  received "${API_B}" "${B}" && break
  sleep 1
done
received "${API_B}" "${B}" || fail "node B never received the policy"

# On a node of its own: the test publisher always uses the same token ids,
# so a node that saw one publisher ignores the next one.
print "=== A publisher nobody trusts is reported"
"${E2E}/init-machine.sh" --machine-id mac-c --advertise-ip 127.0.0.1 --listen-port "${P2P_C}" --run-root "${C}" > /dev/null
start "${C}" "${P2P_C}" "${API_C}" "" "${PUBLISHER}" mac-c
"${BINARIES}/dds-macos-e2e" gen-publisher-seed --out "${WORK}/stranger.hex" > /dev/null
if publish "${C}" "${API_C}" --publisher-seed-file "${WORK}/stranger.hex" --accept-timeout-secs 5; then
  fail "publishing as a stranger was reported as a success"
fi
grep -q 'No node accepted the test policy. Check that trusted_roots contains the publisher URN.' "${WORK}/publish.log" \
  || { cat "${WORK}/publish.log" >&2; fail "wrong message for a publisher that is not trusted"; }

print "PASS: both nodes have the policy; an unknown publisher is reported"
