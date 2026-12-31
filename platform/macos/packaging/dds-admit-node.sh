#!/bin/zsh
# DDS Admit Node — issue an admission certificate for one machine by hand.
#
# Run on the machine that holds the domain key:
#   sudo dds-admit-node
#
# This is the manual way, for a machine that must not receive the join
# file (it carries the locked domain key). The normal way is one file and
# one command: sudo dds-domain, "Add another machine to this domain".
set -euo pipefail

DDS_COMMON="${0:A:h}/../lib/dds/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || DDS_COMMON="${0:A:h}/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || { echo "Error: DDS is not completely installed. Install the DDS package again." >&2; exit 1; }
source "${DDS_COMMON}"

DOMAIN_KEY="${NODE_DATA}/domain_key.bin"
DOMAIN_TOML="${NODE_DATA}/domain.toml"

require_root
trap remove_private_files EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

[[ -f "${DOMAIN_KEY}" ]] || die "The domain key is not on this Mac. Run this on the machine where the domain was started."
[[ -f "${DOMAIN_TOML}" ]] || die "${DOMAIN_TOML} is missing. Put it back from your backup."

say ""
say "=== DDS Admit Node ==="
say ""
say "This is the manual way to add one machine. The easy way is: sudo dds-domain,"
say "'Add another machine to this domain'."
say ""
say "On the new machine, with DDS installed, run (this is the path on a Mac):"
say "  sudo dds-node gen-node-key --data-dir \"${NODE_DATA}\" > join-request.txt"
say "Copy join-request.txt to this Mac. Or keep the text it prints: a peer_id and a"
say "kem_pubkey_hex are needed here."
say ""

PEER_ID="" KEM_HEX=""
while true; do
  ask "Path to join-request.txt, or the peer_id (12D3KooW...): "
  if [[ "${REPLY}" =~ '^12D3KooW[1-9A-HJ-NP-Za-km-z]+$' ]]; then
    PEER_ID="${REPLY}"
    # PQ-DEFAULT-2: without the KEM pubkey this certificate can't carry
    # one and encrypted-gossip (enc-v3) peers cannot deliver epoch keys to
    # the new node until it self-repairs at first start.
    while true; do
      ask_long "kem_pubkey_hex of the new machine (Enter if it printed none): "
      KEM_HEX="${REPLY}"
      [[ "${KEM_HEX}" =~ '^([0-9a-fA-F][0-9a-fA-F])*$' ]] && break
      say "That is not complete. It is one long line of the digits 0-9 and a-f."
    done
    break
  fi
  file="${REPLY/#\~/${HOME}}"
  if [[ -n "${file}" && -r "${file}" ]]; then
    PEER_ID="$(awk '/peer_id:/ { print $2 }' "${file}" | tail -n 1)"
    KEM_HEX="$(awk '/kem_pubkey_hex:/ { print $2 }' "${file}" | tail -n 1)"
    if [[ "${PEER_ID}" =~ '^12D3KooW[1-9A-HJ-NP-Za-km-z]+$' && "${KEM_HEX}" =~ '^([0-9a-fA-F][0-9a-fA-F])*$' ]]; then
      say "Read from the file: ${PEER_ID}"
      break
    fi
    say "That file has no complete peer_id. Make it again on the new machine."
    continue
  fi
  say "That is neither a file nor a peer ID (12D3KooW and then only letters and digits)."
done

while true; do
  ask "Validity in days [365]: "
  TTL_DAYS="${REPLY:-365}"
  [[ "${TTL_DAYS}" =~ '^[1-9][0-9]{0,4}$' ]] && break
  say "Type a number of days, for example 365."
done

OUT_DIR="${DDS_ROOT}/join-${PEER_ID[-8,-1]}"
mkdir -p "${OUT_DIR}"
chmod 700 "${OUT_DIR}"

say ""
say "Issuing the certificate. This needs $(domain_key_words)."
ADMIT_ARGS=(
  admit
  --domain-key "${DOMAIN_KEY}"
  --domain "${DOMAIN_TOML}"
  --peer-id "${PEER_ID}"
  --out "${OUT_DIR}/admission.cbor"
  --ttl-days "${TTL_DAYS}"
)
[[ -z "${KEM_HEX}" ]] || ADMIT_ARGS+=(--kem-pubkey "${KEM_HEX}")
if ! with_domain_key "${NODE_BIN}" "${ADMIT_ARGS[@]}"; then
  say "" >&2
  err "Nothing was issued."
  exit 1
fi

# The new machine also needs a configuration, with the first admin in it:
# without one it would trust nobody.
ADMIN_URN="$(first_admin)"
cp "${DOMAIN_TOML}" "${OUT_DIR}/domain.toml"
node_toml "$(toml_string "${DOMAIN_TOML}" name)" "$(toml_string "${DOMAIN_TOML}" id)" \
  "$(toml_string "${DOMAIN_TOML}" pubkey)" "$(toml_string "${DOMAIN_TOML}" pq_pubkey)" \
  "$(toml_string "${DDS_TOML}" org_hash)" "${ADMIN_URN}" > "${OUT_DIR}/dds.toml"

cat <<EOF

============================================================
  Admission Certificate Issued
============================================================

  Peer ID:   ${PEER_ID}
  Valid for: ${TTL_DAYS} days
  Files:     ${OUT_DIR}

  Copy the three files to the new Mac and run there, in the folder with them:
    sudo install -m 600 admission.cbor domain.toml "${NODE_DATA}/"
    sudo install -m 600 dds.toml "${DDS_TOML}"
    sudo launchctl enable system/com.dds.node
    sudo launchctl bootstrap system ${DAEMON_DIR}/com.dds.node.plist
  Then run  sudo dds-status  there. If it shows no connected machine after a minute, the
  machines do not find each other by themselves. Then, on the NEW machine:
$(say_how_to_connect | sed 's/^/  /')

  On Linux or Windows the data folder and the paths in dds.toml are different:
  use the easy way there.

  This makes the machine a member of the domain. It is not registered as a
  device, so no policy reaches it; the easy way does that too.
EOF
[[ -n "${ADMIN_URN}" ]] || say "
  WARNING: the domain has no admin yet, so the new machine will trust nobody.
  Run sudo dds-enroll-admin first, then this again."
