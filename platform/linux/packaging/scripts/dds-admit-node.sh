#!/usr/bin/env bash
# DDS Admit Node — issue an admission certificate for one machine by hand.
#
# Linux port of platform/macos/packaging/dds-admit-node.sh. Run on the
# machine that holds the domain key:
#   sudo dds-admit-node
#
# This is the manual way, for a machine that must not receive the join file
# (it carries the locked domain key). The normal way is one file and one
# command: sudo dds-domain, "Add another machine to this domain".
set -euo pipefail

# shellcheck source=dds-common.sh
. "/usr/share/dds/dds-common.sh" || { echo "Error: DDS is not completely installed. Reinstall the dds-linux package." >&2; exit 1; }

require_root
require_tools node

DOMAIN_KEY="${NODE_DATA}/domain_key.bin"
DOMAIN_TOML="${NODE_DATA}/domain.toml"
[[ -f "${DOMAIN_KEY}" ]] || die "the domain key is not on this machine. Run this where the domain was started."
domain_toml_present || exit 1

echo ""
echo "=== DDS Admit Node ==="
echo ""
echo "This is the manual way to add one machine. The easy way is sudo dds-domain and"
echo "'Add another machine to this domain'."
echo ""
echo "On the new machine, with DDS installed, run:"
echo "  sudo dds-node gen-node-key --data-dir ${NODE_DATA}"
echo "It prints a peer_id and a kem_pubkey_hex. Both are needed here."
echo ""

while true; do
  ask PEER_ID "peer_id of the new machine (12D3KooW...): " || exit 1
  [[ "${PEER_ID}" =~ ^12D3KooW[1-9A-HJ-NP-Za-km-z]+$ ]] && break
  echo "  That is not a peer ID. It starts with 12D3KooW and has only letters and digits."
done

# PQ-DEFAULT-2: without the KEM pubkey this certificate can't carry one and
# encrypted-gossip (enc-v3) peers cannot deliver epoch keys to the new node
# until it self-repairs at first start.
while true; do
  ask KEM_HEX "kem_pubkey_hex of the new machine (press Enter if it printed none): " || exit 1
  [[ "${KEM_HEX}" =~ ^([0-9a-fA-F][0-9a-fA-F])*$ ]] && break
  echo "  That is not complete. It is one long line of the digits 0-9 and a-f."
done

while true; do
  ask TTL_DAYS "Validity in days [365]: " 365 || exit 1
  [[ "${TTL_DAYS}" =~ ^[1-9][0-9]{0,4}$ ]] && break
  echo "  Type a number of days, for example 365."
done

OUT_DIR="${DATA_DIR}/join-${PEER_ID: -8}"
mkdir -p "${OUT_DIR}"
chmod 700 "${OUT_DIR}"

echo ""
echo "Issuing the certificate. This needs $(domain_key_words)."
ADMIT_ARGS=(
  admit
  --domain-key "${DOMAIN_KEY}"
  --domain "${DOMAIN_TOML}"
  --peer-id "${PEER_ID}"
  --out "${OUT_DIR}/admission.cbor"
  --ttl-days "${TTL_DAYS}"
)
[[ -n "${KEM_HEX}" ]] && ADMIT_ARGS+=(--kem-pubkey "${KEM_HEX}")
if ! "${NODE_BIN}" "${ADMIT_ARGS[@]}"; then
  echo "" >&2
  echo "No certificate was issued. Correct the problem above, then run this again." >&2
  exit 1
fi

# The new machine also needs a configuration, with the first admin in it.
ADMIN_URN="$(toml_value bootstrap_admin_urn "${DDS_TOML}")"
ORG_HASH="$(env_get ORG_HASH)"
cp "${DOMAIN_TOML}" "${OUT_DIR}/domain.toml"
node_toml "$(domain_name)" "$(toml_value id "${DOMAIN_TOML}")" "$(toml_value pubkey "${DOMAIN_TOML}")" \
  "$(toml_value pq_pubkey "${DOMAIN_TOML}")" "${ORG_HASH:-$(toml_value org_hash "${DDS_TOML}")}" \
  "${ADMIN_URN}" >"${OUT_DIR}/dds.toml"

echo ""
echo "============================================================"
echo "  Admission Certificate Issued"
echo "============================================================"
echo ""
echo "  Peer ID:   ${PEER_ID}"
echo "  Valid for: ${TTL_DAYS} days"
[[ -n "${ADMIN_URN}" ]] || echo "  WARNING: the domain has no admin yet, so the new machine will trust nobody."
echo ""
echo "  Copy the three files in ${OUT_DIR} to the new machine"
echo "  and run these commands there, in the folder with the files:"
echo "    sudo install -m 0600 admission.cbor domain.toml ${NODE_DATA}/"
echo "    sudo install -m 0600 dds.toml ${DDS_TOML}"
echo "    sudo systemctl enable --now dds-node     (Alpine: sudo rc-update add dds-node && sudo rc-service dds-node start)"
echo ""
echo "  Then run  sudo dds-status  there. If it shows no connected machine after a minute, the"
echo "  machines do not find each other by themselves. Then, on the NEW machine:"
say_how_to_connect | sed 's/^/  /'
echo ""
