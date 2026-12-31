#!/usr/bin/env bash
# DDS Purge Node Identity — explicitly wipe this node's domain key,
# admission cert, and identity, for operators who intentionally want to
# re-bootstrap or replace a node.
#
#   sudo dds-purge-node-identity [-f|--force] [--delete-domain-key]
#
# --force skips the questions. It does not cover the domain key: on the
# machine that holds it, --delete-domain-key has to be given as well.
#
# The dds-linux package's own `postrm purge` deliberately preserves
# /var/lib/dds/node (see platform/linux/packaging/debian/build-deb.sh's
# postrm comment) — removing a node's identity is a decision an
# operator should make explicitly, not something `apt purge` does as a
# side effect. This script is that explicit, manual step. It does NOT
# uninstall the package itself; for that, use `apt remove`/`apt purge
# dds-linux`.
set -euo pipefail

# shellcheck source=dds-common.sh
. "/usr/share/dds/dds-common.sh" || { echo "Error: DDS is not completely installed. Reinstall the dds-linux package." >&2; exit 1; }

FORCE=0
DELETE_DOMAIN_KEY=0
for arg in "$@"; do
  case "${arg}" in
    -f|--force) FORCE=1 ;;
    --delete-domain-key) DELETE_DOMAIN_KEY=1 ;;
    *) echo "Error: unknown option '${arg}'. Usage: sudo dds-purge-node-identity [--force] [--delete-domain-key]" >&2; exit 2 ;;
  esac
done

require_root
require_service_manager

echo ""
echo "=== DDS Purge Node Identity ==="
echo ""
echo "This takes this machine out of its DDS domain:"
echo "  - it stops DDS and does not start it at boot any more"
echo "  - it deletes this machine's identity, its admission, its DDS settings, the admin keys"
echo "    made on this machine and the list of applied policies (all in ${DATA_DIR})"
echo "Accounts that DDS made on this machine stay, but DDS does not manage them any more."
echo "The other machines keep this machine in their list."
echo "The DDS programs stay installed, so this machine can join a domain again."
echo ""

DOMAIN=""
if [[ -f "${NODE_DATA}/domain_key.bin" ]]; then
  DOMAIN="$(domain_name)"
  DOMAIN="${DOMAIN:-this domain}"
  echo "WARNING: this machine holds the root key of the domain '${DOMAIN}'."
  echo "Without a backup of ${NODE_DATA}/domain_key.bin no machine can ever be"
  echo "added to the domain or renewed in it again. The key cannot be made again."
  echo ""
fi

if [[ ${FORCE} -eq 1 ]]; then
  if [[ -n "${DOMAIN}" && ${DELETE_DOMAIN_KEY} -eq 0 ]]; then
    die "nothing was deleted. To delete the domain key too, add --delete-domain-key."
  fi
else
  # One question. Where the domain key is, the word is the name of the domain.
  WORD="${DOMAIN:-WIPE}"
  if [[ -n "${DOMAIN}" ]]; then
    ask RESP "Type the domain name (${DOMAIN}) to delete everything, its root key too: " || RESP=""
  else
    ask RESP "Type 'WIPE' to confirm: " || RESP=""
  fi
  [[ "${RESP}" == "${WORD}" ]] || { echo "Nothing was deleted."; exit 0; }
fi

echo ""
echo "Stopping DDS..."
for unit in dds-watchdog dds-policy-agent dds-node; do
  svc_disable "${unit}" || true
done
if [[ "$(svc_state dds-node)" == "active" || "$(svc_state dds-node)" == "restarting" ]] || node_up; then
  die "dds-node is still running, so nothing was deleted. Stop it, then run this again."
fi

echo "Deleting this machine's identity..."
rm -rf "${NODE_DATA}" "${AGENT_STATE:?}"
rm -f "${DDS_TOML}" "${DDS_TOML}".bak-* "${DDS_TOML}.old" "${DDS_TOML}.new" \
  "${BOOTSTRAP_ENV}" "${BUNDLE}" "${BUNDLE}.new" "${API_SOCK}" "${APPROVER_MARKER}" \
  "${DATA_DIR}/watchdog-state.json" "${DATA_DIR}/admin-fido2-credentials.toml" \
  "${DATA_DIR}"/admission-*.cbor
rm -rf "${DATA_DIR}"/join-*
helper unstamp-agent "${AGENT_CFG}" || echo "  Note: ${AGENT_CFG} still holds the old IDs. The next setup replaces them."

echo ""
echo "Done. This machine is not part of a DDS domain any more."
echo "To start a new domain or join one:  sudo dds-domain"
