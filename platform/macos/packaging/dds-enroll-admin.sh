#!/bin/zsh
# DDS Admin Enrollment — bootstrap the first admin with a FIDO2 key.
#
# Run after dds-bootstrap-domain:
#   sudo dds-enroll-admin
#
# When only the join file has to be made again:
#   sudo dds-enroll-admin --update-bundle
#
# This script is a thin wrapper around `dds-fido2 admin-setup`, which
# performs the real vouch/admin-setup ceremony (POST /v1/admin/setup,
# gated by dds-node's C-2 `.bootstrap` sentinel) — the same mechanism
# the Windows console's "Admin Setup" flow uses. Trust is established
# server-side by the ceremony itself; no config edit or node restart is
# needed (earlier versions of this script hacked around the vouch model
# by directly regex-editing `trusted_roots` in dds.toml — that produced
# an admin with no vouch JTI, which the offboard/"remove admin"
# ceremonies in `dds-user` have nothing to revoke).
set -euo pipefail

DDS_COMMON="${0:A:h}/../lib/dds/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || DDS_COMMON="${0:A:h}/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || { echo "Error: DDS is not completely installed. Install the DDS package again." >&2; exit 1; }
source "${DDS_COMMON}"

UPDATE_BUNDLE=0
case "${1:-}" in
  "") ;;
  --update-bundle) UPDATE_BUNDLE=1 ;;
  -h|--help)
    say "sudo dds-enroll-admin                  create the first admin of the domain"
    say "sudo dds-enroll-admin --update-bundle  only make the join file (provision.dds) again"
    exit 0 ;;
  *) err "Unknown option: $1. Use --update-bundle or no option."; exit 2 ;;
esac

require_root
trap remove_private_files EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ -f "${NODE_DATA}/admission.cbor" && ! -f "${NODE_DATA}/domain_key.bin" ]]; then
  err "This Mac joined a domain that was started on another machine, so the first admin is made there."
  say "To let this Mac approve people, run: sudo dds-user" >&2
  say "and choose 'Make THIS machine able to approve things'." >&2
  exit 1
fi
[[ -f "${NODE_DATA}/domain_key.bin" && -f "${NODE_DATA}/admission.cbor" ]] \
  || die "There is no domain on this Mac yet. Run first: sudo dds-bootstrap-domain"
require_running_node

if [[ ${UPDATE_BUNDLE} -eq 1 ]]; then
  update_bundle || die "The join file was NOT updated. Do not use an older provision.dds."
  say ""
  say "Done. The join file is ready."
  show_join_steps
  exit 0
fi

say ""
say "=== DDS Admin Enrollment ==="
say ""

if [[ -n "$(first_admin)" ]]; then
  say "This domain already has its first admin. Nothing was changed."
  say "  To add more people or admins:  sudo dds-user"
  say "  To make the join file again:   sudo dds-enroll-admin --update-bundle"
  exit 0
fi
# dds-node's C-2 gate takes the first admin only while this file exists.
# Setups made by an older, interrupted dds-bootstrap-domain lack it.
[[ -e "${NODE_DATA}/.bootstrap" ]] || touch "${NODE_DATA}/.bootstrap"

say "This makes you the first admin of the domain, with your security key."
say "You touch the key once. If it has no PIN yet, you are asked to choose one."
say ""

FORCE_FLAG=""
load_saved_admins 2>/dev/null || { ADMIN_LABELS=(); ADMIN_URNS=(); }
while true; do
  ask "Name for this admin (for example peter): "
  ADMIN_LABEL="${REPLY}"
  if ! valid_label "${ADMIN_LABEL}"; then
    say "${LABEL_RULE}"
    continue
  fi
  FORCE_FLAG=""
  (( ${ADMIN_LABELS[(Ie)${ADMIN_LABEL}]} )) || break
  # Left over from a domain that no longer exists: this one has no admin.
  say "An admin named '${ADMIN_LABEL}' is saved on this Mac from an earlier setup."
  if ask_yes_no "Replace it?" n; then
    FORCE_FLAG="--force"
    break
  fi
done
ask "Plug in your security key, then press Enter. "

# In the 0700 node-data dir, never /tmp: a local user could otherwise
# pre-inject a `urn:` line that is read back below as ADMIN_URN.
private_file
SETUP_LOG="${TMP_FILE}"
if ! "${FIDO2_CLI}" admin-setup --node-url "${NODE_URL}" --label "${ADMIN_LABEL}" ${FORCE_FLAG} | tee "${SETUP_LOG}"; then
  say "" >&2
  err "The admin was not created. Run this again to retry: sudo dds-enroll-admin"
  exit 1
fi

ADMIN_URN="$(awk '/urn:/ { print $2 }' "${SETUP_LOG}" | tail -n 1)"
# Reject anything that is not a well-formed vouchsafe URN before it
# reaches bootstrap.env.
if ! valid_urn "${ADMIN_URN}" || [[ -z "$(first_admin)" ]]; then
  err "The security key answered, but the node did not record the new admin."
  say "Run this again; if it happens twice, check: sudo dds-status" >&2
  exit 1
fi
env_set "${BOOTSTRAP_ENV}" ADMIN_URN "${ADMIN_URN}"
env_set "${BOOTSTRAP_ENV}" ADMIN_LABEL "${ADMIN_LABEL}"

if ! update_bundle; then
  say "" >&2
  say "The admin was created, but the join file was NOT updated. Do not use provision.dds yet." >&2
  say "Run: sudo dds-enroll-admin --update-bundle" >&2
  exit 1
fi

say ""
say "============================================================"
say "  ${ADMIN_LABEL} is now the first admin of the domain"
say "============================================================"
say ""
say "  Admin ID: ${ADMIN_URN}"
say ""
say "  To add people, approve them or add more admins: sudo dds-user"
show_join_steps
say ""
