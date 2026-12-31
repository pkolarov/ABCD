#!/usr/bin/env bash
# DDS Admin Enrollment — create the domain's first admin with a security key.
#
# Linux port of platform/macos/packaging/dds-enroll-admin.sh. Run after
# dds-bootstrap-domain:
#   sudo dds-enroll-admin
#
# Prerequisites:
#   - dds-node running (bootstrapped)
#   - FIDO2 USB key plugged in (YubiKey, SoloKey, etc.)
#
# This script is a thin wrapper around `dds-fido2 admin-setup`, which
# performs the real admin-setup ceremony (POST /v1/admin/setup, gated by
# dds-node's C-2 `.bootstrap` sentinel) — the same mechanism the Windows
# console's "Admin Setup" flow uses. Afterwards it makes provision.dds, the
# file other machines join with, so that they trust this admin.
set -euo pipefail

# shellcheck source=dds-common.sh
. "/usr/share/dds/dds-common.sh" || { echo "Error: DDS is not completely installed. Reinstall the dds-linux package." >&2; exit 1; }

require_root
require_tools node fido2
[[ -f "${DDS_TOML}" ]] || die "this machine has no DDS domain yet. Run: sudo dds-bootstrap-domain"
require_node_up

# ---- Is there anything to do? ----
FIRST_ADMIN="$(toml_value bootstrap_admin_urn "${DDS_TOML}")"
if [[ -n "${FIRST_ADMIN}" || -n "$(helper roots-show "${DDS_TOML}" || true)" ]]; then
  echo "This domain already has an admin. Nothing was changed."
  if [[ -f "${NODE_DATA}/domain_key.bin" && "$(bundle_admin)" != "${FIRST_ADMIN}" ]]; then
    echo "The file for adding other machines is still missing. Make it with"
    echo "  sudo dds-domain   and choose Add another machine"
  fi
  echo "To make somebody else an admin too, run  sudo dds-user  on the machine that person"
  echo "will work from and choose 'Make THIS machine able to approve things'."
  exit 1
fi
if [[ ! -e "${NODE_DATA}/.bootstrap" ]]; then
  if [[ -f "${NODE_DATA}/domain_key.bin" ]]; then
    die "the domain setup on this machine is not finished. Run: sudo dds-bootstrap-domain"
  fi
  die "this machine joined an existing domain, so its first admin is not created here.
Run sudo dds-user and choose 'Make THIS machine able to approve things'."
fi

echo ""
echo "=== DDS Admin Enrollment ==="
echo ""
echo "This makes you the first admin of the domain '$(domain_name)'."
echo "Plug in the security key you will approve people with. You touch it once. If the"
echo "key has no PIN yet you are asked to choose one: approving people needs it."
echo ""

while true; do
  ask ADMIN_LABEL "Admin label (e.g., peter): " || exit 1
  [[ "${ADMIN_LABEL}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] && break
  echo "  Use letters, digits, '.', '_' or '-', without spaces."
done

echo ""
# Capture setup output in a private root-owned temp under the 0700 node
# state dir — never world-writable /tmp. A fixed /tmp path let a local
# user symlink-clobber the file (root is the writer) or pre-inject a bogus
# `urn:` line that we then read back as ADMIN_URN. mktemp (trailing X's, so
# it also works on busybox) plus a strict URN check close both.
SETUP_LOG="$(mktemp "${NODE_DATA}/enroll-admin-XXXXXX")"
chmod 600 "${SETUP_LOG}"
trap 'rm -f "${SETUP_LOG}"' EXIT
if ! "${FIDO2_CLI}" admin-setup --node-url "${NODE_URL}" --label "${ADMIN_LABEL}" | tee "${SETUP_LOG}"; then
  echo "" >&2
  echo "The admin was not created. Correct the problem above, then run sudo dds-enroll-admin again." >&2
  exit 1
fi

ADMIN_URN="$(sed -n 's/^  urn: *//p' "${SETUP_LOG}" | tail -n 1)"
if [[ -z "${ADMIN_URN}" ]]; then
  echo "" >&2
  echo "Error: dds-fido2 did not report the new admin's ID. Its full output is shown above." >&2
  exit 1
fi
# Reject anything that is not a well-formed vouchsafe URN before it is
# written to bootstrap.env.
if [[ ! "${ADMIN_URN}" =~ ^urn:vouchsafe:[A-Za-z0-9._:-]+$ ]]; then
  echo "Error: admin-setup produced an unexpected admin URN: '${ADMIN_URN}'" >&2
  exit 1
fi
env_set ADMIN_URN "${ADMIN_URN}"
env_set ADMIN_LABEL "${ADMIN_LABEL}"

# **C-4 (55812b6 port)** — a join file made before the first admin seeds
# joining nodes with an empty trust anchor (trusted_roots = []) and no
# amount of gossip ever fixes that (admin_setup deliberately never emits a
# replicable dds:admin vouch). Now that the node has persisted
# bootstrap_admin_urn into dds.toml, make the file with the admin in it.
echo ""
BUNDLE_OK=1
refresh_bundle || BUNDLE_OK=0

echo ""
if [[ ${BUNDLE_OK} -eq 0 ]]; then
  {
    echo "NOT FINISHED: you are an admin now (${ADMIN_URN}),"
    echo "but the file for adding other machines was NOT made. No machine can join until you run"
    echo "  sudo dds-domain   and choose Add another machine"
  } >&2
  exit 1
fi

echo "============================================================"
echo "  Admin Enrollment Complete"
echo "============================================================"
echo ""
echo "  Label:  ${ADMIN_LABEL}"
echo "  URN:    ${ADMIN_URN}"
echo ""
echo "Next: add and approve people with  sudo dds-user"
say_how_to_join
echo ""
