#!/usr/bin/env bash
# DDS Domain Bootstrap — start a new domain with this machine as its first.
#
# Linux port of platform/macos/packaging/dds-bootstrap-domain.sh. Run
# after installing the dds-linux package:
#   sudo dds-bootstrap-domain
#
# This script:
#   1. Creates a new DDS domain (domain.toml + domain_key.bin)
#   2. Generates the node's P2P identity
#   3. Self-admits this node into the domain
#   4. Writes dds.toml configuration
#   5. Starts the dds-node service (systemd or OpenRC)
#   6. Enrolls this machine as a device and configures the policy agent
#   7. Creates the .bootstrap sentinel so `dds-fido2 admin-setup` can
#      create the first admin
#
# Safe to run again after it stopped part way: finished steps are kept and
# it continues with the first one that is missing. DEVICE_URN in
# bootstrap.env is written last and marks a complete setup.
#
# After this, run: sudo dds-enroll-admin
set -euo pipefail

# shellcheck source=dds-common.sh
. "/usr/share/dds/dds-common.sh" || { echo "Error: DDS is not completely installed. Reinstall the dds-linux package." >&2; exit 1; }

require_root
require_tools node
require_service_manager

DOMAIN_TOML="${NODE_DATA}/domain.toml"
DOMAIN_KEY="${NODE_DATA}/domain_key.bin"
ADMISSION="${NODE_DATA}/admission.cbor"

# setup_agent DEVICE-ID: give the policy agent this machine's IDs and start
# it. Returns 1 when it is not running afterwards.
setup_agent() {
  local pubkey mode
  pubkey="$(api_get /v1/node/info | helper field node_pubkey_b64 || true)"
  [[ -n "${pubkey}" ]] || { echo "Error: the DDS service did not report its public key." >&2; exit 1; }
  if ! svc_installed dds-policy-agent; then
    echo "  The policy agent is not installed here, so account policies will not be applied on this machine."
    return 0
  fi
  mode="$(DDS_DEVICE_URN="$1" DDS_NODE_PUBKEY="${pubkey}" \
    helper stamp-agent "${AGENT_CFG}" "${AGENT_TEMPLATES[@]}")" || exit 1
  echo "  Settings written to ${AGENT_CFG}"
  svc_enable dds-policy-agent || true
  svc_restart dds-policy-agent || true
  # It stops within a second or two when its settings are wrong.
  sleep 3
  if ! svc_is_active dds-policy-agent; then
    echo "  Policy agent: DID NOT START. Account policies are not applied on this machine."
    echo "  See why: $(svc_logs_hint dds-policy-agent)"
    return 1
  fi
  echo "  Policy agent: running"
  if [[ "${mode}" == "audit" ]]; then
    echo "  It only watches for now and changes nothing. To let it apply policies, write"
    echo "  \"AuditOnly\": false in ${AGENT_CFG} and run: $(svc_restart_hint dds-policy-agent)"
  fi
}

# ---- Where are we? ----
[[ ! -f "${DOMAIN_KEY}" ]] || domain_toml_present || exit 1
# A member of the domain that got the domain key from the backup has an admin
# in its settings, but no notes in bootstrap.env.
if [[ -f "${DOMAIN_KEY}" && -f "${DDS_TOML}" ]] \
  && [[ -n "$(env_get DEVICE_URN)" || -n "$(toml_value bootstrap_admin_urn "${DDS_TOML}")" ]]; then
  # Version 1.8.4 left the policy agent without its settings.
  if svc_installed dds-policy-agent && [[ "$(helper agent-mode "${AGENT_CFG}")" == "unset" ]]; then
    echo "This machine already runs the DDS domain '$(domain_name)', but its policy agent"
    echo "is not set up yet. Setting it up..."
    require_node_up
    # The machine gets a new ID when its registration is renewed. The node
    # knows it, bootstrap.env has the first one.
    DEVICE_URN="$(api_get /v1/devices | helper self-device || true)"
    setup_agent "${DEVICE_URN:-$(env_get DEVICE_URN)}" || exit 1
    exit 0
  fi
  echo "This machine already runs the DDS domain '$(domain_name)'. Nothing was changed."
  if [[ -z "$(toml_value bootstrap_admin_urn "${DDS_TOML}")" ]]; then
    echo "Next: create the first admin with  sudo dds-enroll-admin"
  else
    echo "Check it with  sudo dds-status"
  fi
  exit 1
fi
if [[ ! -f "${DOMAIN_KEY}" && -f "${ADMISSION}" ]]; then
  echo "This machine already belongs to the DDS domain '$(domain_name)', so it cannot start a new one." >&2
  echo "Check it with  sudo dds-status . To leave that domain first:  sudo dds-domain  and choose Decommission." >&2
  exit 1
fi

RESUME=0
if [[ -f "${DOMAIN_KEY}" ]]; then
  RESUME=1
elif [[ -f "${DOMAIN_TOML}" ]]; then
  # Left by an earlier version when the key step failed. There is no
  # domain without its key, so this file is worthless.
  echo "An earlier setup stopped before the domain key was created. Starting again."
  rm -f "${DOMAIN_TOML}"
fi

echo ""
echo "=== DDS Domain Bootstrap ==="
echo ""

# ---- Collect inputs ----
# Both names end up in configuration files and in the join file.
NAME_RULE='^[A-Za-z0-9][A-Za-z0-9 ._-]*$'
ORG_RULE='^[A-Za-z0-9][A-Za-z0-9._-]*$'

ask_name() { # VARIABLE "question" RULE "what is allowed"
  while true; do
    ask "$1" "$2" || exit 1
    [[ "${!1}" =~ $3 ]] && return 0
    echo "  $4"
  done
}

ask_org() {
  ask_name ORG_HASH "Organization hash (short ID, e.g., acme): " "${ORG_RULE}" \
    "Use letters, digits, '.', '_' or '-', without spaces, for example acme."
}

ORG_HASH="$(env_get ORG_HASH)"
FIDO2_FLAG=""
if [[ ${RESUME} -eq 1 ]]; then
  DOMAIN_NAME="$(domain_name)"
  # The name is noted right after the domain was made here. Without it the two
  # files came from a backup.
  if [[ -n "$(env_get DOMAIN_NAME)" ]]; then
    echo "Setup of the domain '${DOMAIN_NAME}' did not finish last time."
    echo "The domain itself is fine. This continues where it stopped."
    confirm "Continue?" Y || { echo "Nothing was changed."; exit 0; }
  else
    echo "This machine has the key of the domain '${DOMAIN_NAME}' from a backup. This makes it the"
    echo "first machine of the domain again. Then you create an admin and approve the people again."
    echo ""
    echo "Do this only when NO other machine of the domain is left. If one still works, copy"
    echo "domain_key.bin to that one instead: it knows the admins and the people. Then run there"
    echo "sudo dds-domain  and choose 2 (Add another machine)."
    confirm "Is no other machine of the domain left?" N || { echo "Nothing was changed."; exit 0; }
  fi
  # There is no dds.toml yet on a machine that has only the backup.
  ORG_HASH="${ORG_HASH:-$(toml_value org_hash "${DDS_TOML}" || true)}"
  [[ -n "${ORG_HASH}" ]] || ask_org
else
  ask_name DOMAIN_NAME "Domain name (e.g., acme.corp): " "${NAME_RULE}" \
    "Use letters, digits, spaces, '.', '_' or '-', for example acme.corp."
  ask_org

  if [[ "$("${NODE_BIN}" --version 2>/dev/null || true)" == *"security keys: no"* ]]; then
    echo "This build of dds-node cannot use security keys, so a passphrase will protect the domain key."
    PROTECT_WITH_KEY=0
  elif echo "The domain key is needed to add, renew and block machines. If a security key protects it"
    echo "and that security key is lost, the domain cannot be managed any more. There is no spare key."
    confirm "Protect domain key with FIDO2 hardware key?" Y; then
    PROTECT_WITH_KEY=1
  else
    PROTECT_WITH_KEY=0
  fi

  if [[ ${PROTECT_WITH_KEY} -eq 1 ]]; then
    FIDO2_FLAG="--fido2"
    echo "  Plug in the security key. You will touch it 3 times: twice to create the"
    echo "  domain and once to admit this machine. It blinks each time."
  else
    echo "  The passphrase needs at least 12 characters. It is needed again to add machines."
    echo "  Store it somewhere safe: nobody can recover it."
    while true; do
      printf "Domain key passphrase: "
      IFS= read -rs DOMAIN_PASSPHRASE || { echo ""; exit 1; }
      echo ""
      [[ "${DOMAIN_PASSPHRASE}" == *[![:space:]]* ]] || { echo "  The passphrase cannot be empty."; continue; }
      if ((${#DOMAIN_PASSPHRASE} < 12)); then
        echo "  The passphrase is too short. Use at least 12 characters."
        continue
      fi
      printf "Repeat passphrase: "
      IFS= read -rs REPEATED || { echo ""; exit 1; }
      echo ""
      [[ "${DOMAIN_PASSPHRASE}" == "${REPEATED}" ]] && break
      echo "  The two passphrases do not match. Try again."
    done
    unset REPEATED
    export DDS_DOMAIN_PASSPHRASE="${DOMAIN_PASSPHRASE}"
  fi
fi

# From here on a failure must say where it stopped and what to do.
STEP="creating the domain"
on_exit() {
  local rc=$?
  [[ ${rc} -eq 0 ]] && return
  echo "" >&2
  if [[ -f "${DOMAIN_KEY}" ]]; then
    echo "Setup stopped at: ${STEP}." >&2
    echo "The domain is fine and nothing needs to be deleted. Correct the problem above, then run" >&2
    echo "  sudo dds-bootstrap-domain" >&2
    echo "again. It continues from here." >&2
  else
    rm -f "${DOMAIN_TOML}"
    echo "The domain was not created and nothing was changed. Run sudo dds-bootstrap-domain to try again." >&2
  fi
  exit "${rc}"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

echo ""
if [[ ${RESUME} -eq 1 ]]; then
  echo "[1/7] Domain '${DOMAIN_NAME}' already created."
else
  echo "[1/7] Creating domain '${DOMAIN_NAME}'..."
  mkdir -p "${NODE_DATA}"
  chmod 700 "${DATA_DIR}" "${NODE_DATA}"
  "${NODE_BIN}" init-domain --name "${DOMAIN_NAME}" --dir "${NODE_DATA}" ${FIDO2_FLAG} \
    | tee "${NODE_DATA}/init-domain.out" \
    | while IFS= read -r line; do
        # Several thousand digits that nobody needs (domain.toml has them), and
        # a note about a variable that this script sets by itself.
        [[ "${line}" == *pq_pubkey:* || "${line}" == *DDS_DOMAIN_PASSPHRASE* ]] || printf '%s\n' "${line}"
      done
fi
DOMAIN_ID="$(toml_value id "${DOMAIN_TOML}")"
DOMAIN_PUBKEY="$(toml_value pubkey "${DOMAIN_TOML}")"
DOMAIN_PQ_PUBKEY="$(toml_value pq_pubkey "${DOMAIN_TOML}")"
[[ -n "${DOMAIN_ID}" && -n "${DOMAIN_PUBKEY}" ]] || { echo "Error: ${DOMAIN_TOML} is not complete." >&2; exit 1; }
env_set DOMAIN_NAME "${DOMAIN_NAME}"
env_set DOMAIN_ID "${DOMAIN_ID}"
env_set DOMAIN_PUBKEY "${DOMAIN_PUBKEY}"
env_set ORG_HASH "${ORG_HASH}"

echo ""
echo "[2/7] Generating node P2P identity..."
STEP="creating this machine's identity"
# Node key unencrypted for service use. Repeating this keeps the same identity.
DDS_NODE_PASSPHRASE="" "${NODE_BIN}" gen-node-key --data-dir "${NODE_DATA}" >"${NODE_DATA}/gen-node-key.out"
PEER_ID="$(awk '/peer_id:/ { print $2 }' "${NODE_DATA}/gen-node-key.out" | tail -n 1)"
[[ -n "${PEER_ID}" ]] || { echo "Error: dds-node did not report a peer ID." >&2; exit 1; }
echo "  peer_id: ${PEER_ID}"
# PQ-DEFAULT-2: capture this node's hybrid KEM pubkey so the self-admit
# cert lets peers encapsulate epoch-key releases to it. Without it,
# encrypted-gossip (enc-v3) peers can never deliver their epoch keys
# here and replication from this node's peers stays dark.
KEM_HEX="$(awk '/kem_pubkey_hex:/ { print $2 }' "${NODE_DATA}/gen-node-key.out" | tail -n 1)"

echo ""
echo "[3/7] Self-admitting this node..."
STEP="admitting this machine to the domain"
if [[ -s "${ADMISSION}" ]]; then
  echo "  Already done."
else
  ADMIT_ARGS=(
    admit
    --domain-key "${DOMAIN_KEY}"
    --domain "${DOMAIN_TOML}"
    --peer-id "${PEER_ID}"
    --out "${ADMISSION}"
    --ttl-days 3650
  )
  [[ -n "${KEM_HEX}" ]] && ADMIT_ARGS+=(--kem-pubkey "${KEM_HEX}")
  "${NODE_BIN}" "${ADMIT_ARGS[@]}"
fi
unset DDS_DOMAIN_PASSPHRASE DOMAIN_PASSPHRASE

echo ""
echo "[4/7] Writing node configuration..."
STEP="writing ${DDS_TOML}"
# Keep a configuration that already belongs to this domain: it may hold
# trusted admins or the operator's own settings.
if [[ -f "${DDS_TOML}" ]] && grep -qF "\"${DOMAIN_ID}\"" "${DDS_TOML}"; then
  echo "  Already done."
else
  if [[ -f "${DDS_TOML}" ]]; then
    cp -p "${DDS_TOML}" "${DDS_TOML}.old"
    echo "  The previous ${DDS_TOML} was kept as ${DDS_TOML}.old"
  fi
  node_toml "${DOMAIN_NAME}" "${DOMAIN_ID}" "${DOMAIN_PUBKEY}" "${DOMAIN_PQ_PUBKEY}" "${ORG_HASH}" >"${DDS_TOML}.new"
  mv -f "${DDS_TOML}.new" "${DDS_TOML}"
  echo "  Written: ${DDS_TOML}"
fi

echo ""
echo "[5/7] Starting dds-node..."
STEP="starting the DDS service"
if [[ "$(svc_manager)" == "systemd" ]]; then systemctl daemon-reload || true; fi
# Enable for boot as well as start now: a running-but-not-enabled node
# would vanish on reboot.
svc_enable dds-node || echo "  Note: the service could not be set to start at boot."
if ! svc_restart dds-node || ! wait_for_node 30; then
  echo "Error: the DDS service did not start. See why: $(svc_logs_hint dds-node)" >&2
  exit 1
fi
# Admission watchdog (0c41536 port) — external backstop that restarts
# the node if peers stay connected-but-unadmitted for ~15 min.
svc_enable dds-watchdog || echo "  Note: the watchdog could not be started."

echo ""
echo "[6/7] Enrolling this machine as a device..."
STEP="registering this machine"
# A run that stopped right after registering must not register it twice.
DEVICE_URN="$(api_get /v1/devices | helper self-device || true)"
if [[ -z "${DEVICE_URN}" ]]; then
  # shellcheck disable=SC1091
  OS_VERSION="$( (. /etc/os-release && echo "${PRETTY_NAME:-}") 2>/dev/null || true)"
  BODY="$(DDS_HOST="$(hostname)" DDS_OS_VERSION="${OS_VERSION}" DDS_UNIT="${ORG_HASH}" \
    DDS_TAGS="bootstrap-node" helper device-body)"
  ENROLL_RESP="$(api_post /v1/enroll/device "${BODY}")" || {
    echo "Error: this machine could not be registered. Details: $(svc_logs_hint dds-node)" >&2
    exit 1
  }
  DEVICE_URN="$(printf '%s' "${ENROLL_RESP}" | helper field urn)"
fi
[[ -n "${DEVICE_URN}" ]] || { echo "Error: the DDS service gave no device ID." >&2; exit 1; }
echo "  device_urn: ${DEVICE_URN}"

STEP="configuring the policy agent"
setup_agent "${DEVICE_URN}" || true

# dds-node's C-2 security gate refuses every POST /v1/admin/setup call
# until this out-of-band sentinel exists (blocks a local unprivileged
# process from self-enrolling as admin). It's checked live on each
# request, so no restart is needed. Consumed (deleted) automatically the
# moment admin_setup succeeds, hence not recreated once there is an admin.
echo ""
echo "[7/7] Marking ready for first-admin bootstrap..."
STEP="opening the first-admin setup"
if [[ -z "$(toml_value bootstrap_admin_urn "${DDS_TOML}")" ]]; then
  touch "${NODE_DATA}/.bootstrap"
fi
env_set PEER_ID "${PEER_ID}"
env_set DEVICE_URN "${DEVICE_URN}"
trap - EXIT

echo ""
echo "============================================================"
echo "  DDS Domain Bootstrap Complete"
echo "============================================================"
echo ""
echo "  Domain:     ${DOMAIN_NAME}"
echo "  Domain ID:  ${DOMAIN_ID}"
echo "  Device URN: ${DEVICE_URN}"
echo "  Peer ID:    ${PEER_ID}"
echo "              Write it down: it is needed to block this machine if it is lost."
echo "  Config:     ${DDS_TOML}"
echo ""
echo "  Back up these two files now. Without them no machine can ever be added to"
echo "  this domain, renewed or blocked, and they cannot be made again:"
echo "    ${DOMAIN_KEY}"
echo "    ${DOMAIN_TOML}"
case "$(helper key-kind "${DOMAIN_KEY}")" in
  security-key)
    echo "  The backup is useless without the security key that you touched for the domain."
    echo "  There is no spare. Keep that key safe too, but not together with the files." ;;
  passphrase)
    echo "  The backup is useless without the domain passphrase. Write the passphrase down and"
    echo "  keep it safe too, but not together with the files." ;;
esac
echo ""
echo "  Next steps:"
echo "    1. Create the first admin:   sudo dds-enroll-admin"
echo "       (this also makes the file for adding other machines)"
echo "    2. Add another machine:      sudo dds-domain   and choose Add another machine"
echo "    3. Check at any time:        sudo dds-status"
echo ""
if [[ -x "${FIDO2_CLI}" && -e "${NODE_DATA}/.bootstrap" ]] \
  && confirm "Create the first admin now? You need a security key." Y; then
  exec /usr/bin/dds-enroll-admin
fi
