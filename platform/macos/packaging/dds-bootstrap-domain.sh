#!/bin/zsh
# DDS Domain Bootstrap — initialize the first node and enroll this machine.
#
# Run after installing the DDS Platform package:
#   sudo dds-bootstrap-domain
#
# This script:
#   1. Creates a new DDS domain (domain.toml + domain_key.bin)
#   2. Generates the node's P2P identity
#   3. Self-admits this node into the domain
#   4. Writes dds.toml configuration
#   5. Starts the dds-node LaunchDaemon
#   6. Enrolls this Mac as a device
#   7. Starts the policy agent
#
# Every step checks whether it is already done, so running the script
# again after a failure continues where it stopped.
#
# After this, run: sudo dds-enroll-admin
set -euo pipefail

DDS_COMMON="${0:A:h}/../lib/dds/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || DDS_COMMON="${0:A:h}/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || { echo "Error: DDS is not completely installed. Install the DDS package again." >&2; exit 1; }
source "${DDS_COMMON}"

DOMAIN_TOML="${NODE_DATA}/domain.toml"
DOMAIN_KEY="${NODE_DATA}/domain_key.bin"
APPSETTINGS="${DDS_ROOT}/appsettings.json"
# What was typed and found so far. It becomes bootstrap.env at the very
# end, so bootstrap.env means "finished".
SETUP_ENV="${NODE_DATA}/setup.env"

require_root
trap remove_private_files EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# ---- Preflight: everything that can be checked before a change --------

[[ -x "${NODE_BIN}" ]] || die "dds-node is not installed (${NODE_BIN}). Install the DDS package again."

# Before everything else: without its description a domain has no name, and
# every later step would fail.
if [[ -f "${DOMAIN_KEY}" && ! -f "${DOMAIN_TOML}" ]]; then
  err "This Mac holds the key of a domain (${DOMAIN_KEY}), but the file that describes the domain is missing: domain.toml."
  say "Nothing was changed. Do not delete the key: the domain cannot be managed without it." >&2
  say "Copy domain.toml from your backup, or from another machine of this domain, to this folder:" >&2
  say "  ${NODE_DATA}" >&2
  say "Then run this again: sudo dds-bootstrap-domain" >&2
  if [[ ! -f "${BOOTSTRAP_ENV}" && ! -f "${NODE_DATA}/admission.cbor" ]]; then
    say "If the very first setup was interrupted, this domain was never used and there is no such file." >&2
    say "In that case move domain_key.bin to another folder and run this again to start from the beginning." >&2
  fi
  exit 1
fi

# A member of the domain that got the domain key from the backup has an admin
# in its settings, but no bootstrap.env.
if [[ -f "${DOMAIN_KEY}" ]] && [[ -f "${BOOTSTRAP_ENV}" || ( ! -f "${SETUP_ENV}" && -n "$(first_admin)" ) ]]; then
  say "This Mac already runs domain '$(toml_string "${DOMAIN_TOML}" name)'."
  if [[ -n "$(first_admin)" ]]; then
    say "It has an admin already. To add people: sudo dds-user"
    say "To add another machine: sudo dds-domain"
  else
    say "Next: sudo dds-enroll-admin"
  fi
  exit 0
fi

# A joined Mac holds an admission certificate but no domain key.
if [[ -f "${NODE_DATA}/admission.cbor" && ! -f "${DOMAIN_KEY}" ]]; then
  err "This Mac is already a member of domain '$(toml_string "${DOMAIN_TOML}" name)', which was started on another machine."
  say "Nothing was changed. To start a new domain on this Mac, first remove DDS with: sudo dds-uninstall" >&2
  exit 1
fi

[[ -f "${APPSETTINGS}" ]] || die "${APPSETTINGS} is missing. Install the DDS package again."

say ""
say "=== DDS Domain Bootstrap ==="
say ""

mkdir -p "${NODE_DATA}"
chmod 700 "${NODE_DATA}"

if [[ -f "${DOMAIN_TOML}" && ! -f "${DOMAIN_KEY}" ]]; then
  say "The last setup stopped before the domain key was created. Starting again."
  mv -f "${DOMAIN_TOML}" "${DOMAIN_TOML}.unfinished"
fi

# ---- What is already done? -------------------------------------------

config_is_for_this_domain() {
  local id="$(toml_string "${DOMAIN_TOML}" id)"
  [[ -n "${id}" ]] && grep -qF "\"${id}\"" "${DDS_TOML}" 2>/dev/null
}

first_open_step() {
  if [[ ! -f "${DOMAIN_KEY}" ]]; then print 1
  elif [[ ! -f "${NODE_DATA}/admission.cbor" ]]; then print 2
  elif ! config_is_for_this_domain; then print 4
  elif ! node_answers; then print 5
  elif [[ -z "$(env_get "${SETUP_ENV}" DEVICE_URN)" ]]; then print 6
  else print 7
  fi
}

# ---- Collect inputs ---------------------------------------------------

DOMAIN_NAME="" ORG_HASH="" FIDO2_FLAG=""
NAME_RULE="Use letters, digits, '-' or '.', without spaces, for example"
valid_name() { [[ "$1" =~ '^[A-Za-z0-9][A-Za-z0-9.-]*$' ]]; }

ask_org() {
  while true; do
    ask "Short organization name (for example acme): "
    ORG_HASH="${REPLY}"
    valid_name "${ORG_HASH}" && return 0
    say "${NAME_RULE} acme."
  done
}

ask_new_passphrase() {
  local first
  while true; do
    ask_secret "Passphrase for the domain key: "
    first="${REPLY}"
    if [[ "${first}" != *[![:space:]]* ]]; then
      say "The passphrase cannot be empty."
      continue
    fi
    if (( ${#first} < 12 )); then
      say "The passphrase is too short. Use at least 12 characters."
      continue
    fi
    ask_secret "The same passphrase again: "
    [[ "${REPLY}" == "${first}" ]] && break
    say "The two passphrases are different. Try again."
  done
  REPLY=""
  export DDS_DOMAIN_PASSPHRASE="${first}"
}

if [[ -f "${DOMAIN_KEY}" ]]; then
  DOMAIN_NAME="$(toml_string "${DOMAIN_TOML}" name)"
  # setup.env is written right before the domain is made here. Without it the
  # two files came from a backup.
  if [[ -f "${SETUP_ENV}" ]]; then
    step="$(first_open_step)"
    if ! ask_yes_no "Setup of domain '${DOMAIN_NAME}' did not finish. Continue from step ${step}?" y; then
      say "Nothing was changed. Run this again to continue."
      exit 0
    fi
  else
    say "This Mac has the key of the domain '${DOMAIN_NAME}' from a backup. This makes it the"
    say "first machine of the domain again. Then you create an admin and approve the people again."
    say ""
    say "Do this only when NO other machine of the domain is left. If one still works, copy"
    say "domain_key.bin to that one instead: it knows the admins and the people. Then run there"
    say "sudo dds-domain and choose 2 (Add another machine)."
    if ! ask_yes_no "Is no other machine of the domain left?" n; then
      say "Nothing was changed."
      exit 0
    fi
  fi
  ORG_HASH="$(env_get "${SETUP_ENV}" ORG_HASH)"
  if [[ -z "${ORG_HASH}" ]] && config_is_for_this_domain; then
    ORG_HASH="$(toml_string "${DDS_TOML}" org_hash)"
  fi
  valid_name "${ORG_HASH}" || ask_org
else
  while true; do
    ask "Domain name (for example acme.corp): "
    DOMAIN_NAME="${REPLY}"
    valid_name "${DOMAIN_NAME}" && break
    say "${NAME_RULE} acme.corp."
  done
  ask_org
  say ""
  say "The domain key is needed to add, renew and block machines. It is best protected by a"
  say "security key. But if that security key is lost, the domain cannot be managed any more."
  say "There is no spare key."
  if ask_yes_no "Protect the domain key with a security key?" y; then
    FIDO2_FLAG="--fido2"
    ask "Plug in your security key, then press Enter. "
  else
    say "The passphrase needs at least 12 characters. It is needed again to add machines."
    say "Store it somewhere safe: nobody can recover it."
    ask_new_passphrase
  fi
fi
env_set "${SETUP_ENV}" ORG_HASH "${ORG_HASH}"

# stop_at STEP TEXT — one ending for every failed step.
stop_at() {
  say "" >&2
  err "$2"
  say "Setup stopped at step $1 of 7. What was done so far is kept." >&2
  say "Solve the problem, then run this again to continue: sudo dds-bootstrap-domain" >&2
  exit 1
}

# ---- 1. Domain --------------------------------------------------------

say ""
if [[ -f "${DOMAIN_KEY}" ]]; then
  say "[1/7] Domain '${DOMAIN_NAME}' exists."
else
  say "[1/7] Creating domain '${DOMAIN_NAME}'..."
  [[ -z "${FIDO2_FLAG}" ]] || say "  Touch your security key each time it blinks (twice in this step)."
  if ! "${NODE_BIN}" init-domain --name "${DOMAIN_NAME}" --dir "${NODE_DATA}" ${FIDO2_FLAG} \
      || [[ ! -f "${DOMAIN_KEY}" || ! -f "${DOMAIN_TOML}" ]]; then
    say "" >&2
    err "The domain was not created. Nothing was set up; run this again to retry."
    exit 1
  fi
fi

DOMAIN_ID="$(toml_string "${DOMAIN_TOML}" id)"
DOMAIN_PUBKEY="$(toml_string "${DOMAIN_TOML}" pubkey)"
[[ -n "${DOMAIN_ID}" && -n "${DOMAIN_PUBKEY}" ]] || stop_at 1 "${DOMAIN_TOML} has no domain id or public key."
DOMAIN_PQ_PUBKEY="$(toml_string "${DOMAIN_TOML}" pq_pubkey)"

# ---- 2. Node identity -------------------------------------------------

say ""
say "[2/7] Preparing this Mac's network identity..."
# Loads the key when there is one. The node key stays unencrypted here,
# for LaunchDaemon use.
node_key="$(DDS_NODE_PASSPHRASE="" "${NODE_BIN}" gen-node-key --data-dir "${NODE_DATA}")" \
  || stop_at 2 "Could not create this Mac's network identity."
PEER_ID="$(awk '/peer_id:/ { print $2 }' <<< "${node_key}" | tail -n 1)"
[[ -n "${PEER_ID}" ]] || stop_at 2 "Could not read this Mac's peer ID."
# PQ-DEFAULT-2: capture this node's hybrid KEM pubkey so the self-admit
# cert lets peers encapsulate epoch-key releases to it. Without it,
# encrypted-gossip (enc-v3) peers can never deliver their epoch keys
# here and replication from this node's peers stays dark. The node
# repairs a missing one at its first start.
KEM_HEX="$(awk '/kem_pubkey_hex:/ { print $2 }' <<< "${node_key}" | tail -n 1)"

# ---- 3. Admission -----------------------------------------------------

say ""
if [[ -f "${NODE_DATA}/admission.cbor" ]]; then
  say "[3/7] This Mac is already admitted to the domain."
else
  say "[3/7] Admitting this Mac to its own domain..."
  ADMIT_ARGS=(
    admit
    --domain-key "${DOMAIN_KEY}"
    --domain "${DOMAIN_TOML}"
    --peer-id "${PEER_ID}"
    --out "${NODE_DATA}/admission.cbor"
    --ttl-days 3650
  )
  [[ -z "${KEM_HEX}" ]] || ADMIT_ARGS+=(--kem-pubkey "${KEM_HEX}")
  with_domain_key "${NODE_BIN}" "${ADMIT_ARGS[@]}" || stop_at 3 "The domain key did not sign this Mac's admission."
fi
unset DDS_DOMAIN_PASSPHRASE

# ---- 4. Configuration -------------------------------------------------

say ""
if config_is_for_this_domain; then
  # Never rewritten: it may already name the admins this Mac trusts.
  say "[4/7] The node configuration is in place."
else
  say "[4/7] Writing the node configuration..."
  [[ ! -s "${DDS_TOML}" ]] || cp -p "${DDS_TOML}" "${DDS_TOML}.previous"
  node_toml "${DOMAIN_NAME}" "${DOMAIN_ID}" "${DOMAIN_PUBKEY}" "${DOMAIN_PQ_PUBKEY}" "${ORG_HASH}" > "${DDS_TOML}.new"
  chmod 600 "${DDS_TOML}.new"
  mv -f "${DDS_TOML}.new" "${DDS_TOML}"
fi

# ---- 5. Node ----------------------------------------------------------

say ""
say "[5/7] Starting the DDS node..."
restart_service com.dds.node || true
if ! wait_for_node 30; then
  show_node_error
  stop_at 5 "The DDS node does not answer."
fi

# ---- 6. Device --------------------------------------------------------

say ""
say "[6/7] Registering this Mac as a device..."
# This Mac may be in the list already. It gets a new ID when its registration
# is renewed; the node knows it, setup.env has the first one.
DEVICE_URN="$(api "http://localhost/v1/devices" 2>/dev/null | js '
  const me = list(JSON.parse(input), "devices").find(d => d.is_self === true);
  return me ? clean(me.device_urn) : "";')" || DEVICE_URN=""
valid_urn "${DEVICE_URN}" || DEVICE_URN="$(env_get "${SETUP_ENV}" DEVICE_URN)"
if [[ -z "${DEVICE_URN}" ]]; then
  body="$(js 'return JSON.stringify({ label: args[0], device_id: "DDS-MACOS-" + args[0].toUpperCase(),
    hostname: args[1], os: "macOS", os_version: args[2], tpm_ek_hash: null, org_unit: args[3], tags: ["bootstrap-node"] });' \
    "$(short_host)" "$(hostname)" "$(sw_vers -productVersion 2>/dev/null || print unknown)" "${ORG_HASH}" < /dev/null)"
  api_post /v1/enroll/device "${body}" || stop_at 6 "${API_ERROR}"
  DEVICE_URN="$(print -r -- "${API_BODY}" | json_field urn)" || DEVICE_URN=""
  valid_urn "${DEVICE_URN}" || stop_at 6 "The node did not return an ID for this Mac."
fi
env_set "${SETUP_ENV}" DEVICE_URN "${DEVICE_URN}"

# **SC-3** — stamp Policy Agent install-time pinning fields. The agent's
# `Program.cs` fails closed unless both `PinnedNodePubkeyB64` and
# `DeviceUrn` are configured. We fetch the live node pubkey from
# `/v1/node/info` so the agent rejects any future imposter-node
# response (H-3 in the security review). Without the pubkey stamp the
# agent would crash-loop until an operator edited the file by hand.
NODE_PUBKEY_B64="$(api "http://localhost/v1/node/info" | json_field node_pubkey_b64)" || NODE_PUBKEY_B64=""
[[ -n "${NODE_PUBKEY_B64}" ]] || stop_at 6 "Could not read the node's public key."
js '
  const cfg = JSON.parse(input);
  cfg.DdsPolicyAgent = cfg.DdsPolicyAgent || {};
  cfg.DdsPolicyAgent.DeviceUrn = args[0];
  cfg.DdsPolicyAgent.PinnedNodePubkeyB64 = args[1];
  return JSON.stringify(cfg, null, 2);' "${DEVICE_URN}" "${NODE_PUBKEY_B64}" < "${APPSETTINGS}" > "${APPSETTINGS}.new" \
  || { rm -f "${APPSETTINGS}.new"; stop_at 6 "${APPSETTINGS} is not valid JSON. Install the DDS package again."; }
chmod "$(stat -f '%Lp' "${APPSETTINGS}" 2>/dev/null || print 644)" "${APPSETTINGS}.new"
mv -f "${APPSETTINGS}.new" "${APPSETTINGS}"
say "  Device ID: ${DEVICE_URN}"

# ---- 7. Agent and watchdog --------------------------------------------

say ""
say "[7/7] Starting the policy agent..."
restart_service com.dds.policyagent || stop_at 7 "launchd could not start the policy agent (com.dds.policyagent)."
# Admission watchdog (0c41536 port) — external backstop that restarts
# the node if peers stay connected-but-unadmitted for ~15 min. Enabled
# alongside the node; 5-minute cadence via StartInterval.
restart_service com.dds.watchdog || say "  Note: the watchdog (com.dds.watchdog) could not be started; the domain works without it." >&2

# dds-node's C-2 security gate refuses every POST /v1/admin/setup call
# until this out-of-band sentinel exists (blocks a local unprivileged
# process from self-enrolling as admin). It's checked live on each
# request, not cached at node startup, so creating it here — after the
# service is already running — is sufficient; no restart needed.
# Consumed (deleted) automatically the moment admin_setup succeeds.
# Not when an admin exists already: that would open the gate for nothing.
if [[ -z "$(first_admin)" ]]; then
  touch "${NODE_DATA}/.bootstrap"
fi

# Other DDS tools read this file.
env_set "${SETUP_ENV}" DOMAIN_NAME "${DOMAIN_NAME}"
env_set "${SETUP_ENV}" DOMAIN_ID "${DOMAIN_ID}"
env_set "${SETUP_ENV}" DOMAIN_PUBKEY "${DOMAIN_PUBKEY}"
env_set "${SETUP_ENV}" PEER_ID "${PEER_ID}"
mv -f "${SETUP_ENV}" "${BOOTSTRAP_ENV}"

say ""
say "============================================================"
say "  Domain '${DOMAIN_NAME}' is running on this Mac"
say "============================================================"
say ""
say "  Peer ID:    ${PEER_ID}"
say "              Write it down: it is needed to block this Mac if it is lost."
say ""
say "  Back up these two files now. Without them no machine can ever be added to"
say "  this domain, renewed or blocked, and they cannot be made again:"
say "    ${DOMAIN_KEY}"
say "    ${DOMAIN_TOML}"
case "$(domain_key_kind)" in
  fido2)
    say "  The backup is useless without the security key that you touched for the domain."
    say "  There is no spare. Keep that key safe too, but not together with the files." ;;
  passphrase)
    say "  The backup is useless without the domain passphrase. Write the passphrase down and"
    say "  keep it safe too, but not together with the files." ;;
esac
say ""
say "  Next: create the first admin."
say "    sudo dds-enroll-admin"
say "  It also makes the file that other machines need to join."
say ""
say "  Check the node at any time: sudo dds-status"
say ""

if [[ -t 0 && -t 1 ]] && ask_yes_no "Create the first admin now?" y; then
  exec "${NODE_BIN:h}/dds-enroll-admin"
fi
