#!/usr/bin/env bash
# DDS Domain — bootstrap, join, inspect, or decommission this node.
#
# Linux port of platform/macos/packaging/dds-domain.sh.
#   sudo dds-domain
#
# Menu around the other DDS commands. It comes back to the menu after each
# choice until Exit.
set -uo pipefail

# shellcheck source=dds-common.sh
. "/usr/share/dds/dds-common.sh" || { echo "Error: DDS is not completely installed. Reinstall the dds-linux package." >&2; exit 1; }

require_root
require_tools node

add_machine() {
  if [[ ! -f "${NODE_DATA}/domain_key.bin" ]]; then
    if [[ -f "${NODE_DATA}/admission.cbor" ]]; then
      echo "This is not the first machine of the domain, so it has no domain key and cannot make"
      echo "the join file. Run sudo dds-domain on the machine where the domain was started."
      echo "If that machine is lost: copy domain_key.bin from the backup to this machine, run"
      echo "  sudo install -m 0600 domain_key.bin ${NODE_DATA}/"
      echo "and choose this again."
    else
      echo "There is no domain on this machine yet. Choose 1 to start one, or 3 to join one."
    fi
    return 1
  fi
  local admin
  admin="$(toml_value bootstrap_admin_urn "${DDS_TOML}")"
  if [[ -z "${admin}" ]]; then
    echo "The domain has no admin yet. A machine that joins now would trust nobody."
    echo "Create the first admin first:  sudo dds-enroll-admin"
    return 1
  fi
  if [[ "$(bundle_admin)" != "${admin}" ]]; then
    if ! refresh_bundle; then
      echo "The join file was not made. Correct the problem above, then choose this again." >&2
      return 1
    fi
  elif ! bundle_names_an_address; then
    echo "The join file does not say where this machine is (an older version made it). Making it again."
    if ! refresh_bundle; then
      echo "The old file stays. A machine that joins with it from another network has to be told the address by hand."
    fi
  fi
  say_how_to_join
}

# The backup of a domain is no join file. Say what to do with it.
say_how_to_restore() {
  echo "  This is the key of a domain (domain_key.bin), not a join file."
  echo "  If the first machine of the domain is lost:"
  echo "  - Another machine of the domain still works: copy domain_key.bin to that one and put it"
  echo "    into its folder:  sudo install -m 0600 domain_key.bin ${NODE_DATA}/"
  echo "    Then run there  sudo dds-domain  and choose 2 (Add another machine). It makes a join file."
  echo "  - No other machine is left: put both files of the backup into the folder of this machine:"
  echo "    sudo install -m 0600 domain_key.bin domain.toml ${NODE_DATA}/"
  echo "    Then choose 1 (Bootstrap) here."
}

join_domain() {
  if [[ -f "${NODE_DATA}/domain_key.bin" ]]; then
    echo "This machine has the key of the domain '$(domain_name)', so it cannot join another one."
    return 1
  fi
  local file args=(provision --resume)
  if [[ -f "${NODE_DATA}/admission.cbor" ]]; then
    if node_up && [[ -n "$(api_get /v1/devices | helper self-device)" ]]; then
      echo "This machine already belongs to the domain '$(domain_name)'. Nothing to do."
      return 0
    fi
    echo "This machine was admitted to '$(domain_name)', but joining did not finish."
    echo "This finishes it."
    echo ""
  else
    echo "You need the file provision.dds from the first machine of the domain. There, sudo dds-domain"
    echo "and 'Add another machine' shows where it is and what else you need."
    echo ""
    while true; do
      ask file "Path to provision.dds (press Enter to go back): " || return 1
      [[ -n "${file}" ]] || return 0
      if [[ ! -f "${file}" ]]; then
        echo "  There is no file ${file}."
      elif [[ "$(helper bundle-info "${file}" | cut -f1)" == "-" && "$(helper key-kind "${file}")" != "unknown" ]]; then
        say_how_to_restore
      else
        break
      fi
    done
    args=(provision "${file}")
  fi
  if "${NODE_BIN}" "${args[@]}"; then
    echo ""
    check_connection
    echo "Check this machine at any time with  sudo dds-status"
  else
    echo "" >&2
    echo "Joining did not finish. Correct the problem above, then choose this again." >&2
    return 1
  fi
}

while true; do
  echo ""
  echo "=== DDS Domain ==="
  echo ""
  echo "1) Bootstrap this domain (first-time setup on this machine)"
  echo "2) Add another machine to this domain"
  echo "3) Join this machine to an existing domain"
  echo "4) Show domain/node status"
  echo "5) Advanced: admit a machine by its peer ID"
  echo "6) Decommission this node (leave the domain; DDS stays installed)"
  echo "7) Exit"
  echo ""
  ask CHOICE "Choice [1-7]: " || exit 0
  echo ""
  case "${CHOICE}" in
    1) /usr/bin/dds-bootstrap-domain ;;
    2) add_machine ;;
    3) join_domain ;;
    4) /usr/bin/dds-status ;;
    5) /usr/bin/dds-admit-node ;;
    6) /usr/local/sbin/dds-purge-node-identity ;;
    7) exit 0 ;;
    *) echo "There is no choice '${CHOICE}'. Type a number from 1 to 7." ;;
  esac
done
