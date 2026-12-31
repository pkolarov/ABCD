#!/bin/zsh
# DDS Domain — bootstrap, join, inspect, or decommission this node.
#
#   sudo dds-domain
#
# Menu around the other DDS commands. It comes back to the menu after each
# choice until Exit.
set -euo pipefail

DDS_COMMON="${0:A:h}/../lib/dds/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || DDS_COMMON="${0:A:h}/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || { echo "Error: DDS is not completely installed. Install the DDS package again." >&2; exit 1; }
source "${DDS_COMMON}"

TOOLS="${NODE_BIN:h}"

require_root
trap remove_private_files EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

domain_name() { toml_string "${NODE_DATA}/domain.toml" name; }

add_machine() {
  if [[ ! -f "${NODE_DATA}/domain_key.bin" ]]; then
    if [[ -f "${NODE_DATA}/admission.cbor" ]]; then
      say "This is not the first machine of the domain, so it has no domain key and cannot make"
      say "the join file. Run sudo dds-domain on the machine where the domain was started."
      say "If that machine is lost: copy domain_key.bin from the backup to this Mac, run"
      say "  sudo install -m 600 domain_key.bin \"${NODE_DATA}/\""
      say "and choose this again."
    else
      say "There is no domain on this Mac yet. Choose 1 to start one, or 3 to join one."
    fi
    return 1
  fi
  if [[ -z "$(first_admin)" ]]; then
    say "The domain has no admin yet. A machine that joins now would trust nobody."
    say "Create the first admin first: sudo dds-enroll-admin"
    return 1
  fi
  if ! bundle_is_current; then
    if ! update_bundle; then
      say "The join file was not made. Correct the problem above, then choose this again." >&2
      return 1
    fi
  elif ! bundle_names_an_address; then
    say "The join file does not say where this Mac is (an older version made it). Making it again."
    if ! update_bundle; then
      say "The old file stays. A machine that joins with it from another network has to be told the address by hand."
    fi
  fi
  show_join_steps
}

# Join files on a USB stick or in the Downloads folder of whoever ran sudo.
find_join_files() {
  setopt localoptions nullglob
  local home="${HOME}"
  [[ -z "${SUDO_USER:-}" ]] || home="/Users/${SUDO_USER}"
  JOIN_FILES=("/Volumes"/*/*.dds(-.) "${home}"/Downloads/*.dds(-.) "${home}"/Desktop/*.dds(-.))
}

# The backup of a domain is no join file, but a join file has the locked
# domain key in it, too.
is_domain_key() {
  LC_ALL=C grep -aqE 'credential_id|nonce' "$1" && ! LC_ALL=C grep -aqF domain_name "$1"
}
say_how_to_restore() {
  say "This is the key of a domain (domain_key.bin), not a join file."
  say "If the first machine of the domain is lost:"
  say "- Another machine of the domain still works: copy domain_key.bin to that one and put it"
  say "  into its folder. On a Mac:  sudo install -m 600 domain_key.bin \"${NODE_DATA}/\""
  say "  Then run there sudo dds-domain and choose 2 (Add another machine). It makes a join file."
  say "- No other machine is left: put both files of the backup into the folder of this Mac:"
  say "  sudo install -m 600 domain_key.bin domain.toml \"${NODE_DATA}/\""
  say "  Then choose 1 (Bootstrap) here."
}

join_domain() {
  local file="" rc=0
  local -a JOIN_FILES
  if [[ -f "${NODE_DATA}/domain_key.bin" ]]; then
    say "This Mac has the key of the domain '$(domain_name)', so it cannot join another one."
    return 1
  fi
  if [[ -f "${NODE_DATA}/admission.cbor" ]]; then
    if node_answers && agent_is_set_up; then
      say "This Mac already belongs to the domain '$(domain_name)'. Nothing to do."
      return 0
    fi
    say "This Mac was admitted to '$(domain_name)', but joining did not finish."
    say "This finishes it with the same join file."
  else
    say "You need the file provision.dds from the first machine of the domain. There,"
    say "sudo dds-domain and 'Add another machine to this domain' shows where it is."
  fi
  say ""
  find_join_files
  if (( ${#JOIN_FILES} > 0 )); then
    say "Join files found:"
    PICK_MANUAL=1 pick "File" "${JOIN_FILES[@]}" || rc=$?
    (( rc == 1 )) && return 0
    (( rc == 0 )) && file="${JOIN_FILES[${PICKED}]}"
  fi
  while [[ -z "${file}" ]]; do
    ask "Path to provision.dds (Enter = go back): "
    [[ -n "${REPLY}" ]] || return 0
    # A file dragged into Terminal arrives with its spaces escaped.
    file="${${(Q)REPLY}/#\~/${HOME}}"
    if [[ ! -f "${file}" ]]; then
      say "There is no file ${file}."
      file=""
    elif is_domain_key "${file}"; then
      say_how_to_restore
      file=""
    fi
  done
  local -a args=(provision "${file}")
  [[ ! -f "${NODE_DATA}/admission.cbor" ]] || args+=(--resume)
  if ! "${NODE_BIN}" "${args[@]}"; then
    say "" >&2
    say "Joining did not finish. Correct the problem above, then choose this again." >&2
    return 1
  fi
  say ""
  check_connection
  say "Check this Mac at any time with: sudo dds-status"
}

while true; do
  say ""
  say "=== DDS Domain ==="
  say ""
  say "1) Bootstrap this domain (first-time setup on this machine)"
  say "2) Add another machine to this domain"
  say "3) Join this machine to an existing domain"
  say "4) Show domain/node status"
  say "5) Advanced: admit a machine by its peer ID"
  say "6) Decommission this node (leave the domain and uninstall DDS)"
  say "7) Exit"
  say ""
  ask "Choice [1-7]: "
  say ""
  case "${REPLY}" in
    1) "${TOOLS}/dds-bootstrap-domain" || true ;;
    2) add_machine || true ;;
    3) join_domain || true ;;
    4) "${TOOLS}/dds-status" || true ;;
    5) "${TOOLS}/dds-admit-node" || true ;;
    6)
      "${TOOLS}/dds-uninstall" || true
      # This very script is gone after an uninstall.
      [[ -x "${TOOLS}/dds-domain" ]] || exit 0
      ;;
    7) exit 0 ;;
    "") ;;
    *) say "Please enter a number from 1 to 7." ;;
  esac
done
