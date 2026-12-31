#!/bin/zsh
# DDS Uninstall — fully remove the DDS Platform from this Mac.
#
#   sudo dds-uninstall [-f|--force] [-k|--keep-data]
#
# Mirrors platform/windows/installer/scripts/Uninstall-Dds.ps1's
# -Force/-KeepData/"type WIPE to confirm" pattern: this is a destructive
# operation (it can permanently remove this node's domain key and
# admission cert) and deserves that ceremony even though the rest of
# this project's macOS tooling stays deliberately simple.
#
# -f, --force       Skip the confirmation prompt.
# -k, --keep-data   Remove binaries/LaunchDaemons, but leave "/Library/
#                   Application Support/DDS" (domain key, admission cert,
#                   node identity) and the keychain item that unlocks the
#                   node identity in place.
set -euo pipefail

DDS_COMMON="${0:A:h}/../lib/dds/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || DDS_COMMON="${0:A:h}/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || { echo "Error: DDS is not completely installed. Install the DDS package again." >&2; exit 1; }
source "${DDS_COMMON}"

FORCE=0
KEEP_DATA=0
for arg in "$@"; do
  case "${arg}" in
    -f|--force) FORCE=1 ;;
    -k|--keep-data) KEEP_DATA=1 ;;
    *) say "Unknown option: ${arg}. Use --keep-data, --force or no option." >&2; exit 2 ;;
  esac
done

require_root

PKG_ID="com.dds.platform"
BINARIES=(dds-node dds dds-fido2-test dds-fido2 dds-bootstrap-domain dds-enroll-admin \
          dds-admit-node dds-domain dds-user dds-account dds-verify-replication \
          dds-status dds-uninstall)
SBIN_HELPERS=(dds-keychain-seal dds-keychain-unseal dds-launchd-wrapper dds-watchdog \
              dds-policyagent-wrapper)
SERVICES=(com.dds.watchdog com.dds.policyagent com.dds.node)
KEYCHAIN_SERVICE="DDS Node Passphrase"
KEYCHAIN="/Library/Keychains/System.keychain"
DOMAIN_NAME="$(toml_string "${NODE_DATA}/domain.toml" name)"

say ""
say "=== DDS Uninstall ==="
say ""
if [[ ${KEEP_DATA} -eq 1 ]]; then
  say "This stops DDS and removes its programs from this Mac."
  say "Its data stays in ${DDS_ROOT}: when DDS is installed again,"
  say "this Mac is still a member of the domain."
else
  say "This takes this Mac out of its DDS domain and uninstalls DDS:"
  say "  - it stops DDS and removes its programs"
  say "  - it deletes this Mac's identity, its admission, its DDS settings, the admin keys made"
  say "    on this Mac and the list of applied policies (all in ${DDS_ROOT})"
  say "  - it deletes the passphrase of these keys from the System Keychain, and the logs"
  say "To join a domain again, DDS has to be installed again first."
  say "(To uninstall only the programs and keep the data: sudo dds-uninstall --keep-data)"
  if [[ -f "${NODE_DATA}/domain_key.bin" ]]; then
    say ""
    say "WARNING: THE KEY OF THE DOMAIN '${DOMAIN_NAME}' IS ON THIS MAC AND WILL BE DELETED."
    say "Without it no machine can ever be added to the domain again, and it cannot be made"
    say "a second time. If you have no copy, stop here and first copy these files to a safe place:"
    say "  ${NODE_DATA}/domain_key.bin"
    say "  ${NODE_DATA}/domain.toml"
  fi
fi
say "Accounts that DDS made on this Mac stay, but DDS does not manage them any more."
say ""

if [[ ${FORCE} -eq 0 ]]; then
  confirmed=0
  if [[ ${KEEP_DATA} -eq 1 ]]; then
    ask_yes_no "Remove the DDS programs and keep all data?" n && confirmed=1
  elif [[ -f "${NODE_DATA}/domain_key.bin" && -n "${DOMAIN_NAME}" ]]; then
    ask "Type the name of the domain (${DOMAIN_NAME}) to delete everything, Enter = stop: "
    [[ "${REPLY}" == "${DOMAIN_NAME}" ]] && confirmed=1
  else
    ask "Type WIPE to delete everything, Enter = stop: "
    [[ "${REPLY}" == "WIPE" ]] && confirmed=1
  fi
  if [[ ${confirmed} -eq 0 ]]; then
    say "Stopped. Nothing was changed."
    exit 0
  fi
fi

say ""
say "Stopping services..."
for s in "${SERVICES[@]}"; do
  launchctl bootout "system/${s}" 2>/dev/null || true
done

say "Removing programs..."
rm -f /Library/LaunchDaemons/com.dds.node.plist /Library/LaunchDaemons/com.dds.policyagent.plist /Library/LaunchDaemons/com.dds.watchdog.plist
for b in "${BINARIES[@]}"; do
  rm -f "/usr/local/bin/${b:?}"
done
for h in "${SBIN_HELPERS[@]}"; do
  rm -f "/usr/local/sbin/${h:?}"
done
rm -rf /usr/local/lib/dds /usr/local/share/doc/dds
pkgutil --forget "${PKG_ID}" >/dev/null 2>&1 || true

if [[ ${KEEP_DATA} -eq 0 ]]; then
  say "Removing data and logs..."
  # By service only: older versions stored it under the Mac's name of that
  # day. With --keep-data it stays, because it unlocks the kept identity.
  for i in 1 2 3 4 5; do
    security delete-generic-password -s "${KEYCHAIN_SERVICE}" "${KEYCHAIN}" >/dev/null 2>&1 || break
  done
  rm -rf "/Library/Application Support/DDS"
  rm -rf /var/log/dds
  rm -f /var/log/dds-policyagent.out /var/log/dds-policyagent.err
fi

LEFT=()
for s in "${SERVICES[@]}"; do
  launchctl print "system/${s}" >/dev/null 2>&1 && LEFT+=("the service ${s} is still loaded")
done
[[ ${KEEP_DATA} -eq 0 && -d "${DDS_ROOT}" ]] && LEFT+=("${DDS_ROOT} still exists")

say ""
if (( ${#LEFT} > 0 )); then
  say "DDS was not removed completely:" >&2
  for item in "${LEFT[@]}"; do say "  ${item}" >&2; done
  say "Restart this Mac, then remove what is left." >&2
  exit 1
fi

if [[ ${KEEP_DATA} -eq 1 ]]; then
  say "The DDS programs are removed. The data is still in ${DDS_ROOT}."
  exit 0
fi
say "DDS is removed from this Mac."
if [[ -n "${DOMAIN_NAME}" ]]; then
  say "This Mac is still admitted in the domain '${DOMAIN_NAME}': the other machines keep it in"
  say "their device list. Policies that name it do nothing any more."
fi
