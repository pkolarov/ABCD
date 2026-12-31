#!/usr/bin/env bash
# DDS Account — create/modify/disable/enable/delete a local Linux
# account on managed devices, via published policy.
#
# Linux port of platform/macos/packaging/dds-account.sh.
#   sudo dds-account
#
# Account directives are delivered as policy documents
# (LinuxPolicyDocument.linux.local_users) that the Policy Agent on each
# matching device applies. Publishing replaces the whole document, so this
# script always starts from the current one and changes one account in it;
# the other people in the policy stay as they are.
set -uo pipefail

# shellcheck source=dds-common.sh
. "/usr/share/dds/dds-common.sh" || { echo "Error: DDS is not completely installed. Reinstall the dds-linux package." >&2; exit 1; }

require_root
require_tools node cli
require_node_up

dds() { "${DDS_CLI}" --node-url "${NODE_URL}" "$@"; }

# ------------------------------------------------- may this machine publish?

ensure_publisher_authorized() {
  local status node_urn
  if ! status="$(dds policy publisher-status --platform linux)"; then
    echo "Could not check whether this machine may publish account policies." >&2
    return 1
  fi
  if grep -qE 'Can publish:[[:space:]]*YES' <<<"${status}"; then
    echo "This machine is allowed to publish account policies."
    return 0
  fi

  echo "This machine is not allowed to publish account policies yet. An admin has to allow"
  echo "it once, with the ADMIN's security key (touch and PIN)."
  require_tools fido2
  confirm "Do that now?" Y || { echo "Nothing was published."; return 1; }
  choose_signer || return 1

  if ! dds policy publisher-init --platform linux >/dev/null; then
    echo "This machine could not be prepared for publishing (see above). Nothing was published." >&2
    return 1
  fi
  node_urn="$(awk '/Node URN:/ { print $3 }' <<<"${status}")"
  [[ -n "${node_urn}" ]] || { echo "Error: could not determine this machine's ID." >&2; return 1; }

  if run_signed vouch --subject-urn "${node_urn}" --purpose "dds:policy-publisher-linux" \
    && dds policy publisher-status --platform linux | grep -qE 'Can publish:[[:space:]]*YES'; then
    echo ""
    echo "This machine is allowed to publish account policies now."
    return 0
  fi
  echo "" >&2
  echo "This machine is still not allowed to publish account policies. Nothing was published." >&2
  echo "Try again with an admin's security key." >&2
  return 1
}

# ---------------------------------------------------------- which machines
#
# Device URNs are long, opaque, and — critically — a wrong one produces a
# policy that publishes successfully and is then silently never applied.
# So machines are picked from the domain's own list.

SCOPE_TAGS=""
SCOPE_UNITS=""
SCOPE_DEVICES="" # one ID per line

pick_machines() {
  local urns=() texts=() urn text n=0 answer part out bad
  while IFS=$'\t' read -r urn text; do
    [[ -n "${urn}" ]] || continue
    urns[n]="${urn}"
    texts[n]="${text}"
    n=$((n + 1))
  done < <(helper devices linux <"${WORK}/devices")
  helper left-out devices <"${WORK}/devices"
  if ((n == 0)); then
    echo "No Linux machine is registered in this domain yet."
    return 1
  fi
  echo ""
  local i
  for ((i = 0; i < n; i++)); do printf '  %2d) %s\n' "$((i + 1))" "${texts[$i]}"; done
  while true; do
    ask answer "Machine number(s), separated by commas (Enter = go back): " || return 1
    [[ -n "${answer}" ]] || return 1
    out=""
    bad=""
    # A mistyped number must not quietly leave a machine out.
    for part in ${answer//,/ }; do
      if [[ "${part}" =~ ^[0-9]{1,6}$ ]] && ((10#${part} >= 1 && 10#${part} <= n)); then
        out="${out:+${out}$'\n'}${urns[$((10#${part} - 1))]}"
      else
        bad="${part}"
      fi
    done
    if [[ -n "${bad}" ]]; then
      echo "  There is no machine '${bad}' in the list. Type numbers from 1 to ${n}."
      continue
    fi
    [[ -n "${out}" ]] || continue
    SCOPE_DEVICES="${out}"
    return 0
  done
}

choose_scope() {
  local answer
  SCOPE_TAGS=""
  SCOPE_UNITS=""
  SCOPE_DEVICES=""
  while true; do
    echo ""
    echo "On which machines?"
    echo "  1) Only machines I pick from a list (machines added later are NOT included)"
    echo "  2) All machines with a tag (also ones added later)"
    echo "  3) All machines in an organization unit (also ones added later)"
    echo "  4) ALL Linux machines in the domain (also ones added later)"
    ask answer "Choice [1-4, Enter = go back]: " || return 1
    case "${answer}" in
      "") return 1 ;;
      1) pick_machines && return 0 ;;
      2)
        echo "Every machine has a tag: auto-provisioned if it joined, bootstrap-node if it is the first one."
        ask SCOPE_TAGS "Tag(s), separated by commas: " || return 1
        [[ -n "${SCOPE_TAGS//[, ]/}" ]] && return 0 ;;
      3)
        ask SCOPE_UNITS "Organization unit(s), separated by commas: " || return 1
        [[ -n "${SCOPE_UNITS//[, ]/}" ]] && return 0 ;;
      4)
        ask answer "This reaches EVERY Linux machine. Type ALL to confirm: " || return 1
        [[ "${answer}" == "ALL" ]] && return 0 ;;
      *) echo "  Type a number from 1 to 4." ;;
    esac
  done
}

# --------------------------------------------------------- find the policy

POLICY_ID=""

# IDs of the published policies that have an entry for this account.
policies_with() {
  local urn id
  helper devices linux <"${WORK}/devices" | cut -f1 | while IFS= read -r urn; do
    dds platform linux policies --device-urn "${urn}" --json 2>/dev/null </dev/null | helper policy-ids
  done | sort -u | while IFS= read -r id; do
    dds policy current --platform linux --policy-id "${id}" --json >"${WORK}/probe" 2>/dev/null </dev/null || continue
    [[ -z "$(helper policy-brief "${WORK}/probe" "$1" | sed -n 5p)" ]] || printf '%s\n' "${id}"
  done
}

choose_policy() {
  local ids=() id n=0 answer fallback="accounts/$1"
  echo "Looking for policies that manage '$1' already..."
  while IFS= read -r id; do
    ids[n]="${id}"
    n=$((n + 1))
  done < <(policies_with "$1")
  if ((n == 1)); then
    POLICY_ID="${ids[0]}"
    echo "The account '$1' is managed by the policy '${POLICY_ID}'. It will be updated."
    return 0
  fi
  if ((n > 1)); then
    echo "Several policies manage the account '$1':"
    local i
    for ((i = 0; i < n; i++)); do printf '  %2d) %s\n' "$((i + 1))" "${ids[$i]}"; done
    while true; do
      ask answer "Which one do you want to change (Enter = go back): " || return 1
      [[ -n "${answer}" ]] || return 1
      if [[ "${answer}" =~ ^[0-9]{1,3}$ ]] && ((10#${answer} >= 1 && 10#${answer} <= n)); then
        POLICY_ID="${ids[$((10#${answer} - 1))]}"
        return 0
      fi
      echo "  Type a number from 1 to ${n}."
    done
  fi
  echo ""
  echo "No active policy manages the account '$1' yet. A policy is a named list of accounts for a set"
  echo "of machines. Type the name of an existing one to add the account to it."
  while true; do
    ask POLICY_ID "Policy name [${fallback}]: " "${fallback}" || return 1
    [[ "${POLICY_ID}" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ ]] && return 0
    echo "  Use letters, digits, '.', '_', '/' or '-', without spaces."
  done
}

# ------------------------------------------------------------ account fields

# ask_field VARIABLE "question" "current value" RULE "what is allowed"
# Empty keeps the current value.
ask_field() {
  local _now=""
  [[ -n "$3" ]] && _now=" [$3]"
  while true; do
    ask "$1" "$2${_now}: " || return 1
    [[ -z "${!1}" || "${!1}" =~ $4 ]] && return 0
    echo "  $5"
  done
}

current() { helper account-field "${WORK}/current" "${USERNAME}" "$1"; }

NEW_FULL_NAME=""
NEW_SHELL=""
NEW_UID=""
NEW_GROUPS=""
NEW_CLAIM=""

ask_fields() { # ACTION
  local claim question="Enter = nobody" name_rule='^[^:]+$' group_rule='^[A-Za-z0-9_][A-Za-z0-9_-]*( *, *[A-Za-z0-9_][A-Za-z0-9_-]*)*$'
  echo ""
  [[ "$1" == "Modify" ]] && echo "Press Enter to leave something as it is."
  ask_field NEW_FULL_NAME "Full name" "$(current full_name)" "${name_rule}" "The name cannot contain ':'." || return 1
  ask_field NEW_SHELL "Shell" "$(current shell)" '^/[A-Za-z0-9/._+-]+$' "Type a full path, for example /bin/bash." || return 1
  if [[ "$1" == "Create" ]]; then
    NEW_SHELL="${NEW_SHELL:-/bin/bash}"
    ask_field NEW_UID "User number (UID, Enter = chosen by the machine)" "" '^[1-9][0-9]{3,8}$' \
      "Type a number of 1000 or more, or press Enter." || return 1
    ask_field NEW_GROUPS "Extra groups, for example sudo,docker (Enter = none)" "" "${group_rule}" \
      "Use group names separated by commas." || return 1
  else
    ask_field NEW_GROUPS "Extra groups, separated by commas (- = none)" "$(current groups)" "^-\$|${group_rule}" \
      "Use group names separated by commas, or - for none." || return 1
  fi

  claim="$(current claim_subject_urn)"
  if [[ "$1" == "Modify" ]]; then
    if [[ -n "${claim}" ]]; then
      echo "The account is linked to this person in DDS: ${claim}"
    else
      echo "The account is not linked to a person in DDS. That is optional."
    fi
    confirm "Change that?" N || return 0
    NEW_CLAIM="-"
  fi
  # F4 (2026-09-07 review): pam_dds may authenticate only this DDS person as
  # this account; the node refuses every other subject. No package contains
  # pam_dds yet, so the question must not promise a login.
  echo ""
  echo "Optional: link '${USERNAME}' to a person in DDS. Only a login module that asks DDS uses"
  echo "this (pam_dds, not part of this package). It does not let the security key in by itself."
  echo "Whose account is it? (${question})"
  if choose_person approved "Person"; then NEW_CLAIM="${PICKED_ID}"; fi
}

# ------------------------------------------------------------------ actions

change_account() {
  local answer action verb brief last others scope enforcement new_scope=0 found version creates
  WORK="$(mktemp -d "${NODE_DATA}/dds-account.XXXXXX")" || return 1
  # shellcheck disable=SC2064  # the name must be fixed now
  trap "rm -rf '${WORK}'" EXIT

  ensure_publisher_authorized || return 1

  echo ""
  echo "What do you want to do with the account?"
  echo "  1) Create"
  echo "  2) Modify"
  echo "  3) Delete"
  echo "  4) Disable (block login, keep everything)"
  echo "  5) Enable again"
  while true; do
    ask answer "Choice [1-5, Enter = go back]: " || return 1
    case "${answer}" in
      "") return 0 ;;
      1) action="Create"; verb="created" ;;
      2) action="Modify"; verb="changed" ;;
      3) action="Delete"; verb="deleted" ;;
      4) action="Disable"; verb="disabled" ;;
      5) action="Enable"; verb="enabled" ;;
      *) echo "  Type a number from 1 to 5."; continue ;;
    esac
    break
  done

  while true; do
    ask USERNAME "Account name on the machines (e.g., jsmith): " || return 1
    if [[ "${USERNAME}" == "root" ]]; then
      echo "  The account root cannot be managed with DDS."
    elif [[ ! "${USERNAME}" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$ ]]; then
      echo "  Use up to 32 letters, digits, '.', '_' or '-', without spaces."
    elif [[ "${action}" == "Create" && ! "${USERNAME}" =~ ^[a-z_][a-z0-9_.-]*$ ]]; then
      echo "  A new Linux account starts with a lower-case letter and has no capitals."
    else
      break
    fi
  done

  dds platform devices --json >"${WORK}/devices" || {
    echo "The list of machines could not be read. Nothing was published." >&2
    return 1
  }
  choose_policy "${USERNAME}" || return 0

  # The version and the other accounts come from here. Guessing them would
  # replace other people's accounts or publish something no machine applies.
  dds policy current --platform linux --policy-id "${POLICY_ID}" --json >"${WORK}/current" || true
  brief="$(helper policy-brief "${WORK}/current" "${USERNAME}")"
  found="$(sed -n 1p <<<"${brief}")"
  if [[ "${found}" == "unreadable" || -z "${found}" ]]; then
    echo "The current policy '${POLICY_ID}' could not be read, so it cannot be changed safely." >&2
    echo "Nothing was published." >&2
    return 1
  fi
  version="$(sed -n 2p <<<"${brief}")"
  enforcement="$(sed -n 3p <<<"${brief}")"
  scope="$(sed -n 4p <<<"${brief}")"
  last="$(sed -n 5p <<<"${brief}")"
  others="$(sed -n 6p <<<"${brief}")"
  creates="$(sed -n 7p <<<"${brief}")"

  if [[ "${action}:${creates}" == "Create:yes" ]]; then
    echo "The policy '${POLICY_ID}' already creates '${USERNAME}'. Choose Modify to change it."
    return 1
  fi
  case "${action}:${last}" in
    Create:Disable | Modify:Disable)
      echo "The account '${USERNAME}' is disabled. Enable it first."
      return 1 ;;
    Modify:Delete | Disable:Delete | Enable:Delete)
      echo "The account '${USERNAME}' was deleted. Choose Create to make it again."
      return 1 ;;
    "${action}:${action}")
      if [[ "${action}" != "Modify" ]]; then
        echo "The account '${USERNAME}' is ${verb} by the policy '${POLICY_ID}' already. Nothing to do."
        return 0
      fi ;;
  esac

  if [[ "${found}" == "found" ]]; then
    echo ""
    echo "The policy '${POLICY_ID}' (version ${version}) covers: ${scope}"
    [[ -n "${others}" ]] && echo "It also manages: ${others}. They stay as they are."
    if ! confirm "Keep these machines?" Y; then
      new_scope=1
      [[ -n "${others}" ]] && echo "Note: this moves the accounts ${others} too."
      choose_scope || { echo "Nothing was published."; return 0; }
    fi
  else
    new_scope=1
    choose_scope || { echo "Nothing was published."; return 0; }
  fi

  if [[ "${action}" == "Create" || "${action}" == "Modify" ]]; then ask_fields "${action}" || return 1; fi

  echo ""
  case "${enforcement:-Enforce}" in
    Enforce)
      confirm "Apply it for real? (n = the machines only report what they would do)" Y || enforcement="Audit" ;;
    *)
      echo "This policy is set to '${enforcement}', so the machines do not apply it."
      if confirm "Apply it for real from now on?" N; then enforcement="Enforce"; fi ;;
  esac

  DDS_ACTION="${action}" DDS_USERNAME="${USERNAME}" DDS_POLICY_ID="${POLICY_ID}" \
    DDS_FULL_NAME="${NEW_FULL_NAME}" DDS_SHELL="${NEW_SHELL}" DDS_UID="${NEW_UID}" \
    DDS_GROUPS="${NEW_GROUPS}" DDS_CLAIM="${NEW_CLAIM}" DDS_ENFORCEMENT="${enforcement}" \
    DDS_NEW_SCOPE="${new_scope}" DDS_TAGS="${SCOPE_TAGS}" DDS_UNITS="${SCOPE_UNITS}" \
    DDS_DEVICES="${SCOPE_DEVICES}" \
    helper account-doc "${WORK}/current" "${WORK}/next" || return 1

  # ---- Say in plain words what will happen, then ask. ----
  local match count names
  match="$(helper scope-match "${WORK}/next" <"${WORK}/devices")"
  count="${match%%$'\t'*}"
  names="${match#*$'\t'}"
  echo ""
  echo "This will be published:"
  echo "  Account:   ${USERNAME} will be ${verb}"
  echo "  Machines:  ${count} now${names:+ (${names})}"
  echo "  Policy:    ${POLICY_ID}"
  [[ -n "${others}" ]] && echo "  Unchanged: ${others}"
  [[ "${enforcement:-Enforce}" == "Audit" ]] && echo "  Audit only: the machines report what they would do and change nothing."
  [[ "${enforcement}" == "Disabled" ]] && echo "  The policy is switched off, so the machines do nothing."
  [[ "${count}" == "0" ]] && echo "  NOTE: no registered Linux machine matches, so nothing happens for now."
  echo ""
  if [[ "${action}" == "Delete" ]]; then
    echo "The account is removed from these machines. The files in its home directory stay."
    echo "Accounts that existed before DDS managed them are not deleted. To only block the"
    echo "login, go back and choose Disable."
    ask answer "Type DELETE ${USERNAME} to confirm: " || return 1
    [[ "${answer}" == "DELETE ${USERNAME}" ]] || { echo "Nothing was published."; return 0; }
  else
    confirm "Publish?" N || { echo "Nothing was published."; return 0; }
  fi

  # The version is one above what was read, so a change somebody else made
  # in the meantime is refused by the node instead of being overwritten.
  if ! dds policy publish-linux --from-file "${WORK}/next" --json >"${WORK}/result"; then
    echo "" >&2
    echo "Nothing was published (see above). If the policy changed in the meantime, choose 1 again." >&2
    return 1
  fi
  echo ""
  helper publish-result "${enforcement:-Enforce}" <"${WORK}/result"
  if [[ "${action}:${enforcement:-Enforce}" == "Create:Enforce" ]]; then
    echo "A new account has no password. The person can log in after an administrator sets one,"
    echo "on each machine:  sudo passwd ${USERNAME}"
  fi
  echo "To check a machine, run there:  sudo dds-status"
}

# --------------------------------------------------------------------- menu

while true; do
  echo ""
  echo "=== DDS Account ==="
  echo ""
  echo "1) Create/modify/disable/enable/delete a local account"
  echo "2) Check / authorize this node to publish policy"
  echo "3) Exit"
  echo ""
  ask CHOICE "Choice [1-3]: " || exit 0
  echo ""
  case "${CHOICE}" in
    1) ACTION=change_account ;;
    2) ACTION=ensure_publisher_authorized ;;
    3) exit 0 ;;
    *) echo "There is no choice '${CHOICE}'. Type a number from 1 to 3."; continue ;;
  esac
  (require_node_up; "${ACTION}")
  # Ctrl-C and kill end the wizard.
  case $? in 129 | 130 | 143) exit 130 ;; esac
done
