#!/bin/zsh
# DDS User — enrol, approve, promote, demote, or offboard a person.
#
#   sudo dds-user
#
# Menu around `dds-fido2` (the security-key tool) and `dds` (the CLI).
# Everything that grants or removes trust needs an admin's security key
# (touch + PIN): that is the real security boundary, this script only
# asks the questions.
set -euo pipefail

DDS_COMMON="${0:A:h}/../lib/dds/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || DDS_COMMON="${0:A:h}/dds-common.sh"
[[ -r "${DDS_COMMON}" ]] || { echo "Error: DDS is not completely installed. Install the DDS package again." >&2; exit 1; }
source "${DDS_COMMON}"

require_root

# ---- Making this Mac an approver: the part that must be undone -------
#
# The node allows admin setup only while it trusts no admin, and only the
# first admin of a node may give out rights (H-8). So a joined Mac has to
# forget its admins for a moment. APPROVER_BACKUP is what dds.toml has to be
# afterwards. While that file exists the change is unfinished, also after a
# crash or a kill, and restore_admins ends it. The new admin then counts
# here exactly as long as on every other machine: while the other admins
# approve it.
APPROVER_BACKUP="${DDS_TOML}.before-approver"
SENTINEL="${NODE_DATA}/.bootstrap"
SENTINEL_MARK="created by dds-user"

# Rewrites the TOML text on stdin.
#   only [URN]     trust nobody, or only this admin, as the first one
#   first URN OWN  URN is the first admin again and OWN leaves the list: the
#                  node adds it by itself while the other admins approve it
edit_admins() {
  js '
    const rootsLine = /^[ \t]*trusted_roots[ \t]*=[ \t]*\[[^\]]*\][ \t]*$/m;
    const m = input.match(rootsLine);
    if (!m) throw new Error("no trusted_roots");
    const first = args[1] || "";
    let roots = first ? [first] : [];
    if (args[0] === "first")
      roots = roots.concat((m[0].match(/"[^"]+"/g) || []).map(r => r.slice(1, -1)).filter(r => r !== first && r !== args[2]));
    return input.replace(/^[ \t]*bootstrap_admin_urn[ \t]*=.*\n/m, "").replace(rootsLine, () =>
      "trusted_roots = [" + roots.map(r => "\"" + r + "\"").join(", ") + "]" +
      (first ? "\nbootstrap_admin_urn = \"" + first + "\"" : "")).replace(/\n$/, "");' "$@"
}

trusts_nobody() { grep -qE '^[[:space:]]*trusted_roots[[:space:]]*=[[:space:]]*\[[[:space:]]*\]' "$1"; }

# write_like_config FILE TEXT — with the rights of dds.toml.
write_like_config() {
  print -r -- "$2" > "$1.new" || return 1
  chmod "$(stat -f '%Lp' "${DDS_TOML}" 2>/dev/null || print 600)" "$1.new" || return 1
  mv -f "$1.new" "$1"
}

# Puts the previous admins back, byte for byte, whatever happened before.
restore_admins() {
  local first try
  [[ -f "${APPROVER_BACKUP}" ]] || return 0
  first="$(toml_string "${APPROVER_BACKUP}" bootstrap_admin_urn)"
  for try in 1 2; do
    if ! { cp -p "${APPROVER_BACKUP}" "${DDS_TOML}.new" && mv -f "${DDS_TOML}.new" "${DDS_TOML}"; }; then
      # Keep the backup: the next start of this tool tries again.
      err "Could not put the previous admins back. They are saved in ${APPROVER_BACKUP}."
      say "Free some disk space, then run: sudo dds-user" >&2
      return 1
    fi
    # Close admin setup again, unless somebody else had opened it.
    if [[ -f "${SENTINEL}" ]] && grep -qF "${SENTINEL_MARK}" "${SENTINEL}"; then
      rm -f "${SENTINEL}"
    fi
    restart_service com.dds.node || true
    if ! wait_for_node 30; then
      rm -f "${APPROVER_BACKUP}"
      show_node_error
      return 1
    fi
    # The node writes its list of admins into the same file when it changes,
    # also in the moment before it stops.
    [[ "$(first_admin)" == "${first}" ]] && break
  done
  rm -f "${APPROVER_BACKUP}"
}

UNFINISHED="This Mac trusts the same admins as before."
SETUP_RUNNING=0
# Runs from the signal traps, never from the EXIT trap: once zsh is
# exiting it reports 0 for every failed $(...), and the checks in
# restore_admins would all pass.
stopped_by_person() {
  # A second Ctrl-C must not stop the repair half way.
  trap '' INT TERM HUP
  [[ ${SETUP_RUNNING} -eq 1 ]] || return 0
  SETUP_RUNNING=0
  say ""
  say "Stopped. Putting the previous admins back..."
  restore_admins || true
  if [[ ! -f "${APPROVER_BACKUP}" ]]; then
    say "Setup did not finish. ${UNFINISHED}"
    say "Run this option again when you are ready."
  fi
}
stop_on_signals() {
  trap 'stopped_by_person; exit 129' HUP
  trap 'stopped_by_person; exit 130' INT
  trap 'stopped_by_person; exit 143' TERM
}
on_exit() {
  remove_private_files
  [[ ${SETUP_RUNNING} -eq 0 ]] || say "Setup was interrupted. Run sudo dds-user again: it puts the previous admins back first." >&2
}
trap on_exit EXIT
stop_on_signals

# A kill or a power cut runs no trap; the backup file is what is left.
if [[ -f "${APPROVER_BACKUP}" ]]; then
  say ""
  say "An earlier 'Make THIS machine able to approve things' was interrupted."
  say "Putting the previous admins back first..."
  restore_admins || exit 1
  say "Done. This Mac trusts its previous admins again."
fi

# Version 1.8.4 or older left only its own backup file behind.
old_backup() { print -r -- "${DDS_TOML}".bak-*(N.om[1]); }
if [[ -f "${DDS_TOML}" && ! -f "${BOOTSTRAP_ENV}" ]] && trusts_nobody "${DDS_TOML}"; then
  OLD_BACKUP="$(old_backup)"
  if [[ -n "${OLD_BACKUP}" && -n "$(toml_string "${OLD_BACKUP}" bootstrap_admin_urn)" ]]; then
    say "This Mac trusts no admin, but a backup from an interrupted setup does:"
    say "  ${OLD_BACKUP}"
    if ask_yes_no "Put the previous admins back now?" y; then
      cp -p "${OLD_BACKUP}" "${APPROVER_BACKUP}" && restore_admins || exit 1
      say "Done. This Mac trusts its previous admins again."
    fi
  fi
fi

require_running_node

# ---- People ----------------------------------------------------------

list_people() {
  local i
  if ! load_people; then
    err "Could not read the list of people from the node."
    return 1
  fi
  say ""
  say_left_out "${PEOPLE_LEFT_OUT}"
  if (( ${#PEOPLE_URN} == 0 )); then
    say "Nobody is enrolled yet. Choose 'Enrol a new person' first."
    return 0
  fi
  say "Enrolled people:"
  for (( i = 1; i <= ${#PEOPLE_URN}; i++ )); do
    printf '  %-40s %s\n' "${PEOPLE_NAME[$i]}" "${PEOPLE_STATE[$i]}"
    printf '      %s\n' "${PEOPLE_URN[$i]}"
  done
}

ask_urn() {
  while true; do
    ask "ID (starts with urn:vouchsafe:, Enter = go back): "
    [[ -n "${REPLY}" ]] || return 1
    # Older versions allowed spaces in an ID; the list knows such a one.
    if valid_urn "${REPLY}" || (( $(person_index "${REPLY}") > 0 )); then break; fi
    say "That is not a DDS ID. It looks like urn:vouchsafe:name.xxxxxxxx."
  done
  SUBJECT_URN="${REPLY}"
  local at="$(person_index "${SUBJECT_URN}")"
  SUBJECT_NAME="${SUBJECT_URN}" SUBJECT_STATE="unknown" SUBJECT_KIND="unknown"
  if (( at > 0 )); then
    SUBJECT_NAME="${PEOPLE_NAME[$at]}" SUBJECT_STATE="${PEOPLE_STATE[$at]}" SUBJECT_KIND="${PEOPLE_KIND[$at]}"
  fi
}

# pick_person PROMPT STATE... — choose among people in one of the states.
# Sets SUBJECT_URN, SUBJECT_NAME, SUBJECT_STATE, SUBJECT_KIND. Leaves out
# the one in PICK_NOT.
pick_person() {
  local prompt="$1" i rc=0
  local -a labels at
  shift
  if ! load_people; then
    err "Could not read the list of people from the node."
    return 1
  fi
  for (( i = 1; i <= ${#PEOPLE_URN}; i++ )); do
    (( ${argv[(Ie)${PEOPLE_STATE[$i]}]} )) || continue
    [[ "${PEOPLE_URN[$i]}" != "${PICK_NOT:-}" ]] || continue
    labels+=("${PEOPLE_NAME[$i]} — ${PEOPLE_STATE[$i]}")
    at+=("$i")
  done
  say ""
  say_left_out "${PEOPLE_LEFT_OUT}"
  if (( ${#labels} == 0 )); then
    say "There is nobody in the list for this. (People enrolled on another Mac"
    say "appear here within about a minute.)"
    return 1
  fi
  PICK_MANUAL=1 pick "${prompt}" "${labels[@]}" || rc=$?
  (( rc == 1 )) && return 1
  if (( rc == 2 )); then
    ask_urn
    return
  fi
  i="${at[${PICKED}]}"
  SUBJECT_URN="${PEOPLE_URN[$i]}" SUBJECT_NAME="${PEOPLE_NAME[$i]}"
  SUBJECT_STATE="${PEOPLE_STATE[$i]}" SUBJECT_KIND="${PEOPLE_KIND[$i]}"
}

# What the node now says about SUBJECT_URN; the tools below report this
# instead of assuming that a command did what it should.
subject_state_now() {
  load_people 2>/dev/null || { print unknown; return 0; }
  local at="$(person_index "${SUBJECT_URN}")"
  if (( at > 0 )); then print -r -- "${PEOPLE_STATE[$at]}"; else print gone; fi
}

vouch_for() {
  "${FIDO2_CLI}" vouch --node-url "${NODE_URL}" --subject-urn "$1" --purpose "$2" "${ADMIN_ARGS[@]}"
}

approve_subject() {
  choose_admin || return 1
  say ""
  say "This needs YOUR admin security key (touch + PIN)."
  if ! vouch_for "${SUBJECT_URN}" "dds:session"; then
    say ""
    say "${SUBJECT_NAME} was NOT approved." >&2
    return 1
  fi
  say ""
  if [[ "${ADMIN_REACH}" == here ]]; then say "Done. ${SUBJECT_NAME} is approved on this Mac, and only here."
  else say "Done. ${SUBJECT_NAME} is approved. Other machines learn this within about a minute."; fi
  say_what_opens "${SUBJECT_URN}"
}

# take_back ARGS... — takes back what this admin approved. OTHERS says who
# else gave the same approval, one admin per line: name and end of the ID.
OTHERS=""
take_back() {
  local urn name at log
  local -a rc
  OTHERS=""
  private_file
  log="${TMP_FILE}"
  "${FIDO2_CLI}" revoke-vouch --node-url "${NODE_URL}" --subject-urn "${SUBJECT_URN}" "$@" "${ADMIN_ARGS[@]}" 2>&1 \
    | tee "${log}" || rc=(${pipestatus})
  load_people 2>/dev/null || true
  while IFS= read -r urn; do
    [[ -n "${urn}" ]] || continue
    at="$(person_index "${urn}")" name="An admin"
    (( at == 0 )) || name="${PEOPLE_NAME[$at]% …*}"
    OTHERS+="  ${name}, admin ID ending in ${urn[-8,-1]}"$'\n'
  done <<< "$(js '
    const found = Array.from(input.matchAll(/  approved by (.+?)  \(target /g), m => m[1]);
    return found.filter((u, i) => goodId(u) && found.indexOf(u) === i).join("\n");' < "${log}" || true)"
  return "${rc[1]:-0}"
}

enrol_person() {
  local label name i
  say ""
  say "This registers a person's security key. They touch their OWN key once;"
  say "no admin is needed for this step."
  say ""
  while true; do
    ask "Short name (for example jsmith, Enter = go back): "
    [[ -n "${REPLY}" ]] || return 0
    valid_label "${REPLY}" && break
    say "${LABEL_RULE}"
  done
  label="${REPLY}"
  while true; do
    ask "Full name (for example Jane Smith): "
    [[ -n "${REPLY}" ]] && break
    say "Please enter the person's full name."
  done
  name="${REPLY}"

  if load_people; then
    for (( i = 1; i <= ${#PEOPLE_URN}; i++ )); do
      [[ "${PEOPLE_URN[$i]}" == "urn:vouchsafe:${label}."* && "${PEOPLE_STATE[$i]}" != Removed ]] || continue
      say "${PEOPLE_NAME[$i]} is already enrolled (${PEOPLE_STATE[$i]})."
      ask_yes_no "Enrol another key under the same short name?" n || return 0
      break
    done
  fi

  private_file
  local -a rc
  "${FIDO2_CLI}" new-user --node-url "${NODE_URL}" --label "${label}" --display-name "${name}" 2>&1 \
    | tee "${TMP_FILE}" || rc=(${pipestatus})
  if [[ "${rc[1]:-0}" -ne 0 ]]; then
    say ""
    say "${name} was not enrolled." >&2
    return 1
  fi
  SUBJECT_URN="$(awk '/^  urn:/ { print $2 }' "${TMP_FILE}" | tail -n 1)"
  SUBJECT_NAME="${name} (${label})"
  say ""
  say "${SUBJECT_NAME} is enrolled, but not approved yet: an admin has to do that."
  valid_urn "${SUBJECT_URN}" || return 0
  if load_saved_admins && (( ${#ADMIN_LABELS} > 0 )); then
    if ask_yes_no "Approve ${SUBJECT_NAME} now? This needs an admin's security key." y; then
      approve_subject
      return
    fi
  fi
  say "To approve them later, choose 'Approve a person for session login'."
}

approve_person() {
  say ""
  say "Who shall be approved?"
  pick_person "Person" "Waiting for approval" "Removed" "Approved" "Admin" || return 0
  case "${SUBJECT_STATE}" in
    Approved)
      ask_yes_no "${SUBJECT_NAME} is already approved. Approve again (this renews it)?" n || return 0 ;;
    Removed)
      ask_yes_no "${SUBJECT_NAME} was removed earlier. Approve them again?" n || return 0 ;;
    *)
      ask_yes_no "Approve ${SUBJECT_NAME}?" y || return 0 ;;
  esac
  approve_subject
}

explain_promotion() {
  say "To make someone an admin:"
  say "  1) On THEIR machine run: sudo dds-user, and choose"
  say "     'Make THIS machine able to approve things'. It creates an admin there."
  say "  2) Come back here, choose 'Promote a person to admin' and pick that admin."
}

# An admin's right ends a year after it was given.
approve_admin_again() {
  say ""
  say "${SUBJECT_NAME} is an admin already. The right to be one ends a year after it was"
  say "given; approving again gives it for another year."
  if ! ask_yes_no "Approve ${SUBJECT_NAME} as an admin again?" n; then
    say "Nothing was changed."
    return 0
  fi
  choose_admin || return 1
  say ""
  say "This needs YOUR admin security key (touch + PIN)."
  if ! vouch_for "${SUBJECT_URN}" "dds:admin"; then
    say ""
    say "Nothing was changed." >&2
    return 1
  fi
  say ""
  if [[ "${ADMIN_REACH}" == here ]]; then say "Done: ${SUBJECT_NAME} is approved as an admin again, on this Mac only."
  else say "Done: ${SUBJECT_NAME} is approved as an admin again."; fi
}

promote_person() {
  local i rc=0 waiting first
  local -a labels at
  say ""
  if ! load_people; then
    err "Could not read the list of people from the node."
    return 1
  fi
  for (( i = 1; i <= ${#PEOPLE_URN}; i++ )); do
    [[ "${PEOPLE_KIND[$i]}" == admin-id && "${PEOPLE_STATE[$i]}" != Admin ]] || continue
    labels+=("${PEOPLE_NAME[$i]% …*} — ${PEOPLE_STATE[$i]}, admin ID ending in ${PEOPLE_URN[$i][-8,-1]}")
    at+=("$i")
  done
  # Below the new ones: the admins that can be approved again.
  waiting=${#labels} first="$(first_admin)"
  for (( i = 1; i <= ${#PEOPLE_URN}; i++ )); do
    [[ "${PEOPLE_STATE[$i]}" == Admin && "${PEOPLE_URN[$i]}" != "${first}" ]] || continue
    labels+=("${PEOPLE_NAME[$i]% …*} — an admin already: approve again for another year, ID ending in ${PEOPLE_URN[$i][-8,-1]}")
    at+=("$i")
  done
  say_left_out "${PEOPLE_LEFT_OUT}"
  if (( waiting == 0 )); then
    say "No new admin is waiting to be promoted."
    say ""
    explain_promotion
    say ""
  fi
  if (( ${#labels} == 0 )); then
    say "If that is done and it is not listed here yet, enter the admin ID it printed."
    ask_urn || return 0
  else
    if (( waiting == 0 )); then say "If that is done and it is not listed here yet, type m and enter the admin ID it printed."
    else say "Admins waiting to be promoted:"; fi
    PICK_MANUAL=1 pick "Admin" "${labels[@]}" || rc=$?
    (( rc == 1 )) && return 0
    if (( rc == 2 )); then
      ask_urn || return 0
    else
      i="${at[${PICKED}]}"
      SUBJECT_URN="${PEOPLE_URN[$i]}" SUBJECT_NAME="${PEOPLE_NAME[$i]}"
      SUBJECT_STATE="${PEOPLE_STATE[$i]}" SUBJECT_KIND="${PEOPLE_KIND[$i]}"
    fi
  fi
  if [[ "${SUBJECT_STATE}" == Admin ]]; then
    if [[ "${SUBJECT_URN}" == "${first}" ]]; then
      say "${SUBJECT_NAME} is the first admin of this domain. Nobody has to approve them again."
      return 0
    fi
    approve_admin_again
    return
  fi
  if [[ "${SUBJECT_KIND}" == person ]]; then
    say ""
    say "${SUBJECT_NAME} is enrolled as a user, not as an admin. Promoting this ID"
    say "will not let them approve anyone, because no machine holds a signing key for it."
    say ""
    explain_promotion
    ask_yes_no "Promote it anyway?" n || return 0
  fi
  say ""
  say_full_id "${SUBJECT_URN}"
  say "The new admin's machine shows it too (sudo dds-user, 8). Compare all of it: somebody"
  say "else can make an ID with the same ending."
  if ! ask_yes_no "Are both exactly the same, and shall ${SUBJECT_NAME} be an admin of the whole domain?" n; then
    say "Nobody was promoted."
    return 0
  fi
  choose_admin || return 1
  say ""
  say "This needs YOUR admin security key (touch + PIN)."
  if ! vouch_for "${SUBJECT_URN}" "dds:admin"; then
    say ""
    say "Not promoted: ${SUBJECT_NAME} is still not an admin." >&2
    return 1
  fi
  say ""
  if [[ "${ADMIN_REACH}" == here ]]; then say "Done. ${SUBJECT_NAME} is now an admin on this Mac, and only here."
  else say "Done. ${SUBJECT_NAME} is now an admin. Other machines learn this within about a minute."; fi
}

# Said after a demotion. See own_first_admin.
say_own_machine() {
  say "If this admin was set up with DDS 1.8.4 or older, that one machine still follows it."
  say "Put that right there: sudo dds-user, 'Make THIS machine able to approve things'."
}

demote_admin() {
  say ""
  say "This removes the admin right only. An approval as a person stays (5 removes that"
  say "too). What only this admin approved stops to count: those people are not approved"
  say "any more until another admin approves them."
  say "The first admin of a domain cannot be demoted and is not in the list."
  PICK_NOT="$(first_admin)" pick_person "Admin" "Admin" || return 0
  ask_yes_no "Remove the admin right of ${SUBJECT_NAME}?" n || return 0
  choose_admin || return 1
  say ""
  say "This needs YOUR admin security key (touch + PIN)."
  if ! take_back --purpose "dds:admin"; then
    say ""
    say "Nothing was removed: ${SUBJECT_NAME} is still an admin." >&2
    return 1
  fi
  say ""
  if [[ "$(subject_state_now)" == Admin ]]; then
    say "NOT finished. ${SUBJECT_NAME} is still an admin."
    if [[ -n "${OTHERS}" ]]; then
      say "Promoted also by the following, who must demote it as well (sudo dds-user, 4):"
      printf '%s' "${OTHERS}"
    else
      say "Another admin promoted them too. That admin must run: sudo dds-user, 'Demote an admin'."
    fi
    return 1
  fi
  say "Done. ${SUBJECT_NAME} is no longer an admin."
  say_own_machine
}

say_other_approvers() {
  if [[ -n "${OTHERS}" ]]; then
    say "Approved also by the following, who must run Offboard as well (sudo dds-user, 5):"
    printf '%s' "${OTHERS}"
  else
    say "If another admin approved them, that admin must also run: sudo dds-user,"
    say "'Offboard a person entirely'."
  fi
}

offboard_person() {
  local state
  say ""
  say "This removes every approval YOU gave to a person."
  pick_person "Person" "Approved" "Admin" "Waiting for approval" "Removed" || return 0
  choose_admin || return 1
  ask "Type OFFBOARD to remove all access of ${SUBJECT_NAME}: "
  if [[ "${REPLY}" != "OFFBOARD" ]]; then
    say "Stopped. Nothing was changed."
    return 0
  fi
  say ""
  say "This needs YOUR admin security key (touch + PIN)."
  if ! take_back; then
    say ""
    # Someone else's approval may still be in force, so say what is true now.
    state="$(subject_state_now)"
    case "${state}" in
      Approved|Admin)
        say "NOT finished. ${SUBJECT_NAME} still has access." >&2
        say_other_approvers >&2 ;;
      *) say "Nothing was removed. ${SUBJECT_NAME} is listed as: ${state}." >&2 ;;
    esac
    return 1
  fi
  say ""
  state="$(subject_state_now)"
  case "${state}" in
    Approved|Admin)
      say "NOT finished. ${SUBJECT_NAME} still has access."
      say_other_approvers
      return 1
      ;;
    unknown)
      say "The approvals you gave were removed, but the node did not answer when asked"
      say "whether ${SUBJECT_NAME} still has access. Check with 'List enrolled people'."
      return 1
      ;;
  esac
  say "Done. ${SUBJECT_NAME} has no approval any more. Sessions that are already open end within a day."
  [[ "${SUBJECT_STATE}" != Admin ]] || say_own_machine
  say "Accounts on the machines are NOT removed, and their passwords still work. Delete or"
  say "disable them with: sudo dds-account"
}

list_admins() {
  local i standing
  if ! load_saved_admins; then
    err "Could not read the admins saved on this Mac."
    return 1
  fi
  say ""
  if (( ${#ADMIN_LABELS} == 0 )); then
    say "No admin is saved on this Mac. To set one up, choose"
    say "'Make THIS machine able to approve things'."
  else
    say "Admins saved on this Mac:"
    for (( i = 1; i <= ${#ADMIN_LABELS}; i++ )); do
      standing="$(admin_standing "${ADMIN_URNS[$i]}")"
      case "${standing}" in
        ready)   standing="can approve" ;;
        pending) standing="cannot approve: no other admin approves it" ;;
        norights) standing="may demote and offboard, but not approve" ;;
        here)    standing="only this Mac follows it" ;;
        unknown) standing="unknown (the node did not answer)" ;;
        *)       standing="not trusted by this Mac" ;;
      esac
      printf '  %-24s %s\n' "${ADMIN_LABELS[$i]}" "${standing}"
      printf '      %s\n' "${ADMIN_URNS[$i]:-(no ID recorded)}"
    done
  fi
  say ""
  say "All admins this Mac trusts:"
  "${DDS_CLI}" --node-url "${NODE_URL}" admin list || say "  (could not read the list)"
}

renew_admin() {
  say ""
  say "This renews YOUR OWN registration as an admin, for another year. Do it before the old"
  say "one ends: afterwards it cannot be renewed any more."
  choose_admin || return 1
  say ""
  say "This needs YOUR admin security key (touch + PIN)."
  if ! "${FIDO2_CLI}" renew-admin --node-url "${NODE_URL}" "${ADMIN_ARGS[@]}"; then
    say ""
    say "The renewal did not go through (see above)." >&2
    return 1
  fi
}

# ---- Make THIS machine able to approve things ------------------------

show_promotion_steps() {
  say ""
  say "------------------------------------------------------------"
  say "STEP 2 of 2: an existing admin must promote this Mac's admin."
  say "On THEIR machine, with THEIR security key:"
  say ""
  say "  macOS/Linux:  sudo dds-user, 'Promote a person to admin'"
  say "                and pick the admin ID that ends in ${1[-8,-1]}"
  say ""
  say "  Windows:      DDS Console, Service status, Manage people & admins...,"
  say "                pick it, 'Make this person an admin…', or in a terminal:"
  say "                dds-enroll-user.exe --vouch --subject-urn $1 --purpose dds:admin"
  say ""
  say_full_id "$1"
  say "------------------------------------------------------------"
}

wait_for_promotion() {
  local i
  show_promotion_steps "$1"
  ask_yes_no "Wait here until it is promoted?" y || {
    say "Run this option again at any time to see whether it is promoted."
    return 0
  }
  printf 'Waiting (Ctrl-C stops waiting, nothing is lost) '
  for (( i = 0; i < 90; i++ )); do
    if [[ "$(admin_standing "$1")" == ready ]]; then
      say ""
      say "Promoted. This Mac can now approve, promote and offboard people."
      return 0
    fi
    printf '.'
    sleep 2
  done
  say ""
  say "Not promoted yet. When the other admin has done step 2, run this option again."
  say "If it stays like this, check the connection with: sudo dds-verify-replication"
}

# A name that is free in the credential store.
free_admin_label() {
  local base="$(short_host)-admin" n=2 name
  name="${base}"
  while (( ${ADMIN_LABELS[(Ie)${name}]} )); do
    name="${base}-${n}"
    n=$((n + 1))
  done
  print -r -- "${name}"
}

# open_setup [URN] — trust nobody for a moment, or only this Mac's own admin
# URN. From here on every way out goes through restore_admins.
open_setup() {
  local text
  SETUP_RUNNING=1
  if [[ -z "${1:-}" ]]; then
    [[ -e "${SENTINEL}" ]] || { print -r -- "${SENTINEL_MARK}" > "${SENTINEL}"; chmod 600 "${SENTINEL}"; }
    trusts_nobody "${DDS_TOML}" && return 0
  fi
  text="$(edit_admins only "$@" < "${DDS_TOML}")" && write_like_config "${DDS_TOML}" "${text}" || return 1
  if ! restart_service com.dds.node || ! wait_for_node 30; then
    show_node_error
    return 1
  fi
}

# close_setup — puts the previous admins back for good.
close_setup() {
  local rc=0
  say ""
  say "Putting the previous admins back..."
  # Ctrl-C must not stop the repair half way.
  trap '' INT TERM HUP
  restore_admins || rc=1
  SETUP_RUNNING=0
  stop_on_signals
  return ${rc}
}

# Only the first admin of a domain may approve everything; any other admin
# needs a right for each kind of approval (H-8). This admin writes them down
# for itself. They mean nothing until another admin approves this admin, and
# nothing again after a demotion.
give_rights() { # LABEL URN
  local purpose text n=0
  say ""
  say "Now three rights are written down for this admin, each with PIN and touch."
  say "They count only while another admin approves this admin."
  for purpose in dds:session dds:admin dds:policy-publisher-macos; do
    n=$((n + 1))
    case "${purpose}" in
      dds:session) text="to approve people" ;;
      dds:admin)   text="to promote other admins" ;;
      *)           text="to let a Mac publish accounts (sudo dds-account)" ;;
    esac
    say ""
    say "Right ${n} of 3: ${text}"
    until "${FIDO2_CLI}" vouch --node-url "${NODE_URL}" --subject-urn "$2" \
        --purpose "dds:admin-vouch:${purpose}" --label "$1"; do
      say ""
      ask_yes_no "That did not work (see above). Try again?" y || return 1
    done
  done
}

# The admin that setup made under this name, when it can sign.
made_admin() {
  local at urn
  load_saved_admins 2>/dev/null || return 1
  at=${ADMIN_LABELS[(Ie)$1]}
  (( at > 0 )) || return 1
  urn="${ADMIN_URNS[${at}]}"
  valid_urn "${urn}" && [[ "$(first_admin)" == "${urn}" ]] && holds_admin_key_for "${urn}" || return 1
  print -r -- "${urn}"
}

# prepare_first_admin OWN — APPROVER_BACKUP with the domain's first admin in
# its place again. Fails when it is not certain who that is.
prepare_first_admin() {
  local first old text
  first="$(real_first_admin "$1")"
  if [[ -z "${first}" ]]; then
    # An interrupted setup kept the first admin only in its backup.
    old="$(old_backup)"
    [[ -z "${old}" ]] || first="$(toml_string "${old}" bootstrap_admin_urn)"
  fi
  if ! valid_urn "${first}" || [[ "${first}" == "$1" ]]; then
    say "This Mac cannot tell for sure who the first admin of the domain is, so nothing was" >&2
    say "changed. Remove DDS from this Mac (sudo dds-uninstall), install it again and let the" >&2
    say "Mac join with a new join file." >&2
    return 1
  fi
  if ! text="$(edit_admins first "${first}" "$1" < "${DDS_TOML}")" \
      || ! write_like_config "${APPROVER_BACKUP}.ready" "${text}" \
      || ! "${DDS_CLI}" debug config "${APPROVER_BACKUP}.ready" >/dev/null; then
    rm -f "${APPROVER_BACKUP}.ready" "${APPROVER_BACKUP}.ready.new"
    err "The new configuration would not be valid. Nothing was changed."
    return 1
  fi
  mv -f "${APPROVER_BACKUP}.ready" "${APPROVER_BACKUP}"
}

# repair_first_admin OWN LABEL STANDING — see own_first_admin.
repair_first_admin() {
  local own="$1" label="$2" name="${2:-that admin}"
  say "An older version of DDS made an admin on this Mac and left a mistake: this Mac"
  say "follows ${name} for ever, also when the other admins demote it. That can be put"
  say "right now. After that the admin counts here only while another admin approves it."
  say ""
  if [[ -n "${label}" && "$3" == ready ]]; then
    say "Another admin approves ${label}. To go on approving, it needs its security key now:"
    say "three times PIN and touch."
    ask_yes_no "Plug in the security key of ${label}. Put it right now?" y || { say "Nothing was changed."; return 0; }
    prepare_first_admin "${own}" || return 1
    UNFINISHED="This Mac follows the admins of the domain, but ${label} cannot approve yet."
    if ! open_setup "${own}" || ! give_rights "${label}" "${own}"; then
      close_setup || return 1
      say "Setup did not finish. ${UNFINISHED}"
      say "Run this option again when you are ready."
      return 1
    fi
    env_set "${APPROVER_ENV}" LOCAL_ADMIN "${own}"
    close_setup || return 1
    say ""
    say "Done. This Mac follows ${label} only as long as another admin approves it."
    return 0
  fi
  if [[ -n "${label}" ]]; then say "No other admin approves ${label} (not yet, or not any more)."
  else say "The admin's security key is not registered on this Mac any more, so it cannot approve here."; fi
  ask_yes_no "Put it right now?" y || { say "Nothing was changed."; return 0; }
  prepare_first_admin "${own}" || return 1
  SETUP_RUNNING=1
  close_setup || return 1
  say ""
  say "Done. This Mac follows the admins of the domain only."
  say "To approve things here, run this option again: it finishes the admin of this Mac or"
  say "makes a new one."
}

make_this_machine_approver() {
  local i urn="" label="" standing="" suggested own ready try
  say ""
  say "=== Make THIS machine able to approve things ==="
  say ""
  if ! load_saved_admins; then
    err "Could not read the admins saved on this Mac."
    return 1
  fi
  own="$(own_first_admin)"
  ready="$(env_get "${APPROVER_ENV}" LOCAL_ADMIN)"
  local people=1
  load_people 2>/dev/null || people=0

  for (( i = 1; i <= ${#ADMIN_URNS}; i++ )); do
    holds_admin_key_for "${ADMIN_URNS[$i]}" || continue
    try="$(admin_standing "${ADMIN_URNS[$i]}")"
    if [[ "${try}" == unknown ]]; then
      err "The node did not answer. Check: sudo dds-status"
      return 1
    fi
    # An admin that nobody approves is forgotten after 30 days. Then only a
    # new one helps.
    [[ "${try}" != pending || ${people} -eq 0 || "$(person_index "${ADMIN_URNS[$i]}")" -gt 0 ]] || continue
    # The one that works best, else the one of the last setup.
    if [[ "${try}" == ready || -z "${urn}" || "${ADMIN_URNS[$i]}" == "${ready}" ]]; then
      urn="${ADMIN_URNS[$i]}" label="${ADMIN_LABELS[$i]}" standing="${try}"
    fi
    [[ "${try}" != ready ]] || break
  done

  if [[ -n "${own}" ]]; then
    [[ "${urn}" == "${own}" ]] || label="" standing=""
    repair_first_admin "${own}" "${label}" "${standing}"
    return
  fi
  if [[ "${standing}" == ready ]]; then
    say "This Mac can already approve things, as ${label}. Nothing to do here."
    say ""
    say "For a second admin use ANOTHER machine of this domain: run sudo dds-user there and"
    say "choose 8. Then come back here and choose 3 (Promote a person to admin). If there is"
    say "no other machine yet, add one first: sudo dds-domain"
    say "You should have two admins: if the only one loses the security key, nobody can be"
    say "approved or removed any more."
    return 0
  fi
  if [[ -n "${urn}" && "${urn}" == "${ready}" ]]; then
    say "The admin ${label} was created here, but no other admin approves it (not yet, or"
    say "not any more). Until then nothing can be approved on this Mac."
    wait_for_promotion "${urn}"
    return 0
  fi
  if [[ -f "${BOOTSTRAP_ENV}" ]] && trusts_nobody "${DDS_TOML}"; then
    say "This Mac started the domain and has no admin yet. Run: sudo dds-enroll-admin"
    return 0
  fi

  say "This takes two steps:"
  say "  1) here: create an admin with your security key (four times PIN and touch)"
  say "  2) on another machine: an existing admin promotes it"
  say ""
  # Everything that can be asked is asked before the config is touched.
  if [[ -n "${urn}" ]]; then
    say "The admin ${label} was created here already, but its setup was not finished. That"
    say "goes on now, with the same security key."
  else
    suggested="$(free_admin_label)"
    while true; do
      ask "Name for this admin [${suggested}]: "
      label="${REPLY:-${suggested}}"
      if ! valid_label "${label}"; then
        say "${LABEL_RULE}"
      elif (( ${ADMIN_LABELS[(Ie)${label}]} )); then
        say "An admin named '${label}' is already saved on this Mac. Choose another name."
      else
        break
      fi
    done
  fi
  say ""
  say "Adding an admin needs a short pause in which this Mac does not trust its admins"
  say "(it ignores approvals during that time). The previous admins are put back"
  say "right after, also when you stop with Ctrl-C."
  ask_yes_no "Plug in your security key. Continue?" n || { say "Nothing was changed."; return 0; }

  if ! edit_admins only < "${DDS_TOML}" >/dev/null; then
    err "Could not find the list of trusted admins in ${DDS_TOML}. Nothing was changed."
    return 1
  fi
  if ! cp -p "${DDS_TOML}" "${APPROVER_BACKUP}.new"; then
    err "Could not back up ${DDS_TOML}. Nothing was changed."
    return 1
  fi
  SETUP_RUNNING=1
  mv -f "${APPROVER_BACKUP}.new" "${APPROVER_BACKUP}"
  local finished=0
  if open_setup ${urn:+"${urn}"}; then
    if [[ -z "${urn}" ]]; then
      say ""
      say "STEP 1 of 2: touch your security key (and enter its PIN when asked)."
      # What exists afterwards counts, not the exit code.
      "${FIDO2_CLI}" admin-setup --node-url "${NODE_URL}" --label "${label}" || true
      urn="$(made_admin "${label}")" || urn=""
    fi
    if [[ -n "${urn}" ]] && give_rights "${label}" "${urn}"; then
      env_set "${APPROVER_ENV}" LOCAL_ADMIN "${urn}"
      finished=1
    fi
  fi
  close_setup || return 1
  if [[ ${finished} -eq 0 ]]; then
    say "Setup did not finish. ${UNFINISHED}" >&2
    say "Run this option again when you are ready." >&2
    return 1
  fi
  say ""
  say "Step 1 is done: the admin ${label} exists on this Mac."
  if [[ "$(admin_standing "${urn}")" == ready ]]; then
    say "This Mac can now approve, promote and offboard people."
    return 0
  fi
  wait_for_promotion "${urn}"
}

# ---- Menu ------------------------------------------------------------

while true; do
  say ""
  say "=== DDS User ==="
  say ""
  say "1) Enrol a new person (register their security key)"
  say "2) Approve a person for session login"
  say "3) Promote a person to admin"
  say "4) Demote an admin (remove admin, keep session access)"
  say "5) Offboard a person entirely (revoke all access)"
  say "6) List enrolled people"
  say "7) List admins saved on this Mac"
  say "8) Make THIS machine able to approve things"
  say "9) Renew my administrator rights"
  say "10) Exit"
  say ""
  ask "Choice [1-10]: "
  # One failed action must not end the wizard; each says what happened.
  case "${REPLY}" in
    1) enrol_person || true ;;
    2) approve_person || true ;;
    3) promote_person || true ;;
    4) demote_admin || true ;;
    5) offboard_person || true ;;
    6) list_people || true ;;
    7) list_admins || true ;;
    8) make_this_machine_approver || true ;;
    9) renew_admin || true ;;
    10) exit 0 ;;
    "") ;;
    *) say "Please enter a number from 1 to 10." ;;
  esac
done
