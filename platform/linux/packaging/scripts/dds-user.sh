#!/usr/bin/env bash
# DDS User — enroll, approve, promote, demote, or offboard a person.
#
# Linux port of platform/macos/packaging/dds-user.sh.
#   sudo dds-user
#
# Menu around `dds-fido2` (the FIDO2 ceremony tool) and `dds` (the CLI).
# Every action that grants or revokes trust requires an admin's FIDO2 touch
# (and PIN, for User Verification) — that's the real security boundary;
# this script just shapes the questions and says what the result means.
#
# Each choice runs in a subshell with `set -e` and its own traps, so a
# failed action ends that action, not the menu.
set -uo pipefail

# shellcheck source=dds-common.sh
. "/usr/share/dds/dds-common.sh" || { echo "Error: DDS is not completely installed. Reinstall the dds-linux package." >&2; exit 1; }

require_root
require_tools node cli fido2

# ------------------------------------------------------------------ people

# Name and state after an action, from the node, not from what was asked.
person_state() { enrolled_users 2>/dev/null | helper person "$1" 2>/dev/null | cut -f2; }

list_enrolled_users() {
  echo "People in this domain:"
  "${DDS_CLI}" --node-url "${NODE_URL}" cp enrolled-users --all || return 1
}

list_admin_credentials() { "${FIDO2_CLI}" list-admins; }

# ------------------------------------------------------------------ actions

approve() { # URN NAME
  if ! run_signed vouch --subject-urn "$1" --purpose "dds:session"; then
    echo "" >&2
    echo "$2 was NOT approved." >&2
    return 1
  fi
  echo ""
  echo "$2 is approved."
  say_who_knows
  say_what_opens "$1"
}

# take_back ARGS...: take back what this admin approved. OTHERS says who else
# gave the same approval, one admin per line.
OTHERS=""
take_back() {
  local tmp rc=0
  tmp="$(mktemp -d "${NODE_DATA}/dds-user.XXXXXX")" || return 1
  # shellcheck disable=SC2064  # the name must be fixed now
  trap "rm -rf '${tmp}'" EXIT
  run_signed revoke-vouch "$@" 2>&1 | tee "${tmp}/log" || rc=$?
  enrolled_users >"${tmp}/users" 2>/dev/null || echo "[]" >"${tmp}/users"
  OTHERS="$(helper other-approvers "${tmp}/users" <"${tmp}/log" | sed 's/^/  /')"
  return "${rc}"
}

enroll_person() {
  local label display log urn same args=()
  echo "This registers a new person's own security key. No admin is needed for this step."
  echo ""
  while true; do
    ask label "Username/label (e.g., jsmith): " || return 1
    [[ "${label}" =~ ^[A-Za-z0-9][A-Za-z0-9._@-]*$ ]] && break
    echo "  Use letters, digits, '.', '_', '@' or '-', without spaces, for example jsmith."
  done
  while true; do
    ask display "Display name (e.g., Jane Smith): " || return 1
    [[ -n "${display}" ]] && break
    echo "  The name is shown in lists and on the Windows logon screen, so it cannot be empty."
  done
  same="$(enrolled_users 2>/dev/null | helper same-person "${label}" "${display}" 2>/dev/null || true)"
  if [[ -n "${same}" ]]; then
    echo ""
    echo "Already registered: ${same}. To approve that person choose 2 instead."
    confirm "Register one more security key under this name?" N || { echo "Nothing was changed."; return 0; }
    args=(--allow-duplicate)
  fi
  echo ""
  echo "Now ${display}'s OWN security key: plug it in and let ${display} touch it when it blinks."
  log="$(mktemp "${NODE_DATA}/enroll-user-XXXXXX")"
  # shellcheck disable=SC2064  # the name must be fixed now
  trap "rm -f '${log}'" EXIT
  if ! "${FIDO2_CLI}" new-user --node-url "${NODE_URL}" --label "${label}" --display-name "${display}" \
    ${args[@]+"${args[@]}"} | tee "${log}"; then
    echo "" >&2
    echo "${display} was NOT registered. Correct the problem above, then choose 1 again." >&2
    return 1
  fi
  urn="$(sed -n 's/^  urn: *//p' "${log}" | tail -n 1)"
  echo ""
  echo "${display} is registered, but not approved yet: an admin has to do that."
  [[ -n "${urn}" ]] || return 0
  if confirm "Approve ${display} now?" Y; then
    choose_signer && approve "${urn}" "${display}"
  else
    echo "Do it later with 2 (Approve a person for session login)."
  fi
}

approve_person() {
  choose_signer || return 1
  choose_person waiting "Approve whom" || return 1
  approve "${PICKED_ID}" "${PICKED_NAME}"
}

# The admins that can be approved again, one line each for the pick-list.
admins_to_approve_again() {
  local roots
  roots="$(admin_roots 2>/dev/null)" || return 0
  printf '%s' "${roots}" | helper promoted-admins | awk -F'\t' -v me="${SIGN_URN}" \
    'BEGIN { OFS = "\t" } $1 != me { $3 = $3 " - an admin already: approve again for another year"; print }'
}

approve_admin_again() {
  echo ""
  echo "${PICKED_NAME} is an admin already. The right to be one ends a year after it was given;"
  echo "approving again gives it for another year."
  if ! confirm "Approve ${PICKED_NAME} as an admin again?" N; then
    echo "Nothing was changed."
    return 0
  fi
  if ! run_signed vouch --subject-urn "${PICKED_ID}" --purpose "dds:admin"; then
    echo "" >&2
    echo "Nothing was changed." >&2
    return 1
  fi
  echo ""
  echo "Done: ${PICKED_NAME} is approved as an admin again."
  say_who_knows
}

promote_person() {
  local users again
  choose_signer || return 1
  echo "This approves an admin that was made on another machine with"
  echo "'Make THIS machine able to approve things'. Have the full ID ready that this machine shows."
  again="$(admins_to_approve_again)"
  if users="$(enrolled_users)" && [[ -z "$(printf '%s' "${users}" | helper people new-admins)" ]]; then
    echo ""
    echo "No new admin is waiting. On the machine the person will work from, run sudo dds-user"
    echo "and choose 8 (Make THIS machine able to approve things). Then come back here."
    echo "A new admin shows up here about a minute after it was made."
  fi
  say_left_out users "${users}"
  echo ""
  local rc=0
  pick "Promote whom (number, a = show everyone, Enter = go back)" \
    3< <(printf '%s' "${users}" | helper people new-admins; printf '%s\n' "${again}") || rc=$?
  if [[ ${rc} -eq 2 ]]; then
    choose_person everyone "Promote whom" || return 1
    if ! printf '%s\n' "${again}" | cut -f1 | grep -qxF -- "${PICKED_ID}" &&
      ! printf '%s' "${users}" | helper people new-admins | cut -f1 | grep -qxF -- "${PICKED_ID}"; then
      echo ""
      echo "${PICKED_NAME} is a person's own ID, not an admin made on a machine. As an admin it"
      echo "could not approve anything. Better: on ${PICKED_NAME}'s machine run sudo dds-user,"
      echo "choose 8, and promote the admin ID it shows."
      confirm "Promote this ID anyway?" N || { echo "Nothing was changed."; return 0; }
    fi
  elif [[ ${rc} -ne 0 ]]; then
    return 1
  fi
  if printf '%s\n' "${again}" | cut -f1 | grep -qxF -- "${PICKED_ID}"; then
    approve_admin_again
    return
  fi
  echo ""
  say_full_id "${PICKED_ID}"
  echo "The new admin's machine shows it too (sudo dds-user, 8). Compare all of it: somebody"
  echo "else can make an ID with the same ending."
  if ! confirm "Are both exactly the same, and shall ${PICKED_NAME} be an admin of the whole domain?" N; then
    echo "Nobody was promoted."
    return 0
  fi
  if ! run_signed vouch --subject-urn "${PICKED_ID}" --purpose "dds:admin"; then
    echo "" >&2
    echo "Nobody was promoted." >&2
    return 1
  fi
  echo ""
  echo "Promoted: ${PICKED_NAME} is an admin of this domain now."
  say_who_knows
}

demote_admin() {
  local roots
  choose_signer || return 1
  echo "This removes admin rights only. An approval as a person stays (5 removes that too)."
  echo "What only this admin approved stops to count: those people are not approved any more"
  echo "until another admin approves them (6 shows them as waiting then)."
  echo ""
  if ! roots="$(admin_roots)"; then
    echo "The list of admins is not available, so the admin's DDS ID (urn:...) is needed."
    pick "DDS ID (press Enter to go back)" 3</dev/null || return 1
  else
    if [[ -z "$(printf '%s' "${roots}" | helper promoted-admins)" ]]; then
      echo "There is no admin to demote. The first admin of a domain cannot be demoted."
      say_left_out roots "${roots}"
      return 0
    fi
    say_left_out roots "${roots}"
    pick "Demote whom (number, Enter = go back)" \
      3< <(printf '%s' "${roots}" | helper promoted-admins) || return 1
  fi
  local rc=0
  take_back --subject-urn "${PICKED_ID}" --purpose "dds:admin" || rc=$?
  echo ""
  # Another admin may have approved this admin too; only the list decides.
  if roots="$(admin_roots)" && printf '%s' "${roots}" | helper promoted-admins | cut -f1 | grep -qxF -- "${PICKED_ID}"; then
    echo "NOT FINISHED: ${PICKED_NAME} IS STILL AN ADMIN." >&2
    if [[ -n "${OTHERS}" ]]; then
      printf 'Promoted also by the following, who must demote it as well:\n%s\n' "${OTHERS}" >&2
    elif [[ ${rc} -eq 0 ]]; then
      echo "Another admin approved this admin too and has to demote it as well (see above)." >&2
    fi
    return 1
  fi
  if [[ ${rc} -ne 0 ]]; then
    echo "The demotion did not go through (see above)." >&2
    return 1
  fi
  echo "${PICKED_NAME} is no longer an admin."
  say_who_knows
  echo "If this admin was set up with DDS 1.8.4 or older, that one machine still follows it. Put"
  echo "that right there: sudo dds-user, 8 (Make THIS machine able to approve things)."
}

offboard_person() {
  local answer rc=0 state
  choose_signer || return 1
  echo "This takes away every approval YOU gave a person. If the person is an admin on a"
  echo "machine, remove that with 4 (Demote an admin) as well."
  choose_person approved "Offboard whom" || return 1
  echo ""
  ask answer "Type OFFBOARD to remove all access for ${PICKED_NAME}: " || return 1
  [[ "${answer}" == "OFFBOARD" ]] || { echo "Nothing was changed."; return 0; }
  take_back --subject-urn "${PICKED_ID}" || rc=$?
  echo ""
  state="$(person_state "${PICKED_ID}" || true)"
  case "${state}" in
    approved | admin)
      # An admin can only take back their own approvals.
      echo "NOT FINISHED: ${PICKED_NAME} STILL HAS ACCESS." >&2
      if [[ -n "${OTHERS}" ]]; then
        printf 'Approved also by the following, who must run Offboard as well:\n%s\n' "${OTHERS}" >&2
      elif [[ ${rc} -eq 0 ]]; then
        echo "Another admin approved this person too. That admin has to run Offboard as well (see above)." >&2
      fi
      return 1 ;;
  esac
  if [[ ${rc} -ne 0 ]]; then
    echo "The offboarding did not go through (see above)." >&2
    return 1
  fi
  if [[ -z "${state}" ]]; then
    echo "The approvals were removed, but this machine could not check the result."
    echo "Look at 6 (List enrolled people): ${PICKED_NAME} must be shown as Removed."
    return 0
  fi
  echo "Done. ${PICKED_NAME} has no approval any more. Sessions that are already open end within a day."
  say_who_knows
  echo "Accounts on the machines are NOT removed, and their passwords still work. Delete or"
  echo "disable them with  sudo dds-account"
}

renew_admin() {
  choose_signer || return 1
  echo "This renews YOUR OWN registration as an admin, for another year. Do it before the old one"
  echo "ends: afterwards it cannot be renewed any more."
  if ! run_signed renew-admin; then
    echo "" >&2
    echo "The renewal did not go through (see above)." >&2
    return 1
  fi
  say_who_knows
}

# --------------------------------- Make THIS machine able to approve things

print_crossvouch_instructions() {
  local urn="$1"
  echo ""
  echo "------------------------------------------------------------"
  echo "STEP 2 — an existing admin has to approve this new admin, with THEIR"
  echo "security key, on a machine where they already approve people:"
  echo ""
  echo "  macOS/Linux:  sudo dds-user  → 'Promote a person to admin'"
  echo "                and pick the admin ID that ends in ${urn: -8}"
  echo ""
  echo "  Windows:      DDS Console → Service status → Manage people & admins..."
  echo "                → pick it → 'Make this person an admin…', or in a terminal:"
  echo "                dds-enroll-user.exe --vouch \\"
  echo "                  --subject-urn ${urn} \\"
  echo "                  --purpose dds:admin"
  echo ""
  say_full_id "${urn}"
  echo "------------------------------------------------------------"
}

admin_state() { local_admins | awk -F'\t' -v urn="$1" '$2 == urn { print $3; exit }'; }

# Poll until another admin's approval of `$1` has arrived here.
wait_for_promotion() {
  local urn="$1" i
  echo ""
  echo "Waiting for the approval to arrive. You can stop with Ctrl-C; it counts whenever it arrives."
  for ((i = 0; i < 60; i++)); do
    if [[ "$(admin_state "${urn}")" == "trusted" ]]; then
      echo ""
      echo "Promoted. This machine can now approve, promote, and offboard."
      return 0
    fi
    printf "."
    sleep 2
  done
  echo ""
  echo "Not approved after 2 minutes. That is fine: choose 8 again later to check."
  echo "If the approval was given but does not arrive, check the connection to the other"
  echo "machines:  sudo dds-verify-replication"
  return 1
}

offer_to_wait() {
  if confirm "Wait here until it is approved?" Y; then wait_for_promotion "$1"; fi
}

# --- the moment with other trusted admins ----------------------------------
#
# admin-setup only runs while this node trusts nobody (the C-2 gate), and
# only the first admin of a node may give out rights (the H-8 gate). A
# joined machine trusts the domain's admins, so its list is changed, the
# setup runs, and the list is put back byte for byte. From then on the new
# admin counts here exactly as long as on every other machine: while the
# other admins approve it. Whatever ends the script in between, the old list
# has to return: approver_restore runs from the EXIT trap, and
# APPROVER_MARKER lets the next start of dds-user repair what a kill or a
# power cut left behind.

approver_restore() { # MARKER-FILE
  local backup sentinel first try
  trap '' INT TERM HUP
  backup="$(sed -n 's/^BACKUP=//p' "$1")"
  sentinel="$(sed -n 's/^SENTINEL=//p' "$1")"
  first="$(toml_value bootstrap_admin_urn "${backup}")"
  for try in 1 2; do
    if ! helper roots-restore "${DDS_TOML}" "${backup}"; then
      echo "" >&2
      echo "PROBLEM: the list of trusted admins could not be put back." >&2
      echo "Do it by hand:  sudo cp '${backup}' '${DDS_TOML}'  and then restart: $(svc_restart_hint dds-node)" >&2
      return 1
    fi
    # The gate stays open while this file exists. A successful setup deletes it.
    [[ "${sentinel}" == "1" ]] && rm -f "${NODE_DATA}/.bootstrap"
    if ! svc_restart dds-node || ! wait_for_node 30; then
      rm -f "$1"
      echo "The trusted admins were put back, but the DDS service did not start again." >&2
      echo "See why: $(svc_logs_hint dds-node)" >&2
      return 1
    fi
    # The node writes its list of admins into the same file when it changes,
    # also in the moment before it stops.
    [[ "$(toml_value bootstrap_admin_urn "${DDS_TOML}")" == "${first}" ]] && break
  done
  rm -f "$1"
}

UNFINISHED="This machine trusts the same admins as before."
approver_cleanup() {
  local rc=$?
  trap - EXIT
  # Nothing may stop this half way, also not messages that cannot be
  # written any more because the terminal or connection is gone.
  set +e
  trap '' INT TERM HUP PIPE
  rm -f "${NODE_DATA}"/admin-setup-*
  [[ -f "${APPROVER_MARKER}" ]] || exit "${rc}"
  echo ""
  echo "Putting the trusted admins back..."
  if approver_restore "${APPROVER_MARKER}"; then
    echo "The setup did not finish. ${UNFINISHED}"
    echo "Choose 8 again when you are ready."
  fi
  exit "${rc}"
}

# Is the dds-user that wrote this marker still at work?
marker_owner_alive() {
  local pid args
  pid="$(sed -n 's/^PID=//p' "${APPROVER_MARKER}")"
  [[ "${pid}" =~ ^[0-9]+$ ]] && kill -0 "${pid}" 2>/dev/null || return 1
  if [[ -r "/proc/${pid}/cmdline" ]]; then
    args="$(tr '\0' ' ' <"/proc/${pid}/cmdline")"
  else
    args="$(ps -o args= -p "${pid}" 2>/dev/null)"
  fi
  [[ "${args}" == *dds-user* ]]
}

# First thing at every start: repair an interrupted run.
recover_interrupted_setup() {
  if [[ -f "${APPROVER_MARKER}" ]]; then
    if marker_owner_alive; then
      die "another dds-user is setting up an admin on this machine right now. Wait until it is finished."
    fi
    echo "An earlier 'Make THIS machine able to approve things' was interrupted, and this machine"
    echo "does not trust its admins because of it. Putting the previous admins back..."
    approver_restore "${APPROVER_MARKER}" || true
    [[ -f "${APPROVER_MARKER}" ]] && exit 1
    echo "Done. This machine trusts its admins again."
    trap - INT TERM HUP
    return
  fi
  # The same after an interrupted run of version 1.8.4 or older, which left
  # only its backup file behind.
  local backup
  [[ -f "${DDS_TOML}" && -z "$(helper roots-show "${DDS_TOML}" 2>/dev/null)" ]] || return 0
  backup="$(ls -t "${DDS_TOML}".bak-* 2>/dev/null | head -n 1)"
  [[ -n "${backup}" && -n "$(helper roots-show "${backup}" 2>/dev/null)" ]] || return 0
  echo "This machine trusts no admin, but a backup from an interrupted setup does (${backup})."
  confirm "Put the previous admins back now?" Y || return 0
  printf 'BACKUP=%s\nSENTINEL=1\nPID=0\n' "${backup}" >"${APPROVER_MARKER}"
  approver_restore "${APPROVER_MARKER}" || true
  [[ -f "${APPROVER_MARKER}" ]] || echo "Done. This machine trusts its admins again."
  trap - INT TERM HUP
}

# Starting here an interruption must not leave the machine half changed.
# open_setup [URN]: trust nobody for a moment, or only this machine's own
# admin URN. SETTINGS holds what is put back afterwards.
SETTINGS=""
open_setup() {
  local sentinel=0
  [[ -n "${1:-}" || -e "${NODE_DATA}/.bootstrap" ]] || sentinel=1
  trap approver_cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  printf 'BACKUP=%s\nSENTINEL=%s\nPID=%s\n' "${SETTINGS}" "${sentinel}" "$$" >"${APPROVER_MARKER}"
  if [[ -n "${1:-}" || -n "$(helper roots-show "${DDS_TOML}")" ]]; then
    helper roots-only "${DDS_TOML}" "$@"
    if ! svc_restart dds-node || ! wait_for_node 30; then
      echo "The DDS service did not come back. See why: $(svc_logs_hint dds-node)" >&2
      exit 1
    fi
  fi
  # The sentinel is the deliberate out-of-band operator gesture C-2 wants.
  # `provision` does not create one — joining a domain isn't bootstrapping.
  [[ -n "${1:-}" ]] || touch "${NODE_DATA}/.bootstrap"
}

# Only the first admin of a domain may approve everything; any other admin
# needs a right for each kind of approval (H-8). This admin notes them down
# for itself. They mean nothing until another admin approves this admin, and
# nothing again after a demotion.
give_rights() { # LABEL URN
  local purpose text n=0
  echo ""
  echo "Now three rights are written down for this admin, each with PIN and touch. They"
  echo "count only while another admin approves this admin."
  for purpose in dds:session dds:admin dds:policy-publisher-linux; do
    n=$((n + 1))
    case "${purpose}" in
      dds:session) text="to approve people" ;;
      dds:admin)   text="to promote other admins" ;;
      *)           text="to let a machine publish accounts (sudo dds-account)" ;;
    esac
    echo ""
    echo "Right ${n} of 3: ${text}"
    until "${FIDO2_CLI}" vouch --node-url "${NODE_URL}" --subject-urn "$2" --purpose "dds:admin-vouch:${purpose}" --label "$1"; do
      echo ""
      confirm "That did not work (see above). Try again?" Y || return 1
    done
  done
}

# close_setup URN: all is done, so put the trusted admins back for good.
close_setup() {
  trap - EXIT INT TERM HUP
  env_set LOCAL_ADMIN "$1"
  echo ""
  echo "Putting the trusted admins back..."
  approver_restore "${APPROVER_MARKER}" || exit 1
  trap - INT TERM HUP
}

# A machine on which version 1.8.4 or older made an admin (see
# own_first_admin). Prepares SETTINGS with the domain's first admin in its
# place again; the caller puts them in force.
prepare_first_admin() { # OWN-ADMIN
  local first backup
  first="$(admin_roots | helper find-first-admin "$1" || true)"
  if [[ -z "${first}" ]]; then
    # An interrupted setup kept the first admin only in its backup.
    backup="$(ls -t "${DDS_TOML}".bak-* 2>/dev/null | head -n 1)"
    [[ -n "${backup}" ]] && first="$(toml_value bootstrap_admin_urn "${backup}")"
  fi
  if [[ ! "${first}" =~ ^urn:vouchsafe:[A-Za-z0-9._:-]+$ || "${first}" == "$1" ]]; then
    echo "This machine cannot tell for sure who the first admin of the domain is, so nothing" >&2
    echo "was changed. Take the machine out of the domain (sudo dds-domain, 6) and let it join" >&2
    echo "again with a new join file." >&2
    return 1
  fi
  new_settings
  helper set-first-admin "${SETTINGS}" "${first}" "$1"
  if ! "${DDS_CLI}" debug config "${SETTINGS}" >/dev/null; then
    rm -f "${SETTINGS}"
    echo "The new configuration would not be valid, so nothing was changed." >&2
    return 1
  fi
}

new_settings() {
  SETTINGS="${DDS_TOML}.bak-$(date +%Y%m%d-%H%M%S)"
  cp -p "${DDS_TOML}" "${SETTINGS}"
}

# One flow that figures out where you are and only asks for what's missing.
make_this_machine_approver() {
  echo "=== Make THIS machine able to approve things ==="
  echo ""
  local label="" urn="" state="" found="" own ready users="" line
  own="$(own_first_admin)"
  ready="$(env_get LOCAL_ADMIN)"
  users="$(enrolled_users 2>/dev/null || true)"
  while IFS=$'\t' read -r label urn state; do
    [[ "${urn}" == urn:* ]] && holds_admin_key_for "${urn}" || continue
    # An admin that nobody approves is forgotten after 30 days. Then only a
    # new one helps.
    if [[ "${state}" == "pending" && -n "${users}" ]] && ! printf '%s' "${users}" | helper person "${urn}" >/dev/null; then
      continue
    fi
    line="${label}"$'\t'"${urn}"$'\t'"${state}"
    # The one that works best, else the one of the last setup.
    case "${state}" in
      trusted) found="${line}"; break ;;
      *) [[ -n "${found}" && "${urn}" != "${ready}" ]] || found="${line}" ;;
    esac
  done < <(local_admins)
  IFS=$'\t' read -r label urn state <<<"${found}"

  if [[ -n "${own}" ]]; then
    repair_first_admin "${own}" "${label}" "${urn}" "${state}"
    return
  fi
  if [[ "${state}" == "trusted" ]]; then
    echo "This machine can already approve. Nothing to do here."
    echo "  Admin '${label}', ID ${urn}"
    echo ""
    echo "For a second admin use ANOTHER machine of this domain: run sudo dds-user there and"
    echo "choose 8. Then come back here and choose 3 (Promote a person to admin). If there is"
    echo "no other machine yet, add one first:  sudo dds-domain"
    echo "You should have two admins: if the only one loses the security key, nobody can be"
    echo "approved or removed any more."
    return 0
  fi
  if [[ -n "${urn}" && "${urn}" == "${ready}" ]]; then
    echo "Step 1 is done: this machine has its own admin. No other admin approves it (not yet,"
    echo "or not any more), so nothing can be approved here."
    print_crossvouch_instructions "${urn}"
    offer_to_wait "${urn}"
    return
  fi
  if [[ -z "${urn}" && -f "${NODE_DATA}/domain_key.bin" && -e "${NODE_DATA}/.bootstrap" ]]; then
    echo "This is the first machine of the domain and it has no admin yet. Run instead:"
    echo "  sudo dds-enroll-admin"
    return 1
  fi

  echo "This has two steps. Step 1 makes an admin on this machine, with your security key:"
  echo "four times PIN and touch. In step 2 an existing admin approves it from another machine."
  echo ""

  # Everything that needs an answer comes before the first change.
  local roots count log rc=0 taken suggested n=2
  if ! roots="$(helper roots-show "${DDS_TOML}")"; then
    echo "${DDS_TOML} has no trusted_roots line, so this cannot continue. Nothing was changed." >&2
    return 1
  fi
  count="$(printf '%s' "${roots}" | grep -c . || true)"
  if [[ -n "${urn}" ]]; then
    echo "The admin '${label}' was made here already, but its setup was not finished. That goes on"
    echo "now, with the same security key."
  else
    taken="$(local_admins | cut -f1)"
    suggested="$(hostname -s)-admin"
    while printf '%s\n' "${taken}" | grep -qxF -- "${suggested}"; do
      suggested="$(hostname -s)-admin-${n}"
      n=$((n + 1))
    done
    while true; do
      ask label "Label for this admin [${suggested}]: " "${suggested}" || return 1
      if [[ ! "${label}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
        echo "  Use letters, digits, '.', '_' or '-', without spaces."
      elif printf '%s\n' "${taken}" | grep -qxF -- "${label}"; then
        echo "  An admin with the label '${label}' is saved on this machine already. Choose another one."
      else
        break
      fi
    done
  fi
  if ((count > 0)); then
    echo ""
    echo "During step 1 this machine stops trusting its ${count} admin(s) for a moment, because"
    echo "an admin can only be made on a machine that trusts nobody yet. The list is saved"
    echo "first and put back in any case, also when you stop with Ctrl-C."
  fi
  echo "Plug in the security key you will approve people with."
  confirm "Start?" N || { echo "Nothing was changed."; return 0; }

  new_settings
  echo ""
  echo "--- STEP 1: make an admin on this machine ---"
  if [[ -n "${urn}" ]]; then
    open_setup "${urn}"
  else
    open_setup
    log="$(mktemp "${NODE_DATA}/admin-setup-XXXXXX")"
    "${FIDO2_CLI}" admin-setup --node-url "${NODE_URL}" --label "${label}" | tee "${log}" || rc=$?
    urn="$(sed -n 's/^  urn: *//p' "${log}" | tail -n 1)"
    rm -f "${log}"
    if [[ ${rc} -ne 0 || ! "${urn}" =~ ^urn:vouchsafe:[A-Za-z0-9._:-]+$ ]]; then
      echo "" >&2
      echo "No admin was made (see above)." >&2
      exit 1
    fi
  fi
  give_rights "${label}" "${urn}" || exit 1
  close_setup "${urn}"
  echo ""
  if [[ "$(admin_state "${urn}")" == "trusted" ]]; then
    echo "Done. This machine can now approve, promote, and offboard."
    return 0
  fi
  echo "Step 1 is done: this machine has its own admin now."
  print_crossvouch_instructions "${urn}"
  offer_to_wait "${urn}"
}

repair_first_admin() { # OWN-ADMIN LABEL URN STATE
  local own="$1" label="$2"
  if [[ "$3" != "${own}" ]]; then
    label=""
  fi
  echo "An older version of DDS made an admin on this machine and left a mistake: this"
  echo "machine follows '${label:-that admin}' for ever, also when the other admins demote it. That can be"
  echo "put right now. After that the admin counts here only while another admin approves it."
  echo ""
  if [[ -z "${label}" ]]; then
    echo "The admin's security key is not registered on this machine any more, so it cannot approve here."
    confirm "Put it right now?" Y || { echo "Nothing was changed."; return 0; }
  elif [[ "$4" == "trusted" ]]; then
    echo "Another admin approves '${label}'. To go on approving, it needs its security key now: three"
    echo "times PIN and touch."
    confirm "Plug in the security key of '${label}'. Put it right now?" Y || { echo "Nothing was changed."; return 0; }
    prepare_first_admin "${own}" || return 1
    UNFINISHED="This machine follows the admins of the domain, but '${label}' cannot approve yet."
    open_setup "${own}"
    give_rights "${label}" "${own}" || exit 1
    close_setup "${own}"
    echo ""
    echo "Done. This machine follows '${label}' only as long as another admin approves it."
    return 0
  else
    echo "No other admin approves '${label}' (not yet, or not any more)."
    confirm "Put it right now?" Y || { echo "Nothing was changed."; return 0; }
  fi
  prepare_first_admin "${own}" || return 1
  printf 'BACKUP=%s\nSENTINEL=0\nPID=%s\n' "${SETTINGS}" "$$" >"${APPROVER_MARKER}"
  approver_restore "${APPROVER_MARKER}" || return 1
  trap - INT TERM HUP
  echo ""
  echo "Done. This machine follows the admins of the domain only."
  echo "To approve things here, choose 8 again: it finishes the admin of this machine or makes a new one."
}

# --------------------------------------------------------------------- menu

recover_interrupted_setup
require_node_up

while true; do
  echo ""
  echo "=== DDS User ==="
  echo ""
  echo "1) Enrol a new person (register their security key)"
  echo "2) Approve a person for session login"
  echo "3) Promote a person to admin"
  echo "4) Demote an admin (remove admin, keep session access)"
  echo "5) Offboard a person entirely (revoke all access)"
  echo "6) List enrolled people"
  echo "7) List admins saved on this machine"
  echo "8) Make THIS machine able to approve things"
  echo "9) Renew my administrator rights"
  echo "10) Exit"
  echo ""
  ask CHOICE "Choice [1-10]: " || exit 0
  echo ""
  case "${CHOICE}" in
    1) ACTION=enroll_person ;;
    2) ACTION=approve_person ;;
    3) ACTION=promote_person ;;
    4) ACTION=demote_admin ;;
    5) ACTION=offboard_person ;;
    6) ACTION=list_enrolled_users ;;
    7) ACTION=list_admin_credentials ;;
    8) ACTION=make_this_machine_approver ;;
    9) ACTION=renew_admin ;;
    10) exit 0 ;;
    *) echo "There is no choice '${CHOICE}'. Type a number from 1 to 10."; continue ;;
  esac
  # The menu outlives a signal until the action has cleaned up. (The
  # subshell starts with the default handling again.)
  trap : INT TERM HUP
  (
    set -e
    require_node_up # it may have stopped since the menu came up
    "${ACTION}"
  )
  RC=$?
  trap - INT TERM HUP
  # Ctrl-C and kill end the wizard, after the action has cleaned up.
  case "${RC}" in 129 | 130 | 143) exit "${RC}" ;; esac
done
