#!/usr/bin/env bash
# dds-user, "Make THIS machine able to approve things". The list of trusted
# admins is empty for a moment here; it has to come back whatever happens, and
# the new admin counts only while another admin approves it.
. "$(dirname "$0")/lib.sh"

new_admin() { sed -n 's/^LOCAL_ADMIN=//p' "${DATA}/bootstrap.env" 2>/dev/null; }
trusted() { "${PYTHON}" -I "${SANDBOX}/usr/share/dds/dds-helper.py" roots-show "${DATA}/dds.toml" | tr '\n' ' '; }

# Nothing of an unfinished setup is left and the old admin is trusted.
as_before() {
  cmp -s "${SANDBOX}/before.toml" "${DATA}/dds.toml" || bad "dds.toml is not what it was"
  gone "${NODE}/.bootstrap"
  gone "${DATA}/approver-setup.pending"
  is "admins the running node trusts" "$(look 's["loaded_roots"]')" "['${ADMIN_A}']"
}
ready() {
  joined_machine
  cp "${DATA}/dds.toml" "${SANDBOX}/before.toml"
  : >"${SANDBOX}/calls.log"
}

both_steps() {
  ready
  # The other admin approves while the wizard waits.
  state 's["vouch_after_sleeps"] = 3'
  answers 8 "bad label" box1-admin y "" 10
  run dds-user
  exits 0
  says "During step 1 this machine stops trusting its 1 admin(s) for a moment"
  says "Step 1 is done: this machine has its own admin now."
  says "Promote a person to admin"
  says "--subject-urn $(new_admin)"
  says "Promoted. This machine can now approve, promote, and offboard."
  is "rights" "$(look '" ".join(sorted(r.split()[0] for r in s["rights"]))')" \
    "dds:admin-vouch:dds:admin dds:admin-vouch:dds:policy-publisher-linux dds:admin-vouch:dds:session"
  as_before
  is "leftover setup logs" "$(find "${NODE}" -name 'admin-setup-*')" ""
}
check "both steps, with the other admin approving meanwhile" both_steps
check "both steps on OpenRC" both_steps openrc

not_yet_approved() {
  ready
  answers 8 "" y n 10
  run dds-user
  exits 0
  never_says "can now approve"

  as_before

  # Second run: goes on with step 2 and does not claim success.
  answers 8 y 10
  run dds-user
  says "No other admin approves it"
  says "Not approved after 2 minutes."
  never_says "This machine can already approve"
  never_says "Promoted."
  is "admins made" "$(calls | grep -c admin-setup)" 1

  # Nothing can be approved with it, and it is said before any touch.
  : >"${SANDBOX}/calls.log"
  answers 2 10
  run dds-user
  says "nothing can be approved with it"
  says "choose 8"
  never_called " vouch "

  # After the approval it works.
  state "s['admin_vouches'] = ['$(new_admin)']"
  answers 8 2 1 10
  run dds-user
  says "This machine can already approve. Nothing to do here."
  says "Jane Smith is approved."

  # And after a demotion on another machine not any more.
  state "s['admin_vouches'] = []"
  : >"${SANDBOX}/calls.log"
  answers 2 8 n 10
  run dds-user
  says "nothing can be approved with it"
  says "No other admin approves it"
  never_called " vouch "
}
check "it says approved only after another admin approved" not_yet_approved

first_is_ready() {
  first_machine
  answers 8 10
  run dds-user
  says "This machine can already approve. Nothing to do here."
  never_called admin-setup
}
check "the domain's first machine needs nothing" first_is_ready

declined() {
  ready
  answers 8 "" n 10
  run dds-user
  says "Nothing was changed."
  as_before
  never_called "restart"
}
check "saying no changes nothing" declined

no_more_input() {
  ready
  answers 8
  run dds-user
  as_before
}
check "a lost terminal at the questions changes nothing" no_more_input

setup_fails() {
  ready
  state 's["fail"] = ["admin-setup"]'
  answers 8 "" y 10
  run dds-user
  exits 0
  says "No admin was made (see above)."
  says "This machine trusts the same admins as before."
  as_before
}
check "a failed key step puts the admins back" setup_fails
check "a failed key step puts the admins back on OpenRC" setup_fails openrc

restart_fails() {
  ready
  # Fails once: the restart with the empty list, not the one that repairs.
  mv "${SANDBOX}/fakes/systemctl" "${SANDBOX}/fakes/real"
  printf '#!/bin/sh\n[ -e "%s/tmp/once" ] || { [ "$1" = restart ] && { touch "%s/tmp/once"; exit 1; }; }\nexec "%s/fakes/real" "$@"\n' \
    "${SANDBOX}" "${SANDBOX}" "${SANDBOX}" >"${SANDBOX}/fakes/systemctl"
  chmod +x "${SANDBOX}/fakes/systemctl"
  answers 8 "" y 10
  run dds-user
  says "The DDS service did not come back."
  never_called admin-setup
  as_before
}
check "a failed restart puts the admins back" restart_fails

service_stays_down() {
  ready
  state 's["fail"] = ["start dds-node"]'
  answers 8 "" y 10
  run dds-user
  says "The trusted admins were put back, but the DDS service did not start again."
  cmp -s "${SANDBOX}/before.toml" "${DATA}/dds.toml" || bad "dds.toml is not what it was"
  gone "${NODE}/.bootstrap"
}
check "with the service down the settings are still put back" service_stays_down

# Start dds-user in its own process group, as a terminal does, wait until it
# is at the key step, and send a signal. $1: signal, $2: group or script.
interrupt() {
  state "s['hang'] = ['${3:-admin-setup}']"
  answers 8 "" y
  printf '%s' "${ANSWERS}" >"${SANDBOX}/answers"
  set -m
  # The test runner starts this file in the background, where Ctrl-C is
  # ignored, and a shell cannot undo that by itself.
  enter_sandbox "${PYTHON}" -I -c 'import os, signal, sys
signal.signal(signal.SIGINT, signal.SIG_DFL)
os.execv(sys.argv[1], sys.argv[1:])' "${SANDBOX}/usr/bin/dds-user" <"${SANDBOX}/answers" >"${SANDBOX}/out" 2>&1 &
  local pid=$!
  set +m
  local i
  for ((i = 0; i < 600; i++)); do
    [[ -e "${SANDBOX}/reached" ]] && break
    sleep 0.1
  done
  [[ -e "${SANDBOX}/reached" ]] || bad "the key step was never reached"
  [[ "$(trusted)" != *"${ADMIN_A}"* ]] || bad "the test is pointless: the previous admin was not taken out"
  state "s['hang'] = []"
  kill "-$1" -- "-${pid}"
  wait "${pid}" 2>/dev/null
  RC=$?
  OUT="$(cat "${SANDBOX}/out")"
}
ctrl_c() {
  ready
  interrupt INT
  says "This machine trusts the same admins as before."
  as_before
  exits 130
  is "leftover setup logs" "$(find "${NODE}" -name 'admin-setup-*')" ""
}
terminated() {
  ready
  interrupt TERM
  as_before
}
hangup() {
  ready
  interrupt HUP
  as_before
}
ctrl_c_at_restart() {
  ready
  interrupt INT "" "restart dds-node"
  as_before
}
check "Ctrl-C at the key step puts the admins back" ctrl_c
check "a terminated wizard puts the admins back" terminated
check "a lost connection puts the admins back" hangup
check "Ctrl-C during the restart puts the admins back" ctrl_c_at_restart

# The admin exists, but it has no rights yet.
ctrl_c_after_setup() {
  ready
  interrupt INT "" "$1"
  as_before
  is "the finished admin" "$(new_admin)" ""

  # The next run goes on with the same admin.
  answers 8 y n 10
  run dds-user
  exits 0
  says "The admin 'box1-admin' was made here already, but its setup was not finished."
  says "Step 1 is done: this machine has its own admin now."
  is "admins made" "$(calls | grep -c admin-setup)" 1
  is "the finished admin" "$(new_admin)" "$(look 's["users"][-1]["subject_urn"]')"
  as_before
}
ctrl_c_at_the_rights() { ctrl_c_after_setup vouch; }
ctrl_c_after_the_admin() { ctrl_c_after_setup "after admin-setup"; }
check "Ctrl-C right after the setup: the old admins are back, the next run goes on" ctrl_c_after_the_admin
check "Ctrl-C at the rights: the old admins are back, the next run goes on" ctrl_c_at_the_rights

right_fails() {
  ready
  # The first touch fails, the second works.
  mv "${SANDBOX}/usr/bin/dds-fido2" "${SANDBOX}/fakes/real-fido2"
  printf '#!/bin/sh\n[ "$1" = vouch ] && [ ! -e "%s/tmp/once" ] && { : >"%s/tmp/once"; echo "Error: wrong PIN" >&2; exit 1; }\nexec "%s/fakes/real-fido2" "$@"\n' \
    "${SANDBOX}" "${SANDBOX}" "${SANDBOX}" >"${SANDBOX}/usr/bin/dds-fido2"
  chmod +x "${SANDBOX}/usr/bin/dds-fido2"
  answers 8 "" y "" n 10
  run dds-user
  mv "${SANDBOX}/fakes/real-fido2" "${SANDBOX}/usr/bin/dds-fido2"
  says "That did not work (see above). Try again?"
  says "Step 1 is done: this machine has its own admin now."
  is "rights" "$(look 'len(s["rights"])')" 3
  as_before
}
check "a wrong PIN at a right can be tried again" right_fails

node_writes_late() {
  ready
  # The node changes its list in the moment before it stops: once.
  mv "${SANDBOX}/fakes/systemctl" "${SANDBOX}/fakes/real"
  cat >"${SANDBOX}/fakes/systemctl" <<SH
#!/bin/sh
if [ "\$1" = restart ] && [ -e "${NODE}/admin_keys" ] && [ ! -e "${SANDBOX}/tmp/once" ]; then
  : >"${SANDBOX}/tmp/once"
  printf 'trusted_roots = ["urn:late"]\nbootstrap_admin_urn = "urn:late"\n' >"${DATA}/dds.toml"
fi
exec "${SANDBOX}/fakes/real" "\$@"
SH
  chmod +x "${SANDBOX}/fakes/systemctl"
  answers 8 "" y n 10
  run dds-user
  exists "${SANDBOX}/tmp/once"
  as_before
}
check "a node that saves its list late does not undo the restoring" node_writes_late

forgotten() {
  ready
  store_admin box1-admin "${ADMIN_B}"
  # Nobody approved it for 30 days, so the node does not know it any more.
  answers 8 box1-admin "" y n 10
  run dds-user
  says "An admin with the label 'box1-admin' is saved on this machine already."
  says "[box1-admin-2]"
  says "Step 1 is done: this machine has its own admin now."
  as_before
}
check "an admin that was forgotten is replaced by a new one" forgotten

# ------------------------------------------- machines of version 1.8.4

first_is() { is "first admin" "$(sed -n 's/^bootstrap_admin_urn = "\(.*\)"/\1/p' "${DATA}/dds.toml")" "$1"; }

old_approved() {
  machine_of_184
  state "s['admin_vouches'] = ['${ADMIN_B}']"
  api_socket
  run dds-status
  says "follows the admin that was made on it for ever"
  says "sudo dds-user"
  answers 8 "" 10
  run dds-user
  says "follows 'box1-admin' for ever"
  says "Done. This machine follows 'box1-admin' only as long as another admin approves it."
  first_is "${ADMIN_A}"
  is "trusted admins" "$(trusted)" "${ADMIN_A} "
  is "rights" "$(look 'len(s["rights"])')" 3
  gone "${DATA}/approver-setup.pending"
  run dds-status
  never_says "for ever"

  answers 2 1 10
  run dds-user
  says "Jane Smith is approved."
  state "s['admin_vouches'] = []"
  answers 2 10
  run dds-user
  says "nothing can be approved with it"
}
check "1.8.4, approved admin: put right, and it goes on working" old_approved
check "1.8.4, approved admin on OpenRC" old_approved openrc

old_no_key() {
  machine_of_184
  state "s['admin_vouches'] = ['${ADMIN_B}']; s['fail'] = ['vouch']"
  # The security key is not at hand.
  answers 8 "" n 10
  run dds-user
  says "The setup did not finish. This machine follows the admins of the domain, but 'box1-admin' cannot approve yet."
  first_is "${ADMIN_A}"
  is "trusted admins" "$(trusted)" "${ADMIN_A} "

  state "s['fail'] = []"
  answers 2 1 8 y 2 1 10
  run dds-user
  says "The admin 'box1-admin' may demote and offboard, but it was never allowed to approve anybody."
  says "Done. This machine can now approve, promote, and offboard."
  says "Jane Smith is approved."
}
check "1.8.4, without the admin's key: put right, the rights can follow later" old_no_key

old_demoted() {
  machine_of_184
  # Until it is put right, it is said that it counts here only.
  answers 2 n 10
  run dds-user
  says "Only this machine still follows the admin 'box1-admin'."
  never_called " vouch "

  answers 8 "" 10
  run dds-user
  says "Done. This machine follows the admins of the domain only."
  first_is "${ADMIN_A}"
  is "admins the running node trusts" "$(look 's["loaded_roots"]')" "['${ADMIN_A}']"
  never_called " vouch "
  gone "${DATA}/approver-setup.pending"
}
check "1.8.4, demoted admin: this machine stops to follow it" old_demoted

old_uncertain() {
  machine_of_184
  write_toml "trusted_roots = [\"${ADMIN_B}\"]
bootstrap_admin_urn = \"${ADMIN_B}\""
  start_node
  cp "${DATA}/dds.toml" "${SANDBOX}/before.toml"
  answers 8 "" 10
  run dds-user
  says "cannot tell for sure who the first admin of the domain is"
  cmp -s "${SANDBOX}/before.toml" "${DATA}/dds.toml" || bad "dds.toml was changed"
  gone "${DATA}/approver-setup.pending"

  # The backup of the old version knows it.
  printf 'trusted_roots = ["%s"]\nbootstrap_admin_urn = "%s"\n' "${ADMIN_A}" "${ADMIN_A}" >"${DATA}/dds.toml.bak-20260101-000000"
  run dds-user
  says "Done. This machine follows the admins of the domain only."
  first_is "${ADMIN_A}"
}
check "1.8.4, first admin unknown: nothing is guessed" old_uncertain

not_old() {
  first_machine
  api_socket
  run dds-status
  never_says "for ever"
  # Its domain key is kept somewhere else, and it was set up by hand.
  rm "${NODE}/domain_key.bin"
  printf 'DOMAIN_NAME=acme.corp\n' >"${DATA}/bootstrap.env"
  run dds-status
  never_says "for ever"
}
check "the first machine of a domain is not taken for one of these" not_old

killed() {
  ready
  interrupt KILL
  exists "${DATA}/approver-setup.pending"
  # What dds-status says about it.
  api_socket
  run dds-status
  says "an admin setup was interrupted"

  answers 10
  run dds-user
  exits 0
  says "was interrupted"
  says "This machine trusts its admins again."
  as_before
  # And again: nothing left to repair.
  run dds-user
  never_says "interrupted"
}
check "after a kill or a power cut the next start repairs it" killed

still_running() {
  ready
  cp "${DATA}/dds.toml" "${DATA}/dds.toml.bak-1"
  # A process whose command line has dds-user in it.
  bash -c 'sleep 30; : dds-user' &
  local pid=$!
  printf 'BACKUP=%s\nSENTINEL=1\nPID=%s\n' "${DATA}/dds.toml.bak-1" "${pid}" >"${DATA}/approver-setup.pending"
  run dds-user
  kill "${pid}"
  wait "${pid}" 2>/dev/null
  exits 1
  says "is setting up an admin on this machine right now"
  exists "${DATA}/approver-setup.pending"
}
check "a second dds-user does not disturb a running setup" still_running

old_version_left_it() {
  ready
  mv "${DATA}/dds.toml" "${DATA}/dds.toml.bak-20260101-000000"
  write_toml "trusted_roots = []"
  : >"${NODE}/.bootstrap"
  start_node
  answers "" 10
  run dds-user
  says "Put the previous admins back now?"
  as_before
}
check "an interrupted run of version 1.8.4 is repaired too" old_version_left_it

finish
