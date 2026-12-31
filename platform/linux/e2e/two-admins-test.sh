#!/usr/bin/env bash
# A second admin on a second machine, with real nodes and the real operator
# commands: made there, promoted, at work, demoted, renewed. After the demotion the
# second machine must not accept this admin any more. The same for a machine
# on which version 1.8.4 or older made the admin. At the end the first
# machine is lost and the domain goes on with the backup, once on a machine
# that is left and once on a new one.
#
#   two-admins-test.sh [linux|macos]       whose commands to test
#   DDS_BIN=<folder with dds and dds-node>  default: target/release
#
# Needs no root, no security key and no network. macos only runs on a Mac.
set -uo pipefail

SYSTEM="${1:-linux}"
DDS_BIN="${DDS_BIN:-$(cd "$(dirname "$0")/../../.." && pwd)/target/release}"
for tool in dds dds-node; do
  [[ -x "${DDS_BIN}/${tool}" ]] || { echo "Not found: ${DDS_BIN}/${tool}. Build it, or set DDS_BIN." >&2; exit 2; }
done
# shellcheck source=two-admins-lib.sh
. "$(dirname "$0")/two-admins-lib.sh"

WRONG=0
OUT=""
wrong() {
  WRONG=$((WRONG + 1))
  echo "WRONG: $*"
  printf '%s\n' "${OUT}" | sed 's/^/    | /'
}
step() { echo "- $*"; }
says() { [[ "${OUT}" == *"$1"* ]] || wrong "it does not say: $1"; }
# tool MACHINE COMMAND ANSWER...
tool() {
  local m="$1" command="$2"
  shift 2
  OUT="$(printf '%s\n' "$@" | on "${m}" "${command}" 2>&1)"
}
# The full ID is compared before an admin is promoted. The Mac asks once more
# before a demotion, too.
sure() { [[ "${SYSTEM}" == macos ]] && echo y; }
promote() {
  tool one dds-user 3 1 y 10
  says "    $1"
}
# shellcheck disable=SC2046
demote() { tool one dds-user 4 1 $(sure) 10; }

known_on() { [[ "$(state "$1" "$2")" != unknown ]]; }
is_state() { [[ "$(state "$1" "$2")" == "$3" ]]; }
trusts_not() { ! trusts "$@"; }
person() { api "$1" '/v1/enrolled-users?include_revoked=1' | read_json 'next((u["subject_urn"] for u in d["users"] if u["display_name"] == a[0]), "none")' "$2"; }
first_in_file() { sed -n 's/^bootstrap_admin_urn = "\(.*\)"/\1/p' "$(data "$1")/dds.toml"; }

# approves MACHINE NAME: registers a person there and approves it there.
approves() {
  local urn
  tool "$1" dds-user 1 "$2" "$2 Test" y 10
  urn="$(person "$1" "$2 Test")"
  if ! within 90 is_state one "${urn}" approved; then wrong "$2, approved on machine $1, is '$(state one "${urn}")' on machine one"; fi
}
refuses() {
  tool "$1" dds-user 1 "$2" "$2 Test" y 10
  is_state "$1" "$(person "$1" "$2 Test")" waiting || wrong "machine $1 still accepts what its demoted admin approves"
}

step "machine one starts a domain, machine two joins"
machine one "${SYSTEM}"
machine two "${SYSTEM}"
first_machine one || { echo "machine one did not start"; tail -n 5 "${WORK}/one/node.log"; exit 1; }
joined_machine two one || { echo "machine two did not join"; cat "${WORK}/two/join.log"; exit 1; }
FIRST="$(admin_of one)"
# The backup that the guide asks for.
mkdir "${WORK}/backup"
cp "$(node_data one)/domain_key.bin" "$(node_data one)/domain.toml" "${WORK}/backup/"
cp "$(data two)/dds.toml" "${WORK}/before.toml"

step "machine two makes an admin of its own"
tool two dds-user 8 "" y n 10
says "Step 1 is done"
NEW="$(admin_of two)"
says "    ${NEW}"
cmp -s "${WORK}/before.toml" "$(data two)/dds.toml" || wrong "dds.toml on machine two is not what it was"
trusts two "${NEW}" && wrong "machine two trusts its new admin before anybody promoted it"
refuses two early
within 90 known_on one "${NEW}" || wrong "machine one never heard of the new admin"

step "the first admin promotes it; now it approves people everywhere"
promote "${NEW}"
within 90 trusts two "${NEW}" || wrong "the promotion did not arrive"
approves two jane
tool two dds-user 8 10
says "can already approve"

step "the first admin demotes it; now machine two refuses it too"
demote
within 90 trusts_not two "${NEW}" || wrong "machine two still trusts the demoted admin"
refuses two bob
is_state one "$(person two "jane Test")" waiting || wrong "jane is still approved, by nobody but a demoted admin"
on two service start
wait_up two || wrong "machine two did not start again"
trusts two "${NEW}" && wrong "after a restart machine two trusts the demoted admin again"

step "promoted once more, it works again"
promote "${NEW}"
within 90 trusts two "${NEW}" || wrong "the second promotion did not arrive"
approves two eve

step "both admins renew; the first one then approves the second again"
tool one dds-user 9 10
says "Renewed:"
tool two dds-user 9 10
says "Renewed:"
# The new registration has to reach machine one before it is approved.
sleep 15
tool one dds-user 3 1 y 10
says "approved as an admin again"
trusts two "${NEW}" || wrong "machine two lost its admin"
approves two fay

step "machine three joins; version 1.8.4 made an admin there"
machine three "${SYSTEM}"
joined_machine three one || { echo "machine three did not join"; cat "${WORK}/three/join.log"; exit 1; }
TOML="$(data three)/dds.toml"
sed -i.org -e '/^bootstrap_admin_urn/d' -e 's/^trusted_roots = .*/trusted_roots = []/' "${TOML}"
: >"$(node_data three)/.bootstrap"
on three service start
wait_up three
on three dds-fido2 admin-setup --label old >/dev/null
OLD="$(admin_of three)"
sed -i.org -e "s/^trusted_roots = .*/trusted_roots = [\"${OLD}\", \"${FIRST}\"]/" "${TOML}"
rm -f "${TOML}.org"
on three service start
wait_up three
tool three dds-status
says "sudo dds-user"
says "for ever"

within 90 known_on one "${OLD}" || wrong "machine one never heard of the admin of machine three"
promote "${OLD}"
within 90 trusts one "${OLD}" || wrong "machine one did not promote the admin of machine three"
sleep 5
step "it is put right there, and the admin goes on working"
# Of this admin: the one of machine two has been promoted already.
within 90 promoted three "${OLD}" || wrong "the promotion did not arrive on machine three"
tool three dds-user 8 y 10
says "Done."
[[ "$(first_in_file three)" == "${FIRST}" ]] || wrong "the first admin of the domain is not back in its place"
within 90 trusts three "${OLD}" || wrong "machine three does not trust its promoted admin any more"
approves three kim
tool three dds-status
[[ "${OUT}" != *"for ever"* ]] || wrong "dds-status still warns"

step "demoted, it is refused on machine three too"
on one dds-fido2 revoke-vouch --subject-urn "${OLD}" --purpose dds:admin >/dev/null
within 90 trusts_not three "${OLD}" || wrong "machine three still trusts the demoted admin"
refuses three tom

step "as the Windows console does it: a machine asks, the first admin approves"
machine seven "${SYSTEM}"
joined_machine seven one || { echo "machine seven did not join"; cat "${WORK}/seven/join.log"; exit 1; }
: >"$(node_data seven)/.bootstrap"
on seven dds-fido2 admin-request --label sam >/dev/null || wrong "machine seven could not ask"
SAM="$(admin_of seven)"
trusts seven "${SAM}" && wrong "machine seven trusts its new admin before anybody approved it"
within 90 known_on one "${SAM}" || wrong "machine one never heard of the request of machine seven"
is_state one "${SAM}" waiting || wrong "the request is not listed as waiting"
on one dds-fido2 vouch --label peter --subject-urn "${SAM}" --purpose dds:admin >/dev/null || wrong "the first admin could not approve"
within 90 trusts seven "${SAM}" || wrong "the approval did not arrive on machine seven"
approves seven max

step "machine one is lost; with the domain key from the backup machine two adds machine four"
on one service stop
tool two dds-domain 2 7
says "If that machine is lost"
install -m 0600 "${WORK}/backup/domain_key.bin" "$(node_data two)/"
# "Bootstrap" there must not start anything over. Nobody can type the
# passphrase here: dds-node asks for it only on a terminal.
export DDS_DOMAIN_PASSPHRASE="${DOMAIN_PASSPHRASE}"
tool two dds-domain 1 2 7
says "already runs"
says "To add another"
machine four "${SYSTEM}"
joined_machine four two "$(data two)/provision.dds" || { echo "machine four did not join"; cat "${WORK}/four/join.log"; exit 1; }
[[ "$(first_in_file four)" == "${FIRST}" ]] || wrong "machine four does not follow the first admin of the domain"
within 90 is_state four "$(person two "eve Test")" approved || wrong "machine four does not know who is approved"

step "no machine is left; machine five goes on with the domain from the backup"
for m in two three four; do on "${m}" service stop; done
machine five "${SYSTEM}"
install -m 0600 "${WORK}/backup/domain_key.bin" "${WORK}/backup/domain.toml" "$(node_data five)/"
tool five dds-domain 1 y acme n 7
says "from a backup"
tool five dds-enroll-admin anna ""
says "To add another"
[[ "$(sed -n 's/^id = //p' "$(data five)/dds.toml")" == "$(sed -n 's/^id = //p' "$(data one)/dds.toml")" ]] || wrong "that is another domain"
[[ "$(first_in_file five)" == "$(admin_of five)" ]] || wrong "the new admin is not the first one on machine five"
tool five dds-user 1 amy "amy Test" y 10
is_state five "$(person five "amy Test")" approved || wrong "amy is not approved on machine five"
machine six "${SYSTEM}"
joined_machine six five "$(data five)/provision.dds" || { echo "machine six did not join"; cat "${WORK}/six/join.log"; exit 1; }
within 90 is_state six "$(person five "amy Test")" approved || wrong "machine six does not know who is approved"

if [[ ${WRONG} -eq 0 ]]; then echo "OK (${SYSTEM})"; else echo "${WRONG} wrong (${SYSTEM})"; exit 1; fi
