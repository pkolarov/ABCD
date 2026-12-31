# shellcheck shell=bash
# Shared parts of the DDS operator commands (dds-domain, dds-user, ...).
#
# Installed as /usr/share/dds/dds-common.sh and sourced by them, never run
# on its own. Works on systemd and on OpenRC (Alpine) machines. Stays bash
# 3.2 compatible so the tests in platform/linux/tests also run on a Mac.
# shellcheck disable=SC2034  # the variables are used by the scripts

DATA_DIR="/var/lib/dds"
NODE_DATA="${DATA_DIR}/node"
DDS_TOML="${DATA_DIR}/dds.toml"
BOOTSTRAP_ENV="${DATA_DIR}/bootstrap.env"
BUNDLE="${DATA_DIR}/provision.dds"
# **SC-2** — the local API talks over the Unix socket only.
API_SOCK="${DATA_DIR}/dds.sock"
API_URL="http://localhost"
NODE_URL="unix:${API_SOCK}"
NODE_BIN="/usr/bin/dds-node"
DDS_CLI="/usr/bin/dds"
FIDO2_CLI="/usr/bin/dds-fido2"
HELPER="/usr/share/dds/dds-helper.py"
AGENT_CFG="/etc/dds/policy-agent.json"
AGENT_STATE="${DATA_DIR}/policy-agent"
# Minimal Debian images leave out /usr/share/doc, hence the second copy.
AGENT_TEMPLATES=(
  "/usr/share/doc/dds-linux/examples/policy-agent.json"
  "/usr/share/dds/policy-agent.json"
)
# Set by "Make THIS machine able to approve things" while the list of
# trusted admins is empty for a moment. See dds-user.
APPROVER_MARKER="${DATA_DIR}/approver-setup.pending"

die() { echo "Error: $*" >&2; exit 1; }

require_root() {
  [[ $EUID -eq 0 ]] || die "this needs administrator rights. Run: sudo $(basename "$0")"
}

# require_tools node|cli|fido2 ...: stop before anything is changed.
require_tools() {
  local tool
  for tool in curl python3; do
    command -v "${tool}" >/dev/null 2>&1 \
      || die "'${tool}' is not installed. Install it, then run this again. Nothing was changed."
  done
  for tool in "$@"; do
    case "${tool}" in
      node)  [[ -x "${NODE_BIN}" ]] || die "dds-node is not installed (${NODE_BIN}). Install the dds-linux package." ;;
      cli)   [[ -x "${DDS_CLI}" ]] || die "the dds command is not installed (${DDS_CLI}). Install the dds-linux package." ;;
      fido2) [[ -x "${FIDO2_CLI}" ]] || die "dds-fido2 is not installed (${FIDO2_CLI}). It is needed for security keys. Install the full dds-linux package." ;;
    esac
  done
}

# -I: ignore PYTHON* variables and the current directory. This runs as root.
helper() { python3 -I "${HELPER}" "$@"; }

# ---------------------------------------------------------------- questions

# ask VARIABLE "question" [default]. Returns 1 when there is no more input.
ask() {
  local _answer=""
  printf '%s' "$2"
  if ! read -r _answer && [[ -z "${_answer}" ]]; then
    echo ""
    return 1
  fi
  printf -v "$1" '%s' "${_answer:-${3:-}}"
}

# confirm "question" Y|N: true for yes. No more input counts as no.
confirm() {
  local _reply="" _hint="[y/N]"
  [[ "$2" == "Y" ]] && _hint="[Y/n]"
  ask _reply "$1 ${_hint}: " "$2" || return 1
  [[ "${_reply}" =~ ^[Yy] ]]
}

# ---------------------------------------------------------------- local API

# Body of a successful GET, nothing otherwise.
api_get() { curl -sf --max-time 10 --unix-socket "${API_SOCK}" "${API_URL}$1" 2>/dev/null; }

# Body of any answer, also of an error answer such as 503 from /readyz.
api_any() { curl -s --max-time 10 --unix-socket "${API_SOCK}" "${API_URL}$1" 2>/dev/null; }

# api_post PATH JSON: the body on success. On failure it says why, in the
# node's own words, and returns 1.
api_post() {
  local out code
  if ! out="$(curl -s --max-time 60 --unix-socket "${API_SOCK}" -X POST "${API_URL}$1" \
    -H 'Content-Type: application/json' -d "$2" -w $'\n%{http_code}')"; then
    echo "The DDS service did not answer." >&2
    return 1
  fi
  code="${out##*$'\n'}"
  out="${out%$'\n'*}"
  if [[ "${code}" == 2* ]]; then
    printf '%s' "${out}"
    return 0
  fi
  printf '%s' "${out}" | helper error-text >&2
  return 1
}

node_up() { api_get /v1/status >/dev/null; }

require_node_up() {
  node_up && return 0
  if [[ ! -f "${DDS_TOML}" ]]; then
    die "this machine is not part of a DDS domain yet. Run: sudo dds-domain"
  fi
  die "the DDS service on this machine is not running. Start it: $(svc_start_hint dds-node)
See why it stopped: $(svc_logs_hint dds-node)"
}

# wait_for_node [SECONDS]
wait_for_node() {
  local i
  printf '  Waiting for the DDS service'
  for ((i = 0; i < ${1:-30}; i++)); do
    if node_up; then
      echo " ready."
      return 0
    fi
    printf '.'
    sleep 1
  done
  echo " no answer."
  return 1
}

# After something was signed here: do other machines know it yet?
say_who_knows() {
  local admitted
  admitted="$(api_get /v1/status | helper field admitted_peers || true)"
  if [[ "${admitted}" =~ ^[0-9]+$ && "${admitted}" -gt 0 ]]; then
    echo "Other machines learn this within about a minute."
  else
    echo "It is saved on this machine. No other DDS machine is connected right now; they get it as soon as they connect."
  fi
}

# The addresses this machine is told to connect to, for example by the join file.
configured_peers() {
  sed -n 's/^bootstrap_peers[[:space:]]*=[[:space:]]*\[\(..*\)\][[:space:]]*$/\1/p' "${DDS_TOML}" 2>/dev/null | tr -d '"'
}

# How to connect a machine that does not find the others. The same as in the
# macOS dds-common.sh.
say_how_to_connect() {
  local peers
  peers="$(configured_peers)"
  if [[ -n "${peers}" ]]; then
    echo "  1. This machine connects to ${peers}"
    echo "     (bootstrap_peers in ${DDS_TOML}). On that machine DDS must run, and the TCP"
    echo "     port in the address (normally 4001) must be open in its firewall."
    echo "  2. If its address has changed, change it in that line and restart DDS:  $(svc_restart_hint dds-node)"
    return 0
  fi
  echo "  1. In ${DDS_TOML} change the line  bootstrap_peers = []  to"
  echo "       bootstrap_peers = [\"/ip4/192.0.2.10/tcp/4001/p2p/12D3KooW...\"]"
  echo "     with the address and the peer ID of a machine of the domain that is running"
  echo "     (sudo dds-status there shows its peer ID). There TCP port 4001 must be open."
  echo "  2. Restart DDS:  $(svc_restart_hint dds-node)"
}

# After a join: does this machine reach another one? Up to 20 seconds.
check_connection() {
  local i connected=""
  printf 'Looking for the other machines'
  for ((i = 0; i < 20; i++)); do
    connected="$(api_get /v1/status | helper field connected_peers || true)"
    if [[ "${connected}" =~ ^[1-9][0-9]*$ ]]; then
      echo " connected."
      return 0
    fi
    printf '.'
    sleep 1
  done
  echo " none is connected yet."
  echo "Until another machine is connected, this one does not know the people and policies. The"
  echo "first machine has to be on. If both are in the same network, it can take a minute; check"
  echo "with  sudo dds-status . If it stays like that, check where THIS new machine looks for"
  echo "the first one:"
  say_how_to_connect
}

# ------------------------------------------------------------ system service
#
# Names are dds-node, dds-policy-agent and dds-watchdog. The watchdog is a
# timer on systemd and a crontab line on OpenRC.

INIT_DIR="/etc/init.d"
WATCHDOG_BIN="/usr/bin/dds-watchdog"

svc_manager() {
  if command -v systemctl >/dev/null 2>&1; then
    echo systemd
  elif command -v rc-service >/dev/null 2>&1; then
    echo openrc
  else
    echo none
  fi
}

require_service_manager() {
  [[ "$(svc_manager)" != "none" ]] \
    || die "this machine has neither systemd nor OpenRC, so DDS cannot run as a service here. Nothing was changed."
}

svc_unit() {
  if [[ "$1" == "dds-watchdog" ]]; then echo "$1.timer"; else echo "$1.service"; fi
}

svc_installed() {
  case "$(svc_manager)" in
    systemd) systemctl cat "$(svc_unit "$1")" >/dev/null 2>&1 ;;
    openrc)
      if [[ "$1" == "dds-watchdog" ]]; then [[ -x "${WATCHDOG_BIN}" ]]; else [[ -x "${INIT_DIR}/$1" ]]; fi ;;
    *) return 1 ;;
  esac
}

watchdog_cron() { # on|off|check
  local jobs
  jobs="$(crontab -l 2>/dev/null || true)"
  case "$1" in
    check) printf '%s\n' "${jobs}" | grep -qF "${WATCHDOG_BIN}" ;;
    off)   printf '%s\n' "${jobs}" | grep -vF "${WATCHDOG_BIN}" | crontab - ;;
    on)
      watchdog_cron check && return 0
      { [[ -z "${jobs}" ]] || printf '%s\n' "${jobs}"; echo "*/5 * * * * ${WATCHDOG_BIN}"; } | crontab -
      rc-update add crond default >/dev/null 2>&1 || true
      rc-service crond start >/dev/null 2>&1 || true ;;
  esac
}

# Start at boot, and for the watchdog also now.
svc_enable() {
  case "$(svc_manager)" in
    systemd)
      if [[ "$1" == "dds-watchdog" ]]; then
        systemctl enable --now "$(svc_unit "$1")" >/dev/null 2>&1
      else
        systemctl enable "$(svc_unit "$1")" >/dev/null 2>&1
      fi ;;
    openrc)
      if [[ "$1" == "dds-watchdog" ]]; then watchdog_cron on; else rc-update add "$1" default >/dev/null 2>&1; fi ;;
    *) return 1 ;;
  esac
}

svc_restart() {
  case "$(svc_manager)" in
    systemd) systemctl restart "$(svc_unit "$1")" ;;
    openrc)  rc-service "$1" restart ;;
    *) return 1 ;;
  esac
}

# Stop now and do not start at boot.
svc_disable() {
  case "$(svc_manager)" in
    systemd) systemctl disable --now "$(svc_unit "$1")" >/dev/null 2>&1 ;;
    openrc)
      if [[ "$1" == "dds-watchdog" ]]; then
        watchdog_cron off
      else
        rc-service "$1" stop >/dev/null 2>&1
        rc-update del "$1" default >/dev/null 2>&1
      fi ;;
    *) return 1 ;;
  esac
}

# OpenRC says "started" also while a program that ended waits for its next
# start. supervise-daemon notes the program's process ID here.
OPENRC_OPTIONS="/run/openrc/options"
waits_for_respawn() {
  local pid
  pid="$(cat "${OPENRC_OPTIONS}/$1/child_pid" 2>/dev/null)"
  [[ "${pid}" =~ ^[0-9]+$ ]] && ! kill -0 "${pid}" 2>/dev/null
}

# active | inactive | failed | ... in systemd's words, on both systems.
# "restarting": it ended and is started again in a moment.
svc_state() {
  local state
  case "$(svc_manager)" in
    systemd)
      state="$(systemctl is-active "$(svc_unit "$1")" 2>/dev/null || true)"
      echo "${state:-unknown}" ;;
    openrc)
      if [[ "$1" == "dds-watchdog" ]]; then
        if watchdog_cron check; then echo active; else echo inactive; fi
      elif [[ ! -x "${INIT_DIR}/$1" ]]; then
        echo "not-installed"
      elif rc-service "$1" status >/dev/null 2>&1; then
        if waits_for_respawn "$1"; then echo restarting; else echo active; fi
      else
        echo inactive
      fi ;;
    *) echo unknown ;;
  esac
}

svc_is_active() { [[ "$(svc_state "$1")" == "active" ]]; }

svc_start_hint() {
  if [[ "$(svc_manager)" == "openrc" ]]; then echo "sudo rc-service $1 start"; else echo "sudo systemctl start $1"; fi
}

svc_restart_hint() {
  if [[ "$(svc_manager)" == "openrc" ]]; then echo "sudo rc-service $1 restart"; else echo "sudo systemctl restart $1"; fi
}

svc_logs_hint() {
  if [[ "$(svc_manager)" == "openrc" ]]; then
    echo "sudo tail -n 20 /var/log/dds/$1.log /var/log/dds/$1.err"
  else
    echo "sudo journalctl -u $1 -n 20 --no-pager"
  fi
}

# sync_errors: the lines about a sync with errors in the log on stdin. A
# token that arrives twice, as news and by sync, is no error: it is there.
# The same as in the macOS dds-common.sh.
sync_errors() {
  awk '
    function harmless(line) {
      gsub(/"trust graph add: duplicate JTI rejected: [^"]*"/, "", line)
      return line ~ /errors=\[[, ]*\]/
    }
    /err_count=[1-9]/ { if (held != "") print held; held = $0; next }
    # The reasons follow in the next line of the same sync, three at most.
    /payload apply errors/ && held != "" { if (held !~ /err_count=[1-3]$/ || !harmless($0)) print held; held = "" }
    END { if (held != "") print held }'
}

# ------------------------------------------------- notes between the scripts

# bootstrap.env holds KEY=value lines. It is read, never sourced: a domain
# name with a space or a shell character must not be run as a command.
env_get() {
  [[ -f "${BOOTSTRAP_ENV}" ]] || return 0
  sed -n "s/^$1=//p" "${BOOTSTRAP_ENV}" | tail -n 1
}

env_set() {
  local tmp
  tmp="$(mktemp "${BOOTSTRAP_ENV}.XXXXXX")" || return 1
  [[ -f "${BOOTSTRAP_ENV}" ]] && grep -v "^$1=" "${BOOTSTRAP_ENV}" >"${tmp}"
  printf '%s=%s\n' "$1" "$2" >>"${tmp}"
  chmod 600 "${tmp}" && mv -f "${tmp}" "${BOOTSTRAP_ENV}"
}

toml_value() { awk -F' *= *' -v key="$1" '$1 == key { gsub(/"/, "", $2); print $2; exit }' "$2" 2>/dev/null; }

domain_name() {
  local name
  name="$(toml_value name "${NODE_DATA}/domain.toml")"
  echo "${name:-$(env_get DOMAIN_NAME)}"
}

# On a machine with the domain key: is domain.toml there? A new domain would
# make the key worthless, so nobody must get the idea to start over.
domain_toml_present() {
  [[ -f "${NODE_DATA}/domain.toml" ]] && return 0
  echo "Error: ${NODE_DATA}/domain.toml is missing, but this machine has the key of a DDS domain." >&2
  echo "Copy the file back from your backup, or from any other machine of this domain: it is" >&2
  echo "the same file there, in the same place. Then run this again. Do NOT delete" >&2
  echo "${NODE_DATA}/domain_key.bin." >&2
  return 1
}

# node_toml NAME ID PUBKEY PQ_PUBKEY ORG [ADMIN]: the node's configuration.
#
# A hybrid domain has a pq_pubkey. It MUST be carried over: dds-node treats
# a missing one as a legacy Ed25519-only domain and silently skips ML-DSA
# verification of admission certs and revocations (a PQ downgrade).
node_toml() {
  local roots="trusted_roots = []" pq=""
  [[ -n "${6:-}" ]] && roots="trusted_roots = [\"$6\"]"$'\n'"bootstrap_admin_urn = \"$6\""
  [[ -n "$4" ]] && pq="pq_pubkey = \"$4\""
  cat <<TOML
# DDS Node Configuration — generated by dds-bootstrap-domain
data_dir = "${NODE_DATA}"
org_hash = "$5"
${roots}

[network]
listen_addr = "/ip4/0.0.0.0/tcp/4001"
bootstrap_peers = []
mdns_enabled = true
heartbeat_secs = 5
idle_timeout_secs = 60
api_addr = "unix:${API_SOCK}"

[network.api_auth]
trust_loopback_tcp_admin = false
strict_device_binding = true

[domain]
name = "$1"
id = "$2"
pubkey = "$3"
${pq}
admission_path = "${NODE_DATA}/admission.cbor"
audit_log_enabled = false
TOML
}

# ---------------------------------------------------- file for new machines

# What unlocks the domain key, in words.
domain_key_words() {
  case "$(helper key-kind "${1:-${NODE_DATA}/domain_key.bin}")" in
    security-key) echo "the security key that protects the domain key" ;;
    passphrase)   echo "the domain passphrase" ;;
    none)         echo "nothing: the domain key has no protection" ;;
    *)            echo "the domain's security key or passphrase" ;;
  esac
}

bundle_admin() { [[ -f "${BUNDLE}" ]] && helper bundle-info "${BUNDLE}" | cut -f2; }

# Does the join file say where this machine is? One from 1.8.4 or older does not.
bundle_names_an_address() { LC_ALL=C grep -qa -- bootstrap_peers "${BUNDLE}" 2>/dev/null; }

# Make provision.dds with the first admin in it. A machine that joins with
# a file from before the first admin trusts nobody, and nothing it learns
# later changes that (**C-4**), so such a file is taken out of the way.
# dds-node asks for the passphrase or the touch itself.
refresh_bundle() {
  local org admin new="${BUNDLE}.new"
  if [[ ! -f "${NODE_DATA}/domain_key.bin" ]]; then
    echo "The domain key is not on this machine, so the join file cannot be made here." >&2
    return 1
  fi
  domain_toml_present || return 1
  admin="$(toml_value bootstrap_admin_urn "${DDS_TOML}")"
  if [[ -z "${admin}" ]]; then
    echo "There is no admin yet. Create the first one: sudo dds-enroll-admin" >&2
    return 1
  fi
  # Machines that join with this file would follow the wrong first admin.
  if [[ -n "$(own_first_admin)" ]]; then
    echo "An older version of DDS made the admin of this machine the first admin of the domain by" >&2
    echo "mistake. Put that right first:  sudo dds-user  and choose 8. Then choose this again." >&2
    return 1
  fi
  org="$(env_get ORG_HASH)"
  org="${org:-$(toml_value org_hash "${DDS_TOML}")}"
  [[ "$(bundle_admin)" == "${admin}" ]] || rm -f "${BUNDLE}"

  echo "Making the join file for other machines. This needs $(domain_key_words)."
  rm -f "${new}"
  # Questions and errors come on stderr. What it prints on stdout is about the
  # temporary file; say_how_to_join tells the same for the final one.
  if ! "${NODE_BIN}" create-provision-bundle --dir "${NODE_DATA}" --org "${org}" \
    --out "${new}" --config "${DDS_TOML}" >/dev/null || [[ ! -s "${new}" ]]; then
    rm -f "${new}"
    return 1
  fi
  chmod 600 "${new}"
  mv -f "${new}" "${BUNDLE}"
}

say_how_to_join() {
  local fingerprint
  fingerprint="$(helper bundle-info "${BUNDLE}" | cut -f3)"
  echo ""
  echo "To add another machine:"
  echo "  1. Copy this file to it, for example on a USB stick:"
  echo "       ${BUNDLE}"
  echo "  2. On the new machine, with DDS installed, run:"
  echo "       sudo dds-node provision /path/to/provision.dds"
  echo "     You need $(domain_key_words "${BUNDLE}") there."
  if bundle_names_an_address; then
    echo "     It then connects to this machine, so TCP port 4001 has to be open here."
  fi
  if [[ -n "${fingerprint}" && "${fingerprint}" != "-" ]]; then
    echo "  3. It shows a fingerprint. Continue only if it is exactly this one:"
    echo "       ${fingerprint}"
  fi
  echo "The file contains the locked domain key. Delete the copies when you are done."
}

# ------------------------------------------------------------- pick from list

PICKED_ID=""
PICKED_NAME=""

# pick "question" 3< lines of ID<TAB>name<TAB>text
# Sets PICKED_ID and PICKED_NAME. A DDS ID can always be typed instead of a
# number. Returns 1 when the person goes back, 2 for "a" (show everyone).
pick() {
  local question="$1" ids=() names=() id name text n=0 answer
  while IFS=$'\t' read -r id name text <&3; do
    [[ -n "${id}" ]] || continue
    ids[n]="${id}"
    names[n]="${name}"
    n=$((n + 1))
    printf '  %2d) %s\n' "${n}" "${text}"
  done
  while true; do
    ask answer "${question}: " || return 1
    case "${answer}" in
      "") return 1 ;;
      a|A) return 2 ;;
      urn:?*)
        PICKED_ID="${answer}"
        PICKED_NAME="${answer}"
        return 0 ;;
      *[!0-9]*) ;;
      *)
        if ((10#${answer} >= 1 && 10#${answer} <= n)); then
          PICKED_ID="${ids[$((10#${answer} - 1))]}"
          PICKED_NAME="${names[$((10#${answer} - 1))]}"
          return 0
        fi ;;
    esac
    if ((n > 0)); then
      echo "  There is no '${answer}' in the list. Type a number from 1 to ${n}, or press Enter to go back."
    else
      echo "  '${answer}' is not a DDS ID. It starts with urn:. Press Enter to go back."
    fi
  done
}

# ------------------------------------------------------------------- people

enrolled_users() { "${DDS_CLI}" --node-url "${NODE_URL}" cp enrolled-users --all --json; }

# say_left_out users|roots|devices LIST: say so when entries are not shown.
say_left_out() { printf '%s' "$2" | helper left-out "$1"; }

# The same words on the machine of a new admin and where it is promoted.
say_full_id() {
  echo "  Full admin ID (compare every character on both machines):"
  echo "    $1"
}

# What an approval opens, and what it does not open. The same as in the
# macOS dds-common.sh. No package has a login with a security key for Linux
# or macOS yet (pam_dds is not part of them).
say_what_opens() { # URN
  local account="${1#urn:vouchsafe:}"
  account="${account%.*}"
  [[ "${account}" =~ ^[a-z_][a-z0-9_.-]*$ ]] || account="<account>"
  echo "It opens the Windows logon and programs that ask DDS. The security key does NOT open the"
  echo "login of a Linux or macOS computer. There the person needs an account (sudo dds-account)"
  echo "and a password. An administrator sets it on that computer:"
  echo "  Linux:  sudo passwd ${account}"
  echo "  macOS:  sudo sysadminctl -resetPasswordFor ${account} -newPassword -"
}

# choose_person waiting|approved "question". Sets PICKED_ID and PICKED_NAME.
choose_person() {
  local want="$1" question="$2" users rc
  if ! users="$(enrolled_users)"; then
    echo "The list of people is not available, so the person's DDS ID (urn:...) is needed."
    pick "DDS ID (press Enter to go back)" 3</dev/null
    return
  fi
  if [[ -z "$(printf '%s' "${users}" | helper people "${want}")" ]]; then
    if [[ "${want}" == "waiting" ]]; then
      echo "Nobody is waiting for approval."
    else
      echo "Nobody is approved."
    fi
  fi
  say_left_out users "${users}"
  while true; do
    echo ""
    rc=0
    pick "${question} (number, a = show everyone, Enter = go back)" \
      3< <(printf '%s' "${users}" | helper people "${want}") || rc=$?
    [[ ${rc} -eq 2 ]] || return "${rc}"
    want="everyone"
  done
}

# ---------------------------------------------------- who signs on this box

admin_roots() { "${DDS_CLI}" --node-url "${NODE_URL}" admin list --json; }

# Does this machine hold the on-disk Ed25519 signing key for `$1`?
#
# Approving anything means *signing* it with an admin's Ed25519 key, and
# `admin_setup` seals that key under a wrap key derived from the node's
# own identity — so it is undecryptable on any other machine. The key
# file is named SHA256(urn), which can't be reversed, so this is a
# forward hash-and-test rather than a directory listing.
holds_admin_key_for() { [[ -f "${NODE_DATA}/admin_keys/$(helper admin-key-file "$1")" ]]; }

# Up to version 1.8.4 "Make THIS machine able to approve things" left the
# new admin in the place of the domain's first admin. A node never stops to
# follow its first admin, so such a machine follows it also after the others
# demoted it. Prints that admin, nothing when all is well. The machine that
# started the domain has its first admin's key too, and there it is right.
own_first_admin() {
  local first
  first="$(toml_value bootstrap_admin_urn "${DDS_TOML}")"
  [[ -n "${first}" && -z "$(env_get DOMAIN_NAME)" && "${first}" != "$(env_get ADMIN_URN)" ]] || return 0
  holds_admin_key_for "${first}" || return 0
  # With the domain key, this can also be a first machine without notes. On a
  # machine that got the key from a backup, the real first admin is in the list.
  if [[ -f "${NODE_DATA}/domain_key.bin" ]]; then
    [[ -n "$(admin_roots 2>/dev/null | helper find-first-admin "${first}" 2>/dev/null)" ]] || return 0
  fi
  echo "${first}"
}

# label, urn and state of the admins set up here. The states are explained
# at cmd_local_admins in dds-helper.py.
local_admins() {
  local tmp rc=0
  tmp="$(mktemp -d "${NODE_DATA}/dds-user.XXXXXX")" || return 1
  "${FIDO2_CLI}" list-admins --json >"${tmp}/admins" 2>/dev/null || echo "[]" >"${tmp}/admins"
  admin_roots >"${tmp}/roots" 2>/dev/null || echo "[]" >"${tmp}/roots"
  DDS_READY_ADMIN="$(env_get LOCAL_ADMIN)" DDS_OWN_FIRST_ADMIN="$(own_first_admin)" \
    helper local-admins "${tmp}/admins" "${tmp}/roots" || rc=$?
  rm -rf "${tmp}"
  return "${rc}"
}

# The menu item by its name, and how to get there from another command.
say_choose_8() {
  if [[ "$(basename "$0")" == "dds-user" ]]; then
    echo "$1 choose 8 (Make THIS machine able to approve things)."
  else
    echo "$1 run  sudo dds-user  and choose 8"
    echo "(Make THIS machine able to approve things)."
  fi
}

# Choose which admin on this machine signs. Sets SIGN_LABEL (empty: the only
# one). Stops early, before any touch, when nothing signed here would count.
SIGN_LABEL=""
SIGN_NAME=""
SIGN_URN=""
choose_signer() {
  local label urn state n=0 labels=() urns=() states=() answer note
  while IFS=$'\t' read -r label urn state; do
    [[ -n "${label}" ]] || continue
    labels[n]="${label}"
    urns[n]="${urn}"
    states[n]="${state}"
    n=$((n + 1))
  done < <(local_admins)
  if ((n == 0)); then
    echo "This machine has no admin key yet, so nothing can be approved here."
    say_choose_8 "Use a machine where an admin works, or"
    return 1
  fi
  local i=0
  if ((n > 1)); then
    echo "Which admin are you?"
    for ((i = 0; i < n; i++)); do
      note=""
      [[ "${states[$i]}" == "pending" ]] && note=" - cannot approve, no other admin approves it"
      printf '  %2d) %s%s\n' "$((i + 1))" "${labels[$i]}" "${note}"
    done
    while true; do
      ask answer "Number (Enter = go back): " || return 1
      [[ -n "${answer}" ]] || return 1
      [[ "${answer}" =~ ^[0-9]{1,3}$ ]] && ((10#${answer} >= 1 && 10#${answer} <= n)) && break
      echo "  Type a number from 1 to ${n}."
    done
    i=$((10#${answer} - 1))
    SIGN_LABEL="${labels[$i]}"
  fi
  SIGN_NAME="${labels[$i]}"
  SIGN_URN="${urns[$i]}"
  case "${states[$i]}" in
    pending)
      echo "The admin '${SIGN_NAME}' was made on this machine, but no other admin approves it (not"
      echo "yet, or not any more). So nothing can be approved with it."
      say_choose_8 "To see how to finish that,"
      return 1 ;;
    here-only)
      echo "Only this machine still follows the admin '${SIGN_NAME}'. All other machines ignore what it signs."
      say_choose_8 "To put that right,"
      confirm "Continue anyway, for this machine only?" N || return 1 ;;
    no-rights)
      echo "The admin '${SIGN_NAME}' may demote and offboard, but it was never allowed to approve anybody."
      say_choose_8 "To allow it," ;;
  esac
}

# run_signed COMMAND ARGS...: dds-fido2 with the chosen admin.
run_signed() {
  echo ""
  echo "Now the ADMIN's security key is needed (${SIGN_NAME}): plug it in, type its PIN, touch it when it blinks."
  local command="$1"
  shift
  if [[ -n "${SIGN_LABEL}" ]]; then
    "${FIDO2_CLI}" "${command}" --node-url "${NODE_URL}" "$@" --label "${SIGN_LABEL}"
  else
    "${FIDO2_CLI}" "${command}" --node-url "${NODE_URL}" "$@"
  fi
}
