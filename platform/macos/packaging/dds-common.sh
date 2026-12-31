#!/bin/zsh
# DDS — code shared by the macOS operator tools. Sourced, never run.
#
# Installed as /usr/local/lib/dds/dds-common.sh, next to the policy
# agent; the tools find it relative to themselves, so they also work from
# a source checkout.
#
# JSON goes through osascript's JavaScript. Every Mac has it. python3 is
# NOT available on a clean Mac: /usr/bin/python3 is only a stub that asks
# for the Xcode Command Line Tools.

DDS_ROOT="/Library/Application Support/DDS"
NODE_DATA="${DDS_ROOT}/node-data"
DDS_TOML="${DDS_ROOT}/dds.toml"
BOOTSTRAP_ENV="${DDS_ROOT}/bootstrap.env"
PROVISION_FILE="${DDS_ROOT}/provision.dds"
API_SOCK="${DDS_ROOT}/dds.sock"
NODE_URL="unix:${API_SOCK}"
NODE_BIN="/usr/local/bin/dds-node"
DDS_CLI="/usr/local/bin/dds"
FIDO2_CLI="/usr/local/bin/dds-fido2"
DAEMON_DIR="/Library/LaunchDaemons"
NODE_LOG_OUT="/var/log/dds/dds-node.out"
NODE_LOG_ERR="/var/log/dds/dds-node.err"

# ---- Talking to the person -------------------------------------------

# `print -r`, not echo: zsh's echo turns \n, \a, \e in the text into
# control characters, and names come from other machines.
say() { print -r -- "$*"; }
err() { print -r -- "Error: $*" >&2; }
die() { err "$*"; exit 1; }

require_root() {
  if [[ $EUID -ne 0 ]]; then
    # Not $0: inside a function zsh puts the name of the function there.
    die "Run this with sudo: sudo ${ZSH_ARGZERO:t}"
  fi
}

# ask PROMPT — one line into REPLY, without surrounding spaces.
# End of input ends the tool, so a menu loop can never spin.
ask() {
  setopt localoptions extendedglob
  printf '%s' "$1"
  REPLY=""
  if ! IFS= read -r REPLY && [[ -z "${REPLY}" ]]; then
    say ""
    die "No answer (end of input). Stopped here."
  fi
  REPLY="${${REPLY##[[:space:]]#}%%[[:space:]]#}"
}

# ask_yes_no PROMPT DEFAULT(y|n) — true for yes.
ask_yes_no() {
  local hint="[y/N]"
  [[ "$2" == y ]] && hint="[Y/n]"
  while true; do
    ask "$1 ${hint}: "
    case "${REPLY:-$2}" in
      [Yy]|[Yy][Ee][Ss]) return 0 ;;
      [Nn]|[Nn][Oo]) return 1 ;;
      *) say "Please answer y or n." ;;
    esac
  done
}

# -r keeps backslashes in a passphrase, IFS= keeps spaces at the ends.
ask_secret() {
  printf '%s' "$1"
  REPLY=""
  if ! IFS= read -rs REPLY && [[ -z "${REPLY}" ]]; then
    say ""
    die "No answer (end of input). Stopped here."
  fi
  say ""
}

# A terminal takes at most 1024 characters per line in its normal mode
# and drops the rest, Enter included. Keys longer than that need the
# line editing switched off while they are pasted.
ask_long() {
  local tty_state=""
  if [[ -t 0 ]]; then
    tty_state="$(stty -g)"
    stty -icanon
  fi
  {
    ask "$1"
  } always {
    [[ -z "${tty_state}" ]] || stty "${tty_state}"
  }
}

# pick PROMPT LABEL... — a numbered list; asks until the answer is valid.
# Sets PICKED (1-based). Returns 1 when the person goes back with Enter,
# 2 for "m" when PICK_MANUAL=1 (type it by hand).
PICK_MANUAL=0
pick() {
  local prompt="$1" i count range extra=""
  shift
  count=$# range="1-$#"
  (( count > 1 )) || range=1
  for (( i = 1; i <= count; i++ )); do
    printf '  %2d) %s\n' "$i" "${argv[$i]}"
  done
  [[ ${PICK_MANUAL} -eq 1 ]] && extra=", m = type it by hand"
  while true; do
    ask "${prompt} [${range}${extra}, Enter = go back]: "
    [[ -n "${REPLY}" ]] || return 1
    [[ ${PICK_MANUAL} -eq 1 && "${REPLY}" == [mM] ]] && return 2
    if [[ "${REPLY}" == <-> ]] && (( REPLY >= 1 && REPLY <= count )); then
      PICKED="${REPLY}"
      return 0
    fi
    if (( count == 1 )); then
      say "There is no number ${REPLY} in the list. Enter 1."
    else
      say "There is no number ${REPLY} in the list. Enter a number from 1 to ${count}."
    fi
  done
}

# ---- Temporary files -------------------------------------------------

# Only inside node-data (0700, root). A name in the world-writable /tmp
# could be pre-created by a local user, who would then choose what root
# overwrites or reads back.
typeset -ga PRIVATE_FILES
PRIVATE_FILES=()
# Sets TMP_FILE (no command substitution: the list must survive).
private_file() {
  TMP_FILE="$(mktemp "${NODE_DATA}/dds-tool.XXXXXX")" || die "Could not create a temporary file in ${NODE_DATA}."
  chmod 600 "${TMP_FILE}"
  PRIVATE_FILES+=("${TMP_FILE}")
}
remove_private_files() {
  (( ${#PRIVATE_FILES} )) && rm -f -- "${PRIVATE_FILES[@]}"
  PRIVATE_FILES=()
  return 0
}

# ---- JSON ------------------------------------------------------------

# js CODE [ARG...] — CODE sees `input` (stdin), `args`, and helpers; what
# it returns is printed. Fails when CODE throws. goodId is false for an ID
# that DDS itself never makes and that could fake a second line in a list or
# redraw the screen: control and direction characters, line separators,
# quotes. Older versions allowed spaces. The same as good_id on Linux.
js() {
  local code="$1"
  shift
  osascript -l JavaScript -e "ObjC.import('Foundation');
function clean(s) { return String(s === undefined || s === null ? '' : s).replace(/[\\u0000-\\u001f\\u007f-\\u009f\\u061c\\u200e\\u200f\\u2028-\\u202e\\u2066-\\u2069]+/g, ' ').trim(); }
function goodId(s) { return typeof s === 'string' && !/[\\p{C}\\p{Zl}\\p{Zp}\"]/u.test(s); }
function list(d, key) { return Array.isArray(d) ? d : (d && Array.isArray(d[key]) ? d[key] : []); }
function row() { return Array.prototype.map.call(arguments, clean).join('\\u001f'); }
function day(t) { return t ? new Date(t * 1000).toISOString().slice(0, 10) : ''; }
function run(args) {
  const raw = \$.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
  const input = ObjC.unwrap(\$.NSString.alloc.initWithDataEncoding(raw, \$.NSUTF8StringEncoding)) || '';
  ${code}
}" -- "$@" 2>/dev/null
}

# agent_is_set_up [FILE] — has the policy agent its two settings? Without
# them its service runs, but only waits for them.
agent_is_set_up() {
  js 'const a = JSON.parse(input).DdsPolicyAgent;
    if (!a.DeviceUrn.startsWith("urn:") || !a.PinnedNodePubkeyB64) throw 0;' < "${1:-${DDS_ROOT}/appsettings.json}"
}

# json_field NAME — one top-level field of the object on stdin; empty
# when it is missing or null.
json_field() {
  js 'const v = JSON.parse(input)[args[0]]; return clean(v);' "$1"
}

# ---- Small text files ------------------------------------------------

# KEY=value files. Values are written shell-quoted and never sourced: a
# label such as "Jane Smith" used to run `Smith` as a command. Unquoted
# values from older versions read back unchanged.
env_get() {
  local line=""
  [[ -r "$1" ]] || return 0
  line="$(grep -E "^$2=" "$1" | tail -n 1)" || return 0
  line="${line#*=}"
  print -r -- "${(Q)line}"
}
env_set() {
  local file="$1" key="$2" value="$3" new
  new="${file}.new"
  { [[ ! -f "${file}" ]] || grep -vE "^${key}=" "${file}" || true
    printf '%s=%q\n' "${key}" "${value}"
  } > "${new}"
  chmod 600 "${new}"
  mv -f "${new}" "${file}"
}

# First `key = "value"` line of a TOML file.
toml_string() {
  [[ -r "$1" ]] || return 0
  awk -v key="$2" '
    { line = $0; sub(/^[ \t]+/, "", line) }
    index(line, key) == 1 {
      rest = substr(line, length(key) + 1)
      if (rest !~ /^[ \t]*=/) next
      sub(/^[ \t]*=[ \t]*/, "", rest)
      quote = substr(rest, 1, 1)
      if (quote != "\"" && quote != "\047") next
      rest = substr(rest, 2)
      print substr(rest, 1, index(rest, quote) - 1)
      exit
    }' "$1"
}

# ---- Checks on what the person typed ---------------------------------

valid_label() { [[ "$1" =~ '^[A-Za-z0-9][A-Za-z0-9._-]*$' ]]; }
LABEL_RULE="Use letters, digits, '-', '_' or '.', without spaces, for example jane-smith."
valid_urn() { [[ "$1" =~ '^urn:vouchsafe:[A-Za-z0-9._:-]+$' ]]; }
short_host() {
  local h
  h="$(hostname -s 2>/dev/null)" || h="mac"
  print -r -- "${${h//[^A-Za-z0-9.-]/-}:-mac}"
}

# ---- The node --------------------------------------------------------

api() { curl -sf --max-time 10 --unix-socket "${API_SOCK}" "$@"; }
node_answers() { api "http://localhost/v1/status" >/dev/null 2>&1; }

# api_post PATH JSON — API_BODY on success; on failure API_ERROR holds a
# sentence for the person.
api_post() {
  local out code
  API_BODY="" API_ERROR=""
  if ! out="$(printf '%s' "$2" | curl -s --max-time 30 --unix-socket "${API_SOCK}" -X POST \
      "http://localhost$1" -H 'Content-Type: application/json' --data-binary @- -w $'\n%{http_code}')"; then
    API_ERROR="The DDS node on this Mac did not answer."
    return 1
  fi
  code="${out##*$'\n'}"
  API_BODY="${out%$'\n'*}"
  [[ "${code}" == 2* ]] && return 0
  API_ERROR="$(printf '%s' "${API_BODY}" | js 'return clean(JSON.parse(input).message);')" || API_ERROR=""
  [[ -n "${API_ERROR}" ]] || API_ERROR="The DDS node refused the request (HTTP ${code}). Details are in ${NODE_LOG_OUT}."
  return 1
}

wait_for_node() {
  local limit="${1:-30}" i
  printf '  Waiting for the node '
  for (( i = 0; i < limit; i++ )); do
    if node_answers; then
      say " ready."
      return 0
    fi
    printf '.'
    sleep 1
  done
  say ""
  return 1
}

# Works for a loaded service, for one that is not loaded (after an
# upgrade by an older installer) and for one that was never enabled.
restart_service() {
  launchctl enable "system/$1" >/dev/null 2>&1 || true
  launchctl kickstart -k "system/$1" >/dev/null 2>&1 && return 0
  launchctl bootstrap system "${DAEMON_DIR}/$1.plist" >/dev/null 2>&1
}

# dds-node colours its log; the codes sit between a name and its value,
# so nothing matches until they are gone.
strip_ansi() { sed $'s/\x1b\\[[0-9;]*m//g'; }

# sync_errors — the lines about a sync with errors in the log on stdin. A
# token that arrives twice, as news and by sync, is no error: it is there.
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

show_node_error() {
  local lines=""
  [[ -r "${NODE_LOG_ERR}" ]] && lines="$(tail -n 5 "${NODE_LOG_ERR}" | strip_ansi)"
  if [[ -n "${lines}" ]]; then
    say "The node did not start. Last lines of ${NODE_LOG_ERR}:" >&2
    print -r -- "${lines}" | sed 's/^/    /' >&2
  else
    say "The node did not start, and ${NODE_LOG_ERR} is empty. Check: sudo dds-status" >&2
  fi
}

# Every tool that needs a working node starts with this.
require_running_node() {
  if [[ ! -f "${NODE_DATA}/admission.cbor" ]]; then
    err "This Mac is not set up yet."
    say "  To start a new domain:       sudo dds-bootstrap-domain" >&2
    say "  To join an existing domain:  sudo dds-node provision <path to provision.dds>" >&2
    exit 1
  fi
  node_answers && return 0
  say "The DDS node on this Mac is not running."
  if ! ask_yes_no "Start it now?" y; then
    say "Start it later with: sudo launchctl kickstart -k system/com.dds.node"
    exit 1
  fi
  restart_service com.dds.node || true
  if ! wait_for_node 30; then
    show_node_error
    exit 1
  fi
}

# ---- The domain key --------------------------------------------------

# fido2 | passphrase | plain | missing. The key file is CBOR with text
# field names, so grep is enough.
domain_key_kind() {
  local key="${NODE_DATA}/domain_key.bin"
  if [[ ! -f "${key}" ]]; then print missing
  elif LC_ALL=C grep -a -q credential_id "${key}"; then print fido2
  elif LC_ALL=C grep -a -q nonce "${key}"; then print passphrase
  else print plain
  fi
}

# with_domain_key COMMAND... — run a dds-node command that opens the
# domain key: says when to touch, or asks for the passphrase (3 tries).
with_domain_key() {
  local try kind
  kind="$(domain_key_kind)"
  case "${kind}" in
    fido2)
      say "  Touch the security key that protects the domain key when it blinks."
      "$@"
      return
      ;;
    passphrase) ;;
    *) "$@"; return ;;
  esac
  if [[ -n "${DDS_DOMAIN_PASSPHRASE:-}" ]]; then
    "$@"
    return
  fi
  private_file
  local errors="${TMP_FILE}" rc
  for try in 1 2 3; do
    ask_secret "Domain passphrase: "
    if [[ -n "${REPLY}" ]]; then
      rc=0
      # Only this one command sees the passphrase.
      DDS_DOMAIN_PASSPHRASE="${REPLY}" "$@" 2>"${errors}" || rc=$?
      REPLY=""
      if [[ ${rc} -eq 0 ]] || ! grep -qiE 'passphrase|decrypt' "${errors}"; then
        cat "${errors}" >&2
        rm -f "${errors}"
        return "${rc}"
      fi
    fi
    say "Wrong domain passphrase." >&2
  done
  rm -f "${errors}"
  return 1
}

domain_key_words() {
  if [[ "$(domain_key_kind)" == fido2 ]]; then
    print "the security key that protects the domain key"
  else
    print "the passphrase of the domain key"
  fi
}

# node_toml NAME ID PUBKEY PQ_PUBKEY ORG_HASH [ADMIN_URN] — a node
# configuration on stdout.
#
# init-domain defaults to HYBRID (Ed25519 + ML-DSA-65), writing a
# pq_pubkey into domain.toml. It MUST be carried into the [domain] block:
# dds-node treats a missing [domain].pq_pubkey as a legacy Ed25519-only
# domain and silently skips ML-DSA verification of admission certs /
# revocations (a PQ downgrade) even on a hybrid domain. Empty on
# --legacy / FIDO2-v3 domains, where no line is emitted.
node_toml() {
  local pq_line="" roots="[]" admin_line=""
  [[ -z "$4" ]] || pq_line="pq_pubkey = \"$4\""
  if [[ -n "${6:-}" ]]; then
    roots="[\"$6\"]"
    admin_line="bootstrap_admin_urn = \"$6\""
  fi
  cat <<EOF
# DDS Node Configuration — generated by DDS
data_dir = "${NODE_DATA}"
org_hash = "$5"
trusted_roots = ${roots}
${admin_line}

[network]
listen_addr = "/ip4/0.0.0.0/tcp/4001"
bootstrap_peers = []
mdns_enabled = true
heartbeat_secs = 5
idle_timeout_secs = 60
# SC-2: peer-cred-authenticated UDS, not anonymous loopback TCP.
api_addr = "unix:${API_SOCK}"

# SC-2: refuse anonymous loopback-TCP fallback to admin endpoints; all
# macOS clients now talk over the UDS above and supply a real
# CallerIdentity. strict_device_binding is the M-8 step-2 partner.
[network.api_auth]
trust_loopback_tcp_admin = false
strict_device_binding = true

[domain]
name = "$1"
id = "$2"
pubkey = "$3"
${pq_line}
admission_path = "${NODE_DATA}/admission.cbor"
audit_log_enabled = false
EOF
}

# ---- The join file ---------------------------------------------------

first_admin() { toml_string "${DDS_TOML}" bootstrap_admin_urn; }

# **C-4 (55812b6 port)** — a join file from before the first admin seeds
# joining nodes with an empty trust anchor (trusted_roots = []) and no
# amount of gossip ever fixes that (admin_setup deliberately never emits
# a replicable dds:admin vouch). So it is made only once the node has
# persisted bootstrap_admin_urn into dds.toml (`create-provision-bundle
# --config` reads it back out), and an older one does not count.
bundle_is_current() {
  local admin="$(first_admin)"
  [[ -n "${admin}" && -s "${PROVISION_FILE}" ]] && LC_ALL=C grep -aqF -- "${admin}" "${PROVISION_FILE}"
}

# Does the join file say where this Mac is? One from 1.8.4 or older does not.
bundle_names_an_address() { LC_ALL=C grep -aq -- bootstrap_peers "${PROVISION_FILE}" 2>/dev/null; }

update_bundle() {
  local org fingerprint log
  if [[ -z "$(first_admin)" ]]; then
    err "The domain has no admin yet. Run first: sudo dds-enroll-admin"
    return 1
  fi
  # Machines that join with this file would follow the wrong first admin.
  if [[ -n "$(own_first_admin)" ]]; then
    say "An older version of DDS made the admin of this machine the first admin of the domain by" >&2
    say "mistake. Put that right first: sudo dds-user, and choose 8. Then do this again." >&2
    return 1
  fi
  org="$(env_get "${BOOTSTRAP_ENV}" ORG_HASH)"
  [[ -n "${org}" ]] || org="$(toml_string "${DDS_TOML}" org_hash)"
  say ""
  say "Making the join file for other machines. This needs $(domain_key_words)."
  private_file
  log="${TMP_FILE}"
  # What it prints names the unfinished file. show_join_steps says the same
  # with the right name.
  make_bundle() {
    "${NODE_BIN}" create-provision-bundle --dir "${NODE_DATA}" --org "${org}" \
      --out "${PROVISION_FILE}.new" --config "${DDS_TOML}" > "${log}"
  }
  if ! with_domain_key make_bundle || [[ ! -s "${PROVISION_FILE}.new" ]]; then
    rm -f "${PROVISION_FILE}.new"
    # Machines that join with a file without the admin trust nobody, so an
    # old one must not stay under the name people copy.
    if [[ -e "${PROVISION_FILE}" ]] && ! bundle_is_current; then
      mv -f "${PROVISION_FILE}" "${PROVISION_FILE}.outdated"
    fi
    return 1
  fi
  chmod 600 "${PROVISION_FILE}.new"
  mv -f "${PROVISION_FILE}.new" "${PROVISION_FILE}"
  fingerprint="$(sed -nE 's/^.*[Ff]ingerprint:[[:space:]]*([0-9A-Fa-f:]+).*$/\1/p' "${log}" | tail -n 1)"
  env_set "${BOOTSTRAP_ENV}" BUNDLE_FINGERPRINT "${fingerprint}"
}

show_join_steps() {
  local fingerprint="$(env_get "${BOOTSTRAP_ENV}" BUNDLE_FINGERPRINT)"
  say ""
  say "To add another Mac:"
  say "  1. Install DDS on it, and copy this file to it (for example on a USB stick):"
  say "       ${PROVISION_FILE}"
  say "  2. On that Mac run:"
  say "       sudo dds-node provision <path to provision.dds>"
  say "     You need $(domain_key_words) there."
  if bundle_names_an_address; then
    say "     It then connects to this Mac, so TCP port 4001 has to be open here."
  fi
  if [[ -n "${fingerprint}" ]]; then
    say "  3. It shows a fingerprint. Continue only if it is exactly this one:"
    say "       ${fingerprint}"
  fi
  say "Delete the copies of the file when you are done: it contains the locked domain key."
}

# The addresses this machine is told to connect to, for example by the join file.
configured_peers() {
  sed -n 's/^bootstrap_peers[[:space:]]*=[[:space:]]*\[\(..*\)\][[:space:]]*$/\1/p' "${DDS_TOML}" 2>/dev/null | tr -d '"'
}

# How to connect a machine that does not find the others. The same as in the
# Linux dds-common.sh.
say_how_to_connect() {
  local peers
  peers="$(configured_peers)"
  if [[ -n "${peers}" ]]; then
    say "  1. This machine connects to ${peers}"
    say "     (bootstrap_peers in ${DDS_TOML}). On that machine DDS must run, and the TCP"
    say "     port in the address (normally 4001) must be open in its firewall."
    say "  2. If its address has changed, change it in that line and restart DDS:  sudo launchctl kickstart -k system/com.dds.node"
    return 0
  fi
  say "  1. In ${DDS_TOML} change the line  bootstrap_peers = []  to"
  say "       bootstrap_peers = [\"/ip4/192.0.2.10/tcp/4001/p2p/12D3KooW...\"]"
  say "     with the address and the peer ID of a machine of the domain that is running"
  say "     (sudo dds-status there shows its peer ID). There TCP port 4001 must be open."
  say "  2. Restart DDS:  sudo launchctl kickstart -k system/com.dds.node"
}

# After a join: does this Mac reach another machine? Up to 20 seconds.
check_connection() {
  local i connected=""
  printf 'Looking for the other machines'
  for (( i = 0; i < 20; i++ )); do
    connected="$(api "http://localhost/v1/status" 2>/dev/null | json_field connected_peers)" || connected=""
    if [[ "${connected}" == [1-9]* ]]; then
      say " connected."
      return 0
    fi
    printf '.'
    sleep 1
  done
  say " none is connected yet."
  say "Until another machine is connected, this one does not know the people and policies. The"
  say "first machine has to be on. If both are in the same network, it can take a minute; check"
  say "with: sudo dds-status. If it stays like that, check where THIS new machine looks for"
  say "the first one:"
  say_how_to_connect
}

# ---- People ----------------------------------------------------------

typeset -ga PEOPLE_URN PEOPLE_NAME PEOPLE_STATE PEOPLE_KIND
PEOPLE_LEFT_OUT=0

# say_left_out NUMBER — so many entries of a list are not shown.
say_left_out() {
  local what="$1 entries are"
  (( $1 > 0 )) || return 0
  (( $1 > 1 )) || what="1 entry is"
  say "NOTE: ${what} not shown, because the ID contains characters that DDS does not use."
  say "Somebody may have made it to look like another entry. Find out which machine sent it."
}

# The same words on the machine of a new admin and where it is promoted.
say_full_id() {
  say "  Full admin ID (compare every character on both machines):"
  say "    $1"
}

# say_what_opens URN — what an approval opens, and what it does not open. The
# same as in the Linux dds-common.sh. No package has a login with a security
# key for macOS or Linux yet.
say_what_opens() {
  local account="${${1#urn:vouchsafe:}%.*}"
  [[ "${account}" =~ '^[a-z_][a-z0-9_.-]*$' ]] || account="<account>"
  say "It opens the Windows logon and programs that ask DDS. The security key does NOT open the"
  say "login of a Linux or macOS computer. There the person needs an account (sudo dds-account)"
  say "and a password. An administrator sets it on that computer:"
  say "  Linux:  sudo passwd ${account}"
  say "  macOS:  sudo sysadminctl -resetPasswordFor ${account} -newPassword -"
}

# Everyone the domain knows. PEOPLE_NAME is "Jane Smith (jsmith)", for an
# admin only the name, for example "anna (DDS Administrator)";
# PEOPLE_STATE is Admin, Approved, Waiting for approval or Removed;
# PEOPLE_KIND is "admin-id" for an identity made by admin setup (all DDS
# tools create those under the label "admin", with a name that ends with
# "DDS Administrator"), else "person". PEOPLE_LEFT_OUT counts the entries
# with an ID that cannot be shown.
load_people() {
  local json rows urn name state kind
  PEOPLE_URN=() PEOPLE_NAME=() PEOPLE_STATE=() PEOPLE_KIND=() PEOPLE_LEFT_OUT=0
  json="$("${DDS_CLI}" --node-url "${NODE_URL}" cp enrolled-users --all --json)" || return 1
  rows="$(print -r -- "${json}" | js '
    const all = list(JSON.parse(input), "users").filter(u => u && u.subject_urn);
    const people = all.filter(u => goodId(u.subject_urn)).map(u => {
      const label = u.subject_urn.replace(/^urn:vouchsafe:/, "").replace(/\.[^.]*$/, "");
      const name = clean(u.display_name) || label;
      const admin = label === "admin" || /DDS Administrator\)?$/.test(name);
      return {
        urn: u.subject_urn, kind: admin ? "admin-id" : "person",
        // Every admin has the label "admin", so it says nothing.
        name: admin || name === label ? name : name + " (" + label + ")",
        state: u.is_admin ? "Admin" : u.revoked ? "Removed" : u.vouched ? "Approved" : "Waiting for approval",
      };
    });
    const seen = {};
    people.forEach(p => { seen[p.name] = (seen[p.name] || 0) + 1; });
    // Two entries can look the same (second key, all admins): add the end of the ID.
    people.forEach(p => { if (seen[p.name] > 1) p.name += " …" + p.urn.slice(-6); });
    people.sort((a, b) => a.name.localeCompare(b.name));
    return [row("#left", all.length - people.length)]
      .concat(people.map(p => row(p.urn, p.name, p.state, p.kind))).join("\n");')" || return 1
  while IFS=$'\x1f' read -r urn name state kind; do
    if [[ "${urn}" == "#left" ]]; then PEOPLE_LEFT_OUT="${name}"; continue; fi
    [[ -n "${urn}" ]] || continue
    PEOPLE_URN+=("${urn}") PEOPLE_NAME+=("${name}") PEOPLE_STATE+=("${state}") PEOPLE_KIND+=("${kind}")
  done <<< "${rows}"
}

# Position of a URN in the loaded list, 0 when unknown.
person_index() { print -r -- $(( ${PEOPLE_URN[(Ie)$1]} )); }

# ---- Admins saved on this Mac ----------------------------------------

typeset -ga ADMIN_LABELS ADMIN_URNS

load_saved_admins() {
  local json rows label urn
  ADMIN_LABELS=() ADMIN_URNS=()
  json="$("${FIDO2_CLI}" list-admins --json)" || return 1
  rows="$(print -r -- "${json}" | js 'return list(JSON.parse(input), "admins").map(a => row(a.label, a.urn)).join("\n");')" || return 1
  while IFS=$'\x1f' read -r label urn; do
    [[ -n "${label}" ]] || continue
    ADMIN_LABELS+=("${label}") ADMIN_URNS+=("${urn}")
  done <<< "${rows}"
}

# Does this Mac hold the on-disk signing key for URN $1? Approving means
# signing with it, and the node seals it to this machine. The file is
# named SHA256(urn), so hash and test.
holds_admin_key_for() {
  local hash
  [[ -n "$1" ]] || return 1
  hash="$(printf '%s' "$1" | shasum -a 256 | awk '{print $1}')"
  [[ -f "${NODE_DATA}/admin_keys/${hash}.key" ]]
}

# The admin that "Make THIS machine able to approve things" finished here.
APPROVER_ENV="${DDS_ROOT}/approver.env"

# Up to version 1.8.4 that menu item left the new admin in the place of the
# domain's first admin. A node never stops to follow its first admin, so
# such a Mac follows it also after the others demoted it. Prints that
# admin, nothing when all is well. The Mac that started the domain (its name
# is in bootstrap.env) has its first admin's key too, and there it is right.
own_first_admin() {
  local first="$(first_admin)"
  [[ -n "${first}" && -z "$(env_get "${BOOTSTRAP_ENV}" DOMAIN_NAME)" \
    && "${first}" != "$(env_get "${BOOTSTRAP_ENV}" ADMIN_URN)" ]] || return 0
  holds_admin_key_for "${first}" || return 0
  # With the domain key, this can also be a first Mac without notes. On a Mac
  # that got the key from a backup, the real first admin is in the list.
  [[ ! -f "${NODE_DATA}/domain_key.bin" || -n "$(real_first_admin "${first}")" ]] || return 0
  print -r -- "${first}"
}

# real_first_admin OWN — the domain's first admin when OWN took its place:
# the only other admin that nobody approved. Nothing when that is not clear.
real_first_admin() {
  api "http://localhost/v1/admin/roots" 2>/dev/null | js '
    const others = list(JSON.parse(input), "roots").filter(r => r.urn !== args[0] && !r.has_active_admin_vouch);
    return others.length === 1 ? clean(others[0].urn) : "";' "$1" || true
}

# admin_standing URN — what this Mac knows about an admin:
#   ready      it can approve, and the whole domain accepts that
#   norights   approved, but it was never allowed to approve others
#   pending    made here, but no other admin approves it (not yet, or not
#              any more)
#   here       this Mac follows it, the others do not (see own_first_admin)
#   untrusted  this Mac does not trust it and has no key of it
#   unknown    the node did not answer
admin_standing() {
  local roots answer
  roots="$(api "http://localhost/v1/admin/roots" 2>/dev/null)" || { print unknown; return 0; }
  answer="$(print -r -- "${roots}" | js '
    const r = list(JSON.parse(input), "roots").find(r => r.urn === args[0]);
    if (!r) return "pending";
    if (r.is_bootstrap) return args[2] === args[0] && !r.has_active_admin_vouch ? "here" : "ready";
    return args[1] === args[0] ? "ready" : "norights";' "$1" "$(env_get "${APPROVER_ENV}" LOCAL_ADMIN)" "$(own_first_admin)")" || answer=unknown
  if [[ "${answer}" == pending ]] && ! holds_admin_key_for "$1"; then answer=untrusted; fi
  print -r -- "${answer}"
}

# choose_admin — who is approving? Sets ADMIN_ARGS for dds-fido2. Fails
# with an explanation when this Mac cannot approve at all.
typeset -ga ADMIN_ARGS
choose_admin() {
  local i standing
  local -a labels usable
  ADMIN_ARGS=()
  if ! load_saved_admins; then
    err "Could not read the admins saved on this Mac."
    return 1
  fi
  if (( ${#ADMIN_LABELS} == 0 )); then
    say "No admin is saved on this Mac, so nothing can be approved here."
    say "Do this on a Mac where an admin is set up, or first choose"
    say "'Make THIS machine able to approve things' in: sudo dds-user"
    return 1
  fi
  if (( ${#ADMIN_LABELS} == 1 )); then
    confirm_reach 1
    return
  fi
  for (( i = 1; i <= ${#ADMIN_LABELS}; i++ )); do
    standing="$(admin_standing "${ADMIN_URNS[$i]}")"
    case "${standing}" in
      ready)   labels+=("${ADMIN_LABELS[$i]}"); usable+=("$i") ;;
      pending) labels+=("${ADMIN_LABELS[$i]} — cannot approve, no other admin approves it") ;;
      here)    labels+=("${ADMIN_LABELS[$i]} — only this Mac follows it") ;;
      norights) labels+=("${ADMIN_LABELS[$i]} — may not approve yet") ;;
      *)       labels+=("${ADMIN_LABELS[$i]} — not trusted by this Mac") ;;
    esac
  done
  if (( ${#usable} == 1 )); then
    ADMIN_ARGS=(--label "${ADMIN_LABELS[${usable[1]}]}")
    say "Approving as ${ADMIN_LABELS[${usable[1]}]}."
    return 0
  fi
  say ""
  say "Which admin are you?"
  PICK_MANUAL=0 pick "Admin number" "${labels[@]}" || return 1
  ADMIN_ARGS=(--label "${ADMIN_LABELS[${PICKED}]}")
  confirm_reach "${PICKED}"
}

# confirm_reach NUMBER — says before any touch when nothing signed by this
# admin would count. Sets ADMIN_REACH to "here" when only this Mac follows
# the admin, else to "all".
confirm_reach() {
  local name="${ADMIN_LABELS[$1]}" menu="'Make THIS machine able to approve things' in: sudo dds-user"
  ADMIN_REACH=all
  case "$(admin_standing "${ADMIN_URNS[$1]}")" in
    pending)
      say "The admin ${name} was made on this Mac, but no other admin approves it (not yet,"
      say "or not any more). So nothing can be approved with it. To see how to finish that,"
      say "choose ${menu}"
      return 1
      ;;
    untrusted)
      say "This Mac does not follow the admin ${name}, so nothing can be approved with it."
      say "Do this on a Mac where an admin is set up, or first choose"
      say "${menu}"
      return 1
      ;;
    norights)
      say "The admin ${name} may demote and offboard, but was never allowed to approve anybody."
      say "To allow it, choose ${menu}"
      ;;
    here)
      ADMIN_REACH=here
      say "Only this Mac still follows the admin ${name}. All other machines ignore what is"
      say "approved now. To put that right, choose"
      say "${menu}"
      ask_yes_no "Continue for this Mac only?" n
      ;;
  esac
}
