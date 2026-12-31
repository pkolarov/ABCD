# Helpers for the operator script tests. Sourced by run.zsh, once per test
# in a process of its own.
#
# A test never runs the real scripts: it runs copies in which every system
# path points into a temporary folder, and in which every program that
# could change this Mac (launchctl, security, dds, ...) is a stub. The
# scripts themselves have no switch for testing, on purpose: they run as
# root.

PACKAGING="${WIZARDS:A:h:h}/packaging"
STUBBED=(python3 sleep chown logger clear hostname sw_vers pkgutil launchctl curl security)

# box — a fresh sandbox. No space in its name: /usr/local and /var have
# none either, and "Application Support" already brings one.
box() {
  BOX="$(mktemp -d "${TMPDIR:-/tmp}/dds-wiz.XXXXXX")"
  BOX="${BOX:A}"
  export DDS_TEST_BOX="${BOX}"
  ROOT="${BOX}/Application Support/DDS"
  NODE="${ROOT}/node-data"
  BIN="${BOX}/usr/local/bin"
  LIB="${BOX}/usr/local/lib/dds"
  mkdir -p "${NODE}" "${ROOT}/state" "${BIN}" "${BOX}/usr/local/sbin" "${LIB}" "${BOX}/stubs" "${BOX}/on" "${BOX}/http" \
    "${BOX}/loaded" "${BOX}/policies" "${BOX}/LaunchDaemons" "${BOX}/log/dds" "${BOX}/Volumes" "${BOX}/Users" "${BOX}/Keychains"
  : > "${BOX}/calls"
  : > "${BOX}/posts"
  : > "${BOX}/Keychains/System.keychain"

  local f name
  for f in "${PACKAGING}"/dds-*.sh; do
    name="${${f:t}%.sh}"
    if [[ "${name}" == dds-common ]]; then relocate "${f}" "${LIB}/dds-common.sh"
    else relocate "${f}" "${BIN}/${name}"; fi
  done
  for f in "${PACKAGING}"/helpers/*.sh; do relocate "${f}" "${BOX}/usr/local/sbin/${${f:t}%.sh}"; done
  for f in "${PACKAGING}"/scripts/*; do relocate "${f}" "${BOX}/${f:t}"; done
  # Links, not copies: macOS checks every new program file at its first
  # start, 0.15 s each and one after the other for all tests together.
  for name in dds dds-fido2 dds-node; do ln -s "${WIZARDS}/stub.zsh" "${BIN}/${name}"; done
  for name in "${STUBBED[@]}"; do ln -s "${WIZARDS}/stub.zsh" "${BOX}/stubs/${name}"; done
  PATH="${BOX}/stubs:/usr/bin:/bin:/usr/sbin:/sbin"
  export HOME="${BOX}/Users/me"
}
close_socket() { [[ -z "${SOCKET_PID:-}" ]] || kill "${SOCKET_PID}" 2>/dev/null; SOCKET_PID=""; }
remove_box() { close_socket; [[ -n "${BOX:-}" && -d "${BOX}" ]] && rm -rf "${BOX:?}"; }

relocate() {
  sed -e "s#/Library/Application Support/DDS#${BOX}/Application Support/DDS#g" \
      -e "s#/usr/local/#${BOX}/usr/local/#g" \
      -e "s#/Library/LaunchDaemons#${BOX}/LaunchDaemons#g" \
      -e "s#/Library/Keychains#${BOX}/Keychains#g" \
      -e "s#/var/log/#${BOX}/log/#g" \
      -e "s#/Volumes#${BOX}/Volumes#g" \
      -e "s#/Users/#${BOX}/Users/#g" \
      -e 's#\$EUID#${TEST_EUID:-0}#g' "$1" > "$2"
  chmod 755 "$2"
}

stub_tools() { local t; for t in "$@"; do ln -sf "${WIZARDS}/stub.zsh" "${BIN}/${t}"; done; }

# ---- Ready-made situations -------------------------------------------

FIRST=urn:vouchsafe:admin.first1
node_config() { # node_config ROOTS [BOOTSTRAP_ADMIN]
  print -r -- "data_dir = \"${NODE}\"
org_hash = \"acme\"
trusted_roots = [$1]
${2:+bootstrap_admin_urn = \"$2\"}

[domain]
name = \"acme.corp\"
id = \"dds-dom:TEST\"
pubkey = \"aabb\"
pq_pubkey = \"ccdd\"" > "${ROOT}/dds.toml"
}

node_running() {
  : > "${BOX}/loaded/com.dds.node"
  print '{"trust_graph_tokens":7,"store_tokens":9,"store_revoked":0,"trusted_roots":1,"connected_peers":2,"admitted_peers":2,"uptime_secs":3720}' > "${BOX}/http/v1_status"
  print '{"node_urn":"urn:vouchsafe:node.aaa","peer_id":"12D3KooWTestPeer","node_pubkey_b64":"UFVC"}' > "${BOX}/http/v1_node_info"
}

# A Mac that joined a domain: a member, but no domain key and no admin.
joined_mac() {
  node_running
  print cert > "${NODE}/admission.cbor"
  print 'name = "acme.corp"' > "${NODE}/domain.toml"
  node_config "\"${FIRST}\"" "${FIRST}"
  roots "${FIRST}:true"
}

# The Mac that started the domain, with its first admin.
first_mac() {
  joined_mac
  print 'credential_id' > "${NODE}/domain_key.bin"
  print -r -- "name = \"acme.corp\"
id = \"dds-dom:TEST\"
pubkey = \"aabb\"
pq_pubkey = \"ccdd\"" > "${NODE}/domain.toml"
  print "ORG_HASH=acme
ADMIN_URN=${FIRST}
ADMIN_LABEL=peter" > "${ROOT}/bootstrap.env"
  roots "${FIRST}:false"
  saved_admin peter "${FIRST}"
}

# roots URN:HAS_VOUCH... — what /v1/admin/roots says. The first URN is
# always the one in bootstrap_admin_urn.
roots() {
  local r items="" boot=true
  for r in "$@"; do
    items="${items:+${items},}{\"urn\":\"${r%:*}\",\"is_bootstrap\":${boot},\"display_name\":\"A\",\"has_active_admin_vouch\":${r##*:}}"
    boot=false
  done
  print -r -- "{\"roots\":[${items}]}" > "${BOX}/http/v1_admin_roots"
}

# saved_admin LABEL URN... — stored in dds-fido2 and with a signing key here.
saved_admin() {
  local items="" hash
  mkdir -p "${NODE}/admin_keys"
  while (( $# )); do
    items="${items:+${items},}{\"label\":\"$1\",\"credential_id\":\"c\",\"created_at\":1,\"urn\":\"$2\"}"
    hash="$(printf '%s' "$2" | shasum -a 256 | awk '{print $1}')"
    : > "${NODE}/admin_keys/${hash}.key"
    shift 2
  done
  print -r -- "[${items}]" > "${BOX}/admins.json"
}

# ready_admin URN — "Make THIS machine able to approve things" is finished here.
ready_admin() { print "LOCAL_ADMIN=$1" > "${ROOT}/approver.env"; }

# A joined Mac on which version 1.8.4 made the admin OLD: it took the place
# of the first admin of the domain. mac_of_184 HAS_VOUCH
OLD=urn:vouchsafe:admin.old184
mac_of_184() {
  joined_mac
  node_config "\"${OLD}\", \"${FIRST}\"" "${OLD}"
  saved_admin laptop "${OLD}"
  roots "${OLD}:$1" "${FIRST}:false"
}

people() { # people "label|Display|vouched|revoked|is_admin" ...
  local p items=""
  for p in "$@"; do
    local -a f=("${(@s:|:)p}")
    items="${items:+${items},}{\"subject_urn\":\"urn:vouchsafe:${f[1]}\",\"display_name\":\"${f[2]}\",\"credential_id\":\"c\",\"vouched\":${f[3]},\"revoked\":${f[4]},\"is_admin\":${f[5]}}"
  done
  print -r -- "{\"users\":[${items}]}" > "${BOX}/people.json"
}

on() { print -r -- "$2" > "${BOX}/on/$1"; }

# ---- Running a script -------------------------------------------------

# script FILE [ARGS] — runs it with the interpreter of its first line. Not
# started as a program, for the same reason as the links in box().
script() {
  local first
  read -r first < "$1"
  ${=first#\#!} "$@"
}

# tool NAME [ARGS] < <(answers ...) — sets OUT (stdout and stderr) and RC.
tool() {
  RC=0
  OUT="$(script "${BIN}/$1" "${@[2,-1]}" 2>&1)" || RC=$?
}
answers() { print -rl -- "$@"; }

# On a terminal, for Ctrl-C and long pastes.
tty_start() { zmodload zsh/zpty; zpty wizard "/bin/zsh ${(q)BIN}/$1"; TTY_OUT=""; }
tty_send() { zpty -w -n wizard "$1"; }
# How long a test waits for something that has to come. Only a test that
# fails waits this long, so it is enough for a Mac under heavy load. A
# program that a test interrupts (HANG) must not end by itself before that.
PATIENCE=120
HANG='/bin/sleep 300'
# tty_wait TEXT — until TEXT was printed.
tty_wait() {
  local chunk end=$(( SECONDS + PATIENCE ))
  while (( SECONDS < end )); do
    while zpty -r -t wizard chunk 2>/dev/null; do TTY_OUT+="${chunk}"; done
    [[ "${TTY_OUT}" == *"$1"* ]] && return 0
    /bin/sleep 0.1
  done
  fail "the terminal never showed: $1"
  return 1
}
# tty_end — until the script has ended.
tty_end() {
  local chunk end=$(( SECONDS + PATIENCE ))
  while (( SECONDS < end )); do
    while zpty -r -t wizard chunk 2>/dev/null; do TTY_OUT+="${chunk}"; done
    zpty -t wizard 2>/dev/null || return 0
    /bin/sleep 0.1
  done
  fail "the script on the terminal does not end"
  return 1
}

# ---- Checks ------------------------------------------------------------

fail() { FAILED=1; print -r -- "      $*"; }
rc_is() { [[ "${RC}" == "$1" ]] || fail "exit code is ${RC}, expected $1"; }
has() { [[ "${OUT}" == *"$1"* ]] || fail "missing in the output: $1"; }
hasnt() { [[ "${OUT}" != *"$1"* ]] || fail "should not be in the output: $1"; }
called() { grep -qE -- "$1" "${BOX}/calls" || fail "was never called: $1"; }
not_called() { ! grep -qE -- "$1" "${BOX}/calls" || fail "should not have been called: $(grep -E -- "$1" "${BOX}/calls" | head -n 1)"; }
file_has() { grep -qF -- "$2" "$1" 2>/dev/null || fail "missing in ${1:t}: $2"; }
file_hasnt() { ! grep -qF -- "$2" "$1" 2>/dev/null || fail "should not be in ${1:t}: $2"; }
exists() { [[ -e "$1" ]] || fail "does not exist: ${1:t}"; }
gone() { [[ ! -e "$1" ]] || fail "still exists: ${1:t}"; }
same() { [[ "$1" == "$2" ]] || fail "is '$1', expected '$2'"; }
# json FILE EXPRESSION EXPECTED — EXPRESSION sees the document as d.
json() {
  local got="$(/usr/bin/osascript -l JavaScript -e "function run(a) { const d = JSON.parse(a[0]); return JSON.stringify($2); }" -- "$(<"$1")" 2>&1)"
  [[ "${got}" == "$3" ]] || fail "$2 is ${got}, expected $3"
}
