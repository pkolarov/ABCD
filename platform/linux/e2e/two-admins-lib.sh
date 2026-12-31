# shellcheck shell=bash
# Two machines of one domain on this computer: the real dds-node and dds,
# the real operator commands, and a security key made of software
# (softkey-fido2.py). Sourced by two-admins-test.sh.
#
# Every system path of the scripts is rewritten into a temporary folder and
# the service manager is a stand-in that starts and stops the real node. So
# nothing here needs root or can reach an installed DDS. The nodes listen on
# 127.0.0.1 only, with mDNS off.

E2E="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLATFORM="$(cd "${E2E}/../.." && pwd)"
WORK="$(cd "$(mktemp -d "${TMPDIR:-/tmp}/dds2.XXXXXX")" && pwd -P)"
SYSTEM_PATH="${PATH}"
DOMAIN_PASSPHRASE="twelve letters"

cleanup() {
  local file
  for file in "${WORK}"/*/node.pid; do [[ -f "${file}" ]] && kill "$(cat "${file}")" 2>/dev/null; done
  if [[ -n "${KEEP:-}" ]]; then echo "Kept: ${WORK}"; else rm -rf "${WORK:?}"; fi
}
trap cleanup EXIT
# The path of a socket can have about 100 characters.
((${#WORK} < 72)) || { echo "The temporary folder has a too long path. Set TMPDIR to a shorter one." >&2; exit 2; }

free_port() { python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }

# machine NAME linux|macos: its folders, the scripts and the stand-ins.
machine() {
  local m="${WORK}/$1" bin="${WORK}/$1/usr/local/bin" file name
  mkdir -p "${m}/bin" "${m}/keys" "${m}/tmp"
  echo "$2" >"${m}/kind"
  free_port >"${m}/port"
  # Also a configuration that the operator commands write stays on 127.0.0.1.
  local only_here
  only_here="s#/ip4/0.0.0.0/tcp/4001#/ip4/127.0.0.1/tcp/$(cat "${m}/port")#;s#^mdns_enabled = true#mdns_enabled = false#"
  cat >"${m}/bin/service" <<'SH'
#!/bin/sh
# start | stop | up. The node of this machine, as a service would run it.
dir="$(cd "$(dirname "$0")/.." && pwd)"
stop() {
  [ -f "$dir/node.pid" ] || return 0
  kill "$(cat "$dir/node.pid")" 2>/dev/null
  while kill -0 "$(cat "$dir/node.pid")" 2>/dev/null; do sleep 0.1; done
  rm -f "$dir/node.pid"
}
case "$1" in
  up) [ -f "$dir/node.pid" ] && kill -0 "$(cat "$dir/node.pid")" 2>/dev/null ;;
  stop) stop ;;
  start)
    stop
    # A real service manager starts the node itself, so nothing of the
    # caller reaches it, also not that it ignores a signal.
    python3 -I -c 'import os, signal, sys
for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP): signal.signal(s, signal.SIG_DFL)
os.setsid()
os.execv(sys.argv[1], sys.argv[1:])' "$DDS_BIN/dds-node" run "$(cat "$dir/toml")" </dev/null >>"$dir/node.log" 2>&1 &
    echo $! >"$dir/node.pid" ;;
esac
SH
  if [[ "$2" == linux ]]; then
    cat >"${m}/bin/systemctl" <<'SH'
#!/bin/sh
here="$(dirname "$0")"
case "$1 $2" in
  "restart dds-node.service" | "start dds-node.service") exec "$here/service" start ;;
  "is-active dds-node.service") if "$here/service" up; then echo active; else echo inactive; exit 3; fi ;;
  "is-active "*) echo active ;;
esac
SH
    "${PLATFORM}/linux/packaging/install-files.sh" --root "${m}" --init systemd --node "${DDS_BIN}/dds-node" \
      --cli "${DDS_BIN}/dds" --fido2 "${E2E}/softkey-fido2.py" || exit 1
    echo "${m}/var/lib/dds" >"${m}/data"
    for file in "${m}"/usr/bin/dds-* "${m}/usr/share/dds/dds-common.sh"; do
      case "${file}" in */dds-node | */dds-fido2 | */dds-cli) continue ;; esac
      # shellcheck disable=SC2016
      sed -i.org -e "s#/var/lib/dds#${m}/var/lib/dds#g" -e "s#/usr/bin/dds#${m}/usr/bin/dds#g" -e "s#/usr/share/d#${m}/usr/share/d#g" \
        -e "s#/etc/dds#${m}/etc/dds#g" -e 's#\$EUID -eq 0#0 -eq 0#' -e "${only_here}" "${file}"
      rm "${file}.org"
    done
  else
    cat >"${m}/bin/launchctl" <<'SH'
#!/bin/sh
here="$(dirname "$0")"
case "$*" in
  *kickstart*com.dds.node | *bootstrap*com.dds.node*) exec "$here/service" start ;;
  *print*com.dds.node) "$here/service" up ;;
esac
SH
    mkdir -p "${m}/D S" "${m}/log" "${bin}" "${m}/usr/local/lib/dds"
    echo "${m}/D S" >"${m}/data"
    sed -e "s#/Library/Application Support/DDS#${m}/D S#g" -e "s#/usr/local/#${m}/usr/local/#g" \
      "${PLATFORM}/macos/packaging/appsettings.production.json" >"${m}/D S/appsettings.json"
    for name in dds-user dds-status dds-domain dds-bootstrap-domain dds-enroll-admin dds-common; do
      file="${PLATFORM}/macos/packaging/${name}.sh"
      [[ "${name}" == dds-common ]] && name="../lib/dds/dds-common.sh"
      # shellcheck disable=SC2016
      sed -e "s#/Library/Application Support/DDS#${m}/D S#g" -e "s#/usr/local/#${m}/usr/local/#g" -e "s#/var/log/#${m}/log/#g" \
        -e "s#/Library/LaunchDaemons#${m}#g" -e "s#launchctl #${m}/bin/launchctl #g" -e 's#\$EUID#0#g' -e "s#/Volumes#${m}#g" \
        -e "${only_here}" "${file}" >"${bin}/${name}"
      chmod 755 "${bin}/${name}"
    done
    ln -s "${DDS_BIN}/dds" "${DDS_BIN}/dds-node" "${bin}/"
    ln -s "${E2E}/softkey-fido2.py" "${bin}/dds-fido2"
  fi
  printf '#!/bin/sh\necho %s\n' "$1" >"${m}/bin/hostname"
  chmod 755 "${m}"/bin/*
  mkdir -p "$(node_data "$1")"
  chmod 700 "$(data "$1")" "$(node_data "$1")"
  echo "$(data "$1")/dds.toml" >"${m}/toml"
}
data() { cat "${WORK}/$1/data"; }
node_data() { if [[ "$(cat "${WORK}/$1/kind")" == linux ]]; then echo "$(data "$1")/node"; else echo "$(data "$1")/node-data"; fi; }

# on MACHINE COMMAND [ARG...]: runs it as if this were that machine. With a
# passphrase in the environment dds-node never asks the Keychain of a Mac, or
# the TPM, for one, whoever runs the test.
on() {
  local m="${WORK}/$1"
  shift
  env HOME="${m}" PATH="${m}/bin:${m}/usr/bin:${m}/usr/local/bin:${SYSTEM_PATH}" DDS_BIN="${DDS_BIN}" DDS_SOFTKEY="${m}/keys" TMPDIR="${m}/tmp" \
    DDS_NODE_PASSPHRASE="only for this test" \
    DDS_STORE="${m}/admins.json" DDS_NODE_URL="unix:$(cat "${m}/data")/dds.sock" DDS_KEY="${DDS_KEY:-key}" "$@"
}

# dds-node's own configuration for this machine, changed for a test.
local_only() { # MACHINE [ADDRESS-OF-THE-OTHER]
  local toml
  toml="$(data "$1")/dds.toml"
  sed -i.org -e "s#^listen_addr = .*#listen_addr = \"/ip4/127.0.0.1/tcp/$(cat "${WORK}/$1/port")\"#" -e 's#^mdns_enabled = .*#mdns_enabled = false#' \
    -e "s#^bootstrap_peers = .*#bootstrap_peers = [${2:+\"$2\"}]#" -e "s#^api_addr = .*#api_addr = \"unix:$(data "$1")/dds.sock\"#" "${toml}"
  rm "${toml}.org"
}

# first_machine NAME: starts a domain, with the admin "peter" on it.
first_machine() {
  local dir peer kem
  dir="$(node_data "$1")"
  DDS_DOMAIN_PASSPHRASE="${DOMAIN_PASSPHRASE}" on "$1" dds-node init-domain --name test.local --dir "${dir}" >"${WORK}/$1/init.log" 2>&1 || return 1
  on "$1" dds-node gen-node-key --data-dir "${dir}" >"${WORK}/$1/key.log" 2>/dev/null || return 1
  peer="$(awk '/peer_id:/ { print $2; exit }' "${WORK}/$1/key.log")"
  kem="$(awk '/kem_pubkey_hex:/ { print $2; exit }' "${WORK}/$1/key.log")"
  DDS_DOMAIN_PASSPHRASE="${DOMAIN_PASSPHRASE}" on "$1" dds-node admit --domain-key "${dir}/domain_key.bin" --domain "${dir}/domain.toml" --peer-id "${peer}" --kem-pubkey "${kem}" \
    --out "${dir}/admission.cbor" >/dev/null 2>&1 || return 1
  cat >"$(data "$1")/dds.toml" <<TOML
data_dir = "${dir}"
org_hash = "acme"
trusted_roots = []

[network]
listen_addr = ""
bootstrap_peers = []
mdns_enabled = true
heartbeat_secs = 5
idle_timeout_secs = 60
api_addr = ""

[network.api_auth]
trust_loopback_tcp_admin = false
strict_device_binding = true

$(printf '[domain]\n'; grep -E '^(name|id|pubkey|pq_pubkey) ' "${dir}/domain.toml")
admission_path = "${dir}/admission.cbor"
audit_log_enabled = false
TOML
  local_only "$1"
  printf 'DOMAIN_NAME=test.local\nORG_HASH=acme\n' >"$(data "$1")/bootstrap.env"
  : >"${dir}/.bootstrap"
  on "$1" service start
  wait_up "$1" || return 1
  on "$1" dds-fido2 admin-setup --label peter >/dev/null || return 1
  echo "ADMIN_URN=$(admin_of "$1")" >>"$(data "$1")/bootstrap.env"
  DDS_DOMAIN_PASSPHRASE="${DOMAIN_PASSPHRASE}" on "$1" dds-node create-provision-bundle --dir "${dir}" --org acme --config "$(data "$1")/dds.toml" --out "${WORK}/provision.dds" >/dev/null 2>&1
}

# joined_machine NAME OTHER [FILE]: joins with the file, as people do, and
# connects to the machine OTHER.
joined_machine() {
  local dir
  dir="$(node_data "$1")"
  DDS_DOMAIN_PASSPHRASE="${DOMAIN_PASSPHRASE}" on "$1" dds-node provision "${3:-${WORK}/provision.dds}" --data-dir "${dir}" --no-start --yes >"${WORK}/$1/join.log" 2>&1 || return 1
  if [[ -f "${dir}/dds.toml" ]]; then mv "${dir}/dds.toml" "$(data "$1")/dds.toml"; fi
  local other
  other="/ip4/127.0.0.1/tcp/$(cat "${WORK}/$2/port")/p2p/$(api "$2" /v1/status | read_json 'd["peer_id"]')"
  # The join file must have named the machine that made it, unasked.
  if ! grep -qF "bootstrap_peers = [\"${other}\"" "$(data "$1")/dds.toml"; then
    echo "the join file did not name ${other}" >>"${WORK}/$1/join.log"
    return 1
  fi
  local_only "$1" "${other}"
  on "$1" service start
  wait_up "$1"
}

wait_up() {
  local i
  for ((i = 0; i < 100; i++)); do
    api "$1" /v1/status >/dev/null && return 0
    sleep 0.1
  done
  return 1
}

api() { curl -sf --max-time 10 --unix-socket "$(data "$1")/dds.sock" "http://localhost$2"; }

# read_json 'EXPRESSION' [ARG...] on the JSON d from stdin; a is ARG...
read_json() { python3 -I -c 'import json, sys
d, a = json.load(sys.stdin), sys.argv[2:]
print(eval(sys.argv[1]))' "$@"; }

admin_of() { read_json 'd[-1]["urn"]' <"${WORK}/$1/admins.json"; }
trusts() { [[ "$(api "$1" /v1/admin/roots | read_json 'a[0] in [r["urn"] for r in d["roots"]]' "$2")" == True ]]; }
# promoted MACHINE URN: the machine holds another admin's approval of this one.
promoted() { [[ "$(api "$1" /v1/admin/roots | read_json 'any(r["urn"] == a[0] and r.get("has_active_admin_vouch") for r in d["roots"])' "$2")" == True ]]; }
# state MACHINE URN: approved | waiting | removed | unknown, as this machine sees it.
state() {
  api "$1" '/v1/enrolled-users?include_revoked=1' | read_json 'next(("approved" if u["vouched"] else "removed" if u["revoked"] else "waiting"
    for u in d["users"] if u["subject_urn"] == a[0]), "unknown")' "$2"
}

# within SECONDS COMMAND...: true as soon as COMMAND is.
within() {
  local i seconds="$1"
  shift
  for ((i = 0; i < seconds * 2; i++)); do
    "$@" && return 0
    sleep 0.5
  done
  return 1
}
