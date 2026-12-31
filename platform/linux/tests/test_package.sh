#!/usr/bin/env bash
# install-files.sh, build-deb.sh and the scripts inside the package.
. "$(dirname "$0")/lib.sh"

DEB="${PACKAGING}/debian/build-deb.sh"

# dpkg-deb that only copies the prepared tree.
fake_dpkg() {
  cat >"${SANDBOX}/fakes/dpkg-deb" <<DPKG
#!/bin/sh
cp -R "\$3" "${SANDBOX}/tmp/tree"
: >"\$4"
DPKG
  printf '#!/bin/sh\necho arm64\n' >"${SANDBOX}/fakes/dpkg"
  chmod +x "${SANDBOX}/fakes/dpkg-deb" "${SANDBOX}/fakes/dpkg"
  # The libraries each program is linked to, as readelf prints them.
  cat >"${SANDBOX}/fakes/readelf" <<'READELF'
#!/bin/sh
case "$2" in
  */usr/bin/dds-node | */usr/bin/dds-fido2) set -- libudev.so.1 libgcc_s.so.1 libc.so.6 ld-linux-aarch64.so.1 ;;
  */DdsPolicyAgent.Linux) set -- libdl.so.2 libpthread.so.0 libstdc++.so.6 libm.so.6 libc.so.6 ;;
  */libmscordbi.so) set -- libmscordaccore.so ;;
  */libcoreclrtraceptprovider.so) set -- liblttng-ust.so.0 ;;
  */libextra.so) set -- libodd.so.3 ;;
  *) exit 1 ;;
esac
for name in "$@"; do printf ' 0x0000000000000001 (NEEDED)             Shared library: [%s]\n' "${name}"; done
READELF
  chmod +x "${SANDBOX}/fakes/readelf"
  touch "${SANDBOX}/agent/libmscordbi.so" "${SANDBOX}/agent/libmscordaccore.so" "${SANDBOX}/agent/libcoreclrtraceptprovider.so"
  ln -sf "$(command -v du)" "$(command -v touch)" "${SANDBOX}/fakes/"
  printf '#!/bin/sh\necho "dds-node 1 (security keys: %s)"\n# GLIBC_2.9 GLIBC_2.39 GLIBC_2.4\n' "$1" >"${SANDBOX}/tmp/node"
  printf '#!/bin/sh\n' >"${SANDBOX}/tmp/dds"
  chmod +x "${SANDBOX}/tmp/node" "${SANDBOX}/tmp/dds"
}
deb() {
  OUT="$(in_sandbox bash "${DEB}" --version 9.9.9 --node "${SANDBOX}/tmp/node" --cli "${SANDBOX}/tmp/dds" \
    --agent-dir "${SANDBOX}/agent" --out "${SANDBOX}/tmp/out" "$@" 2>&1)"
  RC=$?
}

package() {
  fake_dpkg yes
  deb --fido2 "${SANDBOX}/tmp/dds"
  exits 0
  local tree="${SANDBOX}/tmp/tree" file
  exists "${SANDBOX}/tmp/out/dds-linux_9.9.9_arm64.deb"
  # Every program a script or service names has to be in the package.
  for file in $(grep -rhoE '/(usr/(local/)?s?bin|usr/share/dds|usr/local/lib/dds)/[A-Za-z0-9_./-]+' \
    "${tree}/usr/bin" "${tree}/usr/local/sbin" "${tree}/usr/share/dds" "${tree}/lib/systemd" | grep dds | sed 's/[.]$//' | sort -u); do
    exists "${tree}${file}"
  done
  is "old name of the dds command" "$(readlink "${tree}/usr/bin/dds-cli")" dds
  grep -q '^ExecStart=/usr/bin/dds-node run' "${tree}/lib/systemd/system/dds-node.service" || bad "wrong ExecStart of dds-node"
  grep -q '^ExecStart=/usr/local/lib/dds/DdsPolicyAgent.Linux/DdsPolicyAgent.Linux$' "${tree}/lib/systemd/system/dds-policy-agent.service" \
    || bad "wrong ExecStart of the policy agent"
  is "dependencies" "$(sed -n 's/^Depends: //p' "${tree}/DEBIAN/control")" \
    "systemd, ca-certificates, curl, python3, libc6 (>= 2.39), libgcc-s1, libstdc++6, libudev1"
  # The policy agent works without ICU (InvariantGlobalization).
  grep -qi 'icu' "${tree}/DEBIAN/control" && bad "the package asks for ICU, which nothing needs"
  grep -q '@VERSION@' "${tree}/DEBIAN/postinst" && bad "the version is missing in postinst"
  exists "${tree}/usr/share/dds/policy-agent.json"
  exists "${tree}/usr/share/doc/dds-linux/examples/policy-agent.json"
  exists "${tree}/usr/share/doc/dds-linux/examples/account-create.json"
}
check "the .deb has everything the commands name" package

# An example that reaches no machine looks like a mistake of the person who
# tries it. Every machine that joins gets this tag from dds-node provision.
examples_match() {
  local system repo="${PACKAGING}/../../.."
  for system in linux macos; do
    is "tag in the example for ${system}" \
      "$("${PYTHON}" -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["scope"]["device_tags"])' "${repo}/platform/${system}/packaging/examples/account-create.json")" \
      "['auto-provisioned']"
  done
  grep -q '\["auto-provisioned".to_string()\]' "${repo}/dds-node/src/provision.rs" || bad "a machine that joins gets another tag now"
}
check "the example policies reach a machine that joined" examples_match

package_refused() {
  fake_dpkg yes
  deb
  exits 2
  says "--fido2 is missing"
  deb --fido2 /nowhere/dds-fido2
  exits 1
  says "/nowhere/dds-fido2 does not exist"
  fake_dpkg no
  deb --fido2 "${SANDBOX}/tmp/dds"
  exits 1
  says "has no security-key support. Build it with --features dds-node/fido2."
  gone "${SANDBOX}/tmp/tree"
}
check "a .deb without security-key support is refused" package_refused

library_missing() {
  fake_dpkg yes
  : >"${SANDBOX}/agent/libextra.so"
  deb --fido2 "${SANDBOX}/tmp/dds"
  rm "${SANDBOX}/agent/libextra.so"
  exits 1
  says "/usr/local/lib/dds/DdsPolicyAgent.Linux/libextra.so needs libodd.so.3, but its package is not in Depends."
  gone "${SANDBOX}/tmp/tree"
}
check "a .deb that needs a library outside Depends is refused" library_missing

# Run the package's own scripts, with their paths turned to the sandbox.
maintainer() { # SCRIPT ARG...
  local script="$1"
  shift
  sed "s#/etc/dds#${SANDBOX}/etc/dds#g; s#/usr/share/d#${SANDBOX}/usr/share/d#g; s#/var/l#${SANDBOX}/var/l#g; s#-o root -g root##" \
    "${SANDBOX}/tmp/tree/DEBIAN/${script}" >"${SANDBOX}/tmp/${script}"
  OUT="$(in_sandbox sh "${SANDBOX}/tmp/${script}" "$@" 2>&1)"
  RC=$?
}
first_install() {
  fake_dpkg yes
  deb --fido2 "${SANDBOX}/tmp/dds"
  maintainer postinst configure
  exits 0
  says "sudo dds-bootstrap-domain"
  says "sudo dds-node provision /path/to/provision.dds"
  says "sudo dds-status"
  never_says "placeholder"
  never_called "try-restart"
}
check "the first install names the next command" first_install

upgrade() {
  fake_dpkg yes
  deb --fido2 "${SANDBOX}/tmp/dds"
  first_machine
  maintainer postinst configure 1.8.4
  exits 0
  called "systemctl try-restart dds-node.service"
  never_called "try-restart dds-policy-agent"
  says "DDS updated to 9.9.9 and restarted."
  never_says "dds-bootstrap-domain"
  never_says "AuditOnly"
}
check "an upgrade restarts what runs and says so" upgrade

upgrade_audit_only() {
  fake_dpkg yes
  deb --fido2 "${SANDBOX}/tmp/dds"
  first_machine
  agent_config true
  cp "${SANDBOX}/etc/dds/policy-agent.json" "${SANDBOX}/before"
  maintainer postinst configure 1.8.4
  exits 0
  says "IMPORTANT: DDS changes NOTHING on this machine"
  says 'write "AuditOnly": false in that file'
  says "sudo systemctl restart dds-policy-agent"
  cmp -s "${SANDBOX}/before" "${SANDBOX}/etc/dds/policy-agent.json" || bad "the settings were changed"
}
check "an upgrade says when the machine only watches, and changes no setting" upgrade_audit_only

# apt remove, then apt install: dpkg passes the old version again.
installed_again() {
  fake_dpkg yes
  deb --fido2 "${SANDBOX}/tmp/dds"
  first_machine
  state 's["services"] = {"dds-node": "inactive", "dds-policy-agent": "failed"}; s["enabled"] = ["dds-node", "dds-policy-agent"]'
  maintainer postinst configure 9.9.9
  exits 0
  is "services" "$(look 'sorted(s["services"].items())')" "[('dds-node', 'active'), ('dds-policy-agent', 'active')]"
  says "and restarted."
  # What the owner does not start at boot stays off.
  state 's["services"] = {}; s["enabled"] = []'
  maintainer postinst configure 9.9.9
  is "services" "$(look 's["services"]')" "{}"
  never_says "restarted"
}
check "removed and installed again: DDS runs again" installed_again

purge_keeps_identity() {
  fake_dpkg yes
  deb --fido2 "${SANDBOX}/tmp/dds"
  first_machine
  maintainer postrm purge
  exits 0
  exists "${NODE}/domain_key.bin"
}
check "removing the package keeps the identity" purge_keeps_identity

upgrade_openrc() {
  mkdir -p "${SANDBOX}/tmp/r/etc/conf.d"
  printf 'DDS_NODE_COMMAND="/usr/local/bin/dds-node"\nDDS_NODE_ARGS="run /my.toml"\n' >"${SANDBOX}/tmp/r/etc/conf.d/dds-node"
  "${PACKAGING}/install-files.sh" --root "${SANDBOX}/tmp/r" --init openrc --node "${SANDBOX}/usr/bin/dds-node" \
    --cli "${SANDBOX}/usr/bin/dds" --fido2 "${SANDBOX}/usr/bin/dds-fido2" --agent-dir "${SANDBOX}/agent"
  is "settings" "$(cat "${SANDBOX}/tmp/r/etc/conf.d/dds-node")" "$(printf 'DDS_NODE_COMMAND="/usr/bin/dds-node"\nDDS_NODE_ARGS="run /my.toml"')"
  exists "${SANDBOX}/tmp/r/etc/init.d/dds-policy-agent"
}
check "OpenRC: an upgrade keeps settings but runs the new program" upgrade_openrc openrc

# What OpenRC reads from the service files. There is no OpenRC here, so the
# files are read by a shell, with stand-ins for what OpenRC brings.
openrc_services() {
  local cfg="${SANDBOX}/tmp/agent.json" name
  service() { # NAME COMMAND: the values of the file, then COMMAND
    OUT="$(DDS_POLICY_AGENT_CONFIG="${cfg}" sh -c 'checkpath() { :; }; eerror() { echo "error: $*"; }; . "$1"; eval "$2"' \
      sh "${PACKAGING}/openrc/$1" "$2" 2>&1)"
    RC=$?
  }
  for name in dds-node dds-policy-agent; do
    # With command_background nobody starts the program again.
    # shellcheck disable=SC2016
    service "${name}" 'echo "${supervisor} ${command_background:-no} ${start_stop_daemon_args:-none} ${respawn_delay}"
      [ "${respawn_max}" -gt 0 ] && [ $((respawn_max * (respawn_delay + 2))) -le "${respawn_period}" ] && echo "gives up"'
    is "supervision of ${name}" "${OUT}" "$(printf 'supervise-daemon no none 5\ngives up')"
  done
  service dds-policy-agent start_pre
  exits 1
  says "is not set up on this machine yet"
  cp "${PACKAGING}/config/policy-agent.json" "${cfg}"
  service dds-policy-agent start_pre
  exits 1
  says "sudo dds-status"
  sed 's/__[A-Z0-9_]*__/x/' "${PACKAGING}/config/policy-agent.json" >"${cfg}"
  service dds-policy-agent start_pre
  exits 0
  is "message" "${OUT}" ""
}
check "OpenRC starts a program again that ended, but not for ever" openrc_services openrc

# Unpack the release tarball and type what its README says.
tarball() {
  fake_dpkg yes
  OUT="$("${PACKAGING}/build-tarball.sh" --version 9.9.9 --arch x86_64 --node "${SANDBOX}/tmp/node" --cli "${SANDBOX}/tmp/dds" \
    --fido2 "${SANDBOX}/tmp/dds" --agent-dir "${SANDBOX}/agent" --out "${SANDBOX}/tmp/out" 2>&1)"
  RC=$?
  exits 0
  local dir="${SANDBOX}/tmp/dds-platform-linux-x86_64-9.9.9" root="${SANDBOX}/tmp/r"
  tar -xzf "${SANDBOX}/tmp/out/dds-platform-linux-x86_64-9.9.9.tar.gz" -C "${SANDBOX}/tmp"
  is "version" "$(cat "${dir}/VERSION")" 9.9.9
  grep -q 'glibc 2.39$' "${dir}/README" || bad "the README does not name the C library"
  sed -n '/sudo .*install-files/,/agent-dir/p' "${dir}/README" | sed "s/sudo//; \$s#\$# --init systemd --root ${root}#" >"${SANDBOX}/tmp/typed"
  (cd "${dir}" && sh "${SANDBOX}/tmp/typed") || bad "the install command of the README fails"
  for file in usr/bin/dds-node usr/bin/dds usr/bin/dds-fido2 usr/bin/dds-user usr/share/dds/dds-helper.py \
    usr/share/dds/policy-agent.json lib/systemd/system/dds-node.service lib/systemd/system/dds-policy-agent.service \
    usr/local/lib/dds/DdsPolicyAgent.Linux/DdsPolicyAgent.Linux usr/local/sbin/dds-purge-node-identity; do
    exists "${root}/${file}"
  done
  OUT="$("${PACKAGING}/build-tarball.sh" --version 9.9.9 2>&1)"
  RC=$?
  exits 2
  says "--arch is missing"
}
check "the release tarball installs with the command in its README" tarball

half_install() {
  OUT="$("${PACKAGING}/install-files.sh" --root "${SANDBOX}/tmp/r" --init systemd --node "${SANDBOX}/usr/bin/dds-node" --cli /nowhere --fido2 /nowhere 2>&1)"
  RC=$?
  exits 1
  says "Nothing was installed."
  gone "${SANDBOX}/tmp/r"
}
check "install-files.sh checks everything first" half_install

no_old_names() {
  OUT="$(grep -rnE '/run/dds/api\.sock|target/release/dds-cli|/usr/local/bin/dds' "${PACKAGING}" "${TESTS}/../e2e" "${TESTS}/../README.md" \
    | grep -v -e 'install-files.sh:.*DDS_NODE_COMMAND')"
  is "places with outdated paths" "${OUT}" ""
}
check "no outdated paths in the packaging and its guides" no_old_names

# The commands of both SEALED-PASSPHRASE.md files, really run with stand-ins:
# the passphrase reaches dds-node, but no list of processes and no sudo log.
# When sealing or opening fails, the node's keys are not touched.
sealed_docs() {
  local doc block n=0 b="${SANDBOX}/tmp/b" dir="${SANDBOX}/tmp/n o" name
  mkdir -p "${b}" "${dir}"
  touch "${dir}/seal.pub" "${dir}/seal.priv"
  printf '#!/bin/sh\nprintf "%%s\\n" "sudo $*" >>"%s/args"\nexec "$@"\n' "${b}" >"${b}/sudo"
  printf '#!/bin/sh\necho "dds-node $*" >>"%s/args"\necho "${DDS_NODE_PASSPHRASE_OLD-none} ${DDS_NODE_PASSPHRASE-none}" >"%s/env"\n' "${b}" "${b}" >"${b}/dds-node"
  for name in dds-tpm-seal dds-keychain-seal dds-tpm-unseal; do
    printf '#!/bin/sh\necho "%s $*" >>"%s/args"\n[ ! -e "%s/broken" ] || exit 1\necho secret-%s\n' "${name}" "${b}" "${b}" "${name##*-}" >"${b}/${name}"
  done
  chmod +x "${b}"/*
  for doc in "${PACKAGING}/SEALED-PASSPHRASE.md" "${PACKAGING}/../../macos/packaging/SEALED-PASSPHRASE.md"; do
    grep -nE 'sudo (-E|env [A-Z_]*PASSPHRASE)|export [A-Z_]*=<' "${doc}" && bad "a passphrase on a command line in ${doc}"
    while IFS= read -r -d '' block; do
      n=$((n + 1))
      block="$(printf '%s' "${block}" | sed -E -e "s#/usr/(local/)?s?bin/#${b}/#g" -e "s#/Library/Application Support/DDS/node-data#${dir}#g" -e "s#cd /var/lib/dds/node#cd \"${dir}\"#g")"
      rm -f "${b}/args" "${b}/env" "${b}/broken"
      echo "typed one" | PATH="${b}:${PATH}" bash -c "${block}" >/dev/null 2>&1 || bad "this command fails: ${block}"
      grep -q ' secret-seal$' "${b}/env" || bad "dds-node did not get the new passphrase: ${block}"
      case "${block}" in
        *"Old passphrase"*) grep -q '^typed one ' "${b}/env" || bad "the typed passphrase is lost" ;;
        *PASSPHRASE_OLD*) grep -q '^secret-unseal ' "${b}/env" || bad "the old passphrase is lost" ;;
      esac
      grep -E 'secret|typed' "${b}/args" && bad "the passphrase is on a command line: ${block}"
      rm -f "${b}/env"
      touch "${b}/broken"
      echo "typed one" | PATH="${b}:${PATH}" bash -c "${block}" >/dev/null 2>&1
      [[ ! -e "${b}/env" ]] || bad "dds-node runs although nothing was sealed: ${block}"
    done < <(python3 -c 'import re, sys
for block in re.findall(r"^sudo (?:ba)?sh -c \x27.*?\x27$", open(sys.argv[1]).read(), re.M | re.S):
    sys.stdout.write(block + "\0")' "${doc}")
  done
  is "number of commands" "${n}" 6
}
check "SEALED-PASSPHRASE.md: the commands work and never show the passphrase" sealed_docs

finish
