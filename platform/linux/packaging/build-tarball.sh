#!/usr/bin/env bash
# Pack the DDS Linux release tarball: programs, policy agent, commands,
# service files and the installer. For systems without the .deb.
#
#   build-tarball.sh --version 1.8.5 --arch x86_64 --node FILE --cli FILE \
#     --fido2 FILE --agent-dir DIR --out DIR
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
version="" arch="" node="" cli="" fido2="" agent_dir="" out=""
while [[ $# -gt 0 ]]; do
  [[ $# -ge 2 ]] || { echo "Error: '$1' is unknown or needs a value." >&2; exit 2; }
  case "$1" in
    --version) version="$2" ;;
    --arch) arch="$2" ;;
    --node) node="$2" ;;
    --cli) cli="$2" ;;
    --fido2) fido2="$2" ;;
    --agent-dir) agent_dir="$2" ;;
    --out) out="$2" ;;
    *) echo "Error: unknown option '$1'." >&2; exit 2 ;;
  esac
  shift 2
done
for pair in "--version:${version}" "--arch:${arch}" "--node:${node}" "--cli:${cli}" \
  "--fido2:${fido2}" "--agent-dir:${agent_dir}" "--out:${out}"; do
  [[ -n "${pair#*:}" ]] || { echo "Error: ${pair%%:*} is missing." >&2; exit 2; }
done

name="dds-platform-linux-${arch}-${version}"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
stage="${work}/${name}"

mkdir -p "${stage}/bin" "${out}"
install -m 0755 "${node}" "${stage}/bin/dds-node"
install -m 0755 "${cli}" "${stage}/bin/dds"
install -m 0755 "${fido2}" "${stage}/bin/dds-fido2"
cp -R "${agent_dir}" "${stage}/DdsPolicyAgent.Linux"
# install-files.sh takes these from the folder it is in.
for part in install-files.sh scripts config examples openrc systemd; do
  cp -R "${here}/${part}" "${stage}/${part}"
done
find "${stage}" -name __pycache__ -prune -exec rm -rf {} +
echo "${version}" > "${stage}/VERSION"

# The programs need at least the C library of the machine that built them.
glibc="$(for file in "${stage}"/bin/*; do
  grep -aoE 'GLIBC_2\.[0-9]+' "${file}" || true
done | sed 's/GLIBC_//' | sort -t. -k2,2n | tail -n 1)"

sed "s/@GLIBC@/${glibc:-2.39}/" > "${stage}/README" <<'README'
DDS for Linux
=============

On Debian and Ubuntu use the .deb of the same release instead of this file.
This tarball is for other systems with systemd or OpenRC and glibc @GLIBC@
or newer. It does not run on Alpine; for Alpine build from source.

Needed on the machine: bash, curl, python3, libudev and libstdc++.

Install or update:

    sudo ./install-files.sh --node bin/dds-node --cli bin/dds \
      --fido2 bin/dds-fido2 --agent-dir DdsPolicyAgent.Linux

After an update restart the services:

    sudo systemctl restart dds-node dds-policy-agent

Next, one of these:

    sudo dds-bootstrap-domain                        start a new domain
    sudo dds-node provision /path/to/provision.dds   join an existing domain
    sudo dds-status                                  check this machine

Check the download (with cosign and the .bundle from the release):

    cosign verify-blob \
      --bundle dds-platform-linux-<arch>-<version>.tar.gz.bundle \
      --certificate-identity-regexp \
        "https://github.com/.*/\.github/workflows/linux\.yml@.*" \
      --certificate-oidc-issuer \
        "https://token.actions.githubusercontent.com" \
      dds-platform-linux-<arch>-<version>.tar.gz
README

tar -czf "${out}/${name}.tar.gz" -C "${work}" "${name}"
echo "${out}/${name}.tar.gz"
