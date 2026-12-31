#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Build a Debian package for the DDS Linux L-1 runtime.

Required:
  --node PATH        Path to built dds-node binary
  --cli PATH         Path to built dds binary (crate dds-cli)
  --fido2 PATH       Path to built dds-fido2 binary (crate dds-fido2-cli)
  --agent-dir PATH   Path to published DdsPolicyAgent.Linux directory

Optional:
  --version VERSION  Package version (default: 0.1.0)
  --arch ARCH        Debian architecture, e.g. arm64 or amd64
                    (default: dpkg --print-architecture)
  --out DIR          Output directory (default: platform/linux/packaging/debian/dist)
  --framework-dependent
                    Package a framework-dependent .NET agent and add a
                    dotnet-runtime-9.0 dependency. Default assumes a
                    self-contained agent publish.

Example:
  cargo build --release -p dds-node -p dds-cli -p dds-fido2-cli \
    --features dds-node/fido2

  dotnet publish platform/linux/DdsPolicyAgent/DdsPolicyAgent.Linux.csproj \
    -c Release -r linux-arm64 --self-contained true /p:UseAppHost=true \
    -o artifacts/debian-arm64/DdsPolicyAgent.Linux

  platform/linux/packaging/debian/build-deb.sh \
    --arch arm64 \
    --node target/release/dds-node \
    --cli target/release/dds \
    --fido2 target/release/dds-fido2 \
    --agent-dir artifacts/debian-arm64/DdsPolicyAgent.Linux
USAGE
}

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/../../../.." && pwd)"

version="0.1.0"
arch=""
out_dir="$script_dir/dist"
node_bin=""
cli_bin=""
fido2_bin=""
agent_dir=""
framework_dependent=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      version="${2:?missing --version value}"
      shift 2
      ;;
    --arch)
      arch="${2:?missing --arch value}"
      shift 2
      ;;
    --out)
      out_dir="${2:?missing --out value}"
      shift 2
      ;;
    --node)
      node_bin="${2:?missing --node value}"
      shift 2
      ;;
    --cli)
      cli_bin="${2:?missing --cli value}"
      shift 2
      ;;
    --fido2)
      fido2_bin="${2:?missing --fido2 value}"
      shift 2
      ;;
    --agent-dir)
      agent_dir="${2:?missing --agent-dir value}"
      shift 2
      ;;
    --framework-dependent)
      framework_dependent=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$arch" ]]; then
  arch="$(dpkg --print-architecture)"
fi

for pair in "--node:$node_bin" "--cli:$cli_bin" "--fido2:$fido2_bin" "--agent-dir:$agent_dir"; do
  [[ -n "${pair#*:}" ]] || { echo "Error: ${pair%%:*} is missing. See: $0 --help" >&2; exit 2; }
done
for file in "$node_bin" "$cli_bin" "$fido2_bin"; do
  [[ -f "$file" && -x "$file" ]] || { echo "Error: $file does not exist or is not executable. Build it first, see: $0 --help" >&2; exit 1; }
done
[[ -d "$agent_dir" ]] || { echo "Error: agent directory is missing: $agent_dir" >&2; exit 1; }

# Without security-key support the default answer in dds-bootstrap-domain and
# joining a domain with a key-protected domain key both fail.
if [[ "$("$node_bin" --version 2>/dev/null || true)" == *"security keys: no"* ]]; then
  echo "Error: $node_bin has no security-key support. Build it with --features dds-node/fido2." >&2
  exit 1
fi

out_dir="$(mkdir -p "$out_dir" && cd "$out_dir" && pwd)"

pkg="dds-linux"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
root="$work/${pkg}_${version}_${arch}"
debian="$root/DEBIAN"

install -d -m 0755 "$debian"
sh "$repo_root/platform/linux/packaging/install-files.sh" --root "$root" --init systemd \
  --node "$node_bin" --cli "$cli_bin" --fido2 "$fido2_bin" --agent-dir "$agent_dir"
if [[ "$framework_dependent" -eq 1 ]]; then
  # Run the .dll with the system's dotnet even when a program file is there.
  install -m 0644 "$repo_root/platform/linux/packaging/systemd/dds-policy-agent.service" \
    "$root/lib/systemd/system/dds-policy-agent.service"
elif [[ ! -f "$root/usr/local/lib/dds/DdsPolicyAgent.Linux/DdsPolicyAgent.Linux" ]]; then
  echo "Error: $agent_dir has no DdsPolicyAgent.Linux program. Publish it self-contained, or add --framework-dependent." >&2
  exit 1
fi

install -m 0644 "$repo_root/platform/linux/packaging/debian/README.Debian" \
  "$root/usr/share/doc/dds-linux/README.Debian"

# curl + python3 are hard runtime deps, not optional: every operator
# script (dds-bootstrap-domain, dds-user, dds-account, dds-verify-replication)
# and the dds-watchdog service shell out to `curl --unix-socket` for the
# node API and to `python3` for JSON parsing. Without them the wizards fail
# with a bare "command not found" on a minimal/server install.
#
# The binaries are linked against the build machine's C library, and
# dds-node and dds-fido2 against libudev (security keys).
glibc="$(for file in "$node_bin" "$cli_bin" "$fido2_bin"; do
  grep -aoE 'GLIBC_2\.[0-9]+' "$file" || true
done | sed 's/GLIBC_//' | sort -t. -k2,2n | tail -n 1)"
depends="systemd, ca-certificates, curl, python3, libc6${glibc:+ (>= $glibc)}, libgcc-s1, libstdc++6, libudev1"
if [[ "$framework_dependent" -eq 1 ]]; then
  depends="$depends, dotnet-runtime-9.0"
fi

# Every library a program is linked to has to come from a package in Depends,
# or the program does not start on a small server. (Not with ldd: it also
# lists what the libraries need themselves, and that is up to their packages.)
package_of() { # LIBRARY FILE-THAT-NEEDS-IT
  case "$1" in
    ld-linux*.so.* | libc.so.* | libm.so.* | libdl.so.* | libpthread.so.* | librt.so.* | libresolv.so.*) echo libc6 ;;
    libgcc_s.so.1) echo libgcc-s1 ;;
    libstdc++.so.6) echo libstdc++6 ;;
    libudev.so.1) echo libudev1 ;;
    liblttng-ust.so.*) echo optional ;; # .NET works without it, it is for tracing
    *) if [[ -f "$(dirname "$2")/$1" ]]; then echo included; else echo unknown; fi ;;
  esac
}
command -v readelf >/dev/null || { echo "Error: readelf is missing. Install binutils." >&2; exit 1; }
missing=0
while IFS= read -r file; do
  while IFS= read -r library; do
    package="$(package_of "$library" "$file")"
    case "$package" in optional | included) continue ;; esac
    [[ " $depends," == *" $package"[,\ ]* ]] && continue
    echo "Error: ${file#"$root"} needs $library, but its package is not in Depends. Correct that in $0." >&2
    missing=1
  done < <(readelf -d "$file" 2>/dev/null | sed -n 's/.*(NEEDED).*\[\(.*\)\].*/\1/p')
done < <(find "$root/usr" -type f \( -perm -u+x -o -name '*.so' \))
[[ "$missing" -eq 0 ]] || exit 1

installed_size="$(du -ks "$root" | awk '{print $1}')"
cat > "$debian/control" <<CONTROL
Package: dds-linux
Version: $version
Section: admin
Priority: optional
Architecture: $arch
Maintainer: DDS Maintainers <maintainers@example.invalid>
Depends: $depends
Installed-Size: $installed_size
Description: DDS Linux node and policy agent
 Linux runtime package for DDS. Installs dds-node, dds, dds-fido2, the Linux
 policy agent (users/groups, sudoers, files, systemd, packages, sysctl
 and sshd enforcers), systemd units, operator wizards, and example
 configuration. Services are not enabled or started automatically because
 domain bootstrap values and admission certificates must be provisioned
 first (run dds-bootstrap-domain or dds-node provision).
CONTROL

cat > "$debian/postinst" <<'POSTINST'
#!/bin/sh
set -e

install -d -m 0755 -o root -g root /etc/dds
install -d -m 0700 -o root -g root /var/lib/dds /var/lib/dds/node
install -d -m 0700 -o root -g root /var/lib/dds/policy-agent
install -d -m 0750 -o root -g root /var/log/dds

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi

# On an upgrade dpkg passes the version that was installed before. Without
# the restart the old program, with its old bugs, would go on running. It
# also passes it when the package was removed and is installed again: then
# prerm had stopped the services.
if [ "$1" = "configure" ] && [ -n "${2:-}" ]; then
  restarted=""
  if command -v systemctl >/dev/null 2>&1; then
    for unit in dds-node.service dds-policy-agent.service dds-watchdog.timer; do
      if systemctl is-active --quiet "$unit"; then
        action=try-restart
      elif systemctl is-enabled --quiet "$unit" 2>/dev/null; then
        action=start
        systemctl reset-failed "$unit" >/dev/null 2>&1 || true
      else
        continue
      fi
      if systemctl "$action" "$unit" && systemctl is-active --quiet "$unit"; then
        restarted=" and restarted"
      else
        echo "WARNING: $unit did not start again. See: sudo journalctl -u $unit -n 20" >&2
      fi
    done
  fi
  echo "DDS updated to @VERSION@$restarted. Check it with: sudo dds-status"
  # The example settings of version 1.8.4 had AuditOnly switched on. It is the
  # owner's setting, so it is only pointed out here.
  if [ "$(python3 -I /usr/share/dds/dds-helper.py agent-mode /etc/dds/policy-agent.json 2>/dev/null)" = audit ]; then
    cat <<'NOTE'

IMPORTANT: DDS changes NOTHING on this machine, whatever a policy says, because
"AuditOnly" is not set to false in /etc/dds/policy-agent.json.
To let it apply policies, write "AuditOnly": false in that file and run:
  sudo systemctl restart dds-policy-agent
NOTE
  fi
else
  cat <<'NOTE'
DDS is installed. Next, one of these:
  Start a new domain:        sudo dds-bootstrap-domain
  Join an existing domain:   sudo dds-node provision /path/to/provision.dds
Check this machine at any time with: sudo dds-status
NOTE
fi

exit 0
POSTINST
sed "s/@VERSION@/$version/" "$debian/postinst" > "$debian/postinst.new"
mv "$debian/postinst.new" "$debian/postinst"

cat > "$debian/prerm" <<'PRERM'
#!/bin/sh
set -e

if [ "$1" = "remove" ] || [ "$1" = "deconfigure" ]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop dds-watchdog.timer >/dev/null 2>&1 || true
    systemctl stop dds-policy-agent.service >/dev/null 2>&1 || true
    systemctl stop dds-node.service >/dev/null 2>&1 || true
  fi
fi

exit 0
PRERM

cat > "$debian/postrm" <<'POSTRM'
#!/bin/sh
set -e

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi

if [ "$1" = "purge" ]; then
  rm -rf /var/lib/dds/policy-agent
  # Preserve /var/lib/dds/node by default because it contains node identity.
  # Operators who intentionally replace the node run
  # dds-purge-node-identity before they remove the package.
fi

exit 0
POSTRM

chmod 0755 "$debian/postinst" "$debian/prerm" "$debian/postrm"

dpkg-deb --build --root-owner-group "$root" "$out_dir/${pkg}_${version}_${arch}.deb"
echo "$out_dir/${pkg}_${version}_${arch}.deb"
