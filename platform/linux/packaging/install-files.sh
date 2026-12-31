#!/bin/sh
# Copy the DDS Linux files to their places.
#
# The one list of what goes where. debian/build-deb.sh uses it for the
# .deb; the release tarball and Alpine use it to install directly:
#
#   sudo ./install-files.sh --node bin/dds-node --cli bin/dds \
#        --fido2 bin/dds-fido2 --agent-dir DdsPolicyAgent.Linux
#
# Options:
#   --root DIR      install below DIR instead of / (for package builds)
#   --node FILE     dds-node, built with --features dds-node/fido2
#   --cli FILE      dds
#   --fido2 FILE    dds-fido2
#   --agent-dir DIR published policy agent; leave out to install without it
#   --init KIND     systemd or openrc (default: what this machine has)
#
# Plain sh, because Alpine has no bash until it is added.
set -eu

here="$(cd "$(dirname "$0")" && pwd)"
root=""
node=""
cli=""
fido2=""
agent_dir=""
init=""

while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || { echo "Error: '$1' is unknown or needs a value." >&2; exit 2; }
  case "$1" in
    --root) root="$2" ;;
    --node) node="$2" ;;
    --cli) cli="$2" ;;
    --fido2) fido2="$2" ;;
    --agent-dir) agent_dir="$2" ;;
    --init) init="$2" ;;
    *) echo "Error: unknown option '$1'." >&2; exit 2 ;;
  esac
  shift 2
done

# Check everything first, so that nothing is installed half.
for pair in "--node:$node" "--cli:$cli" "--fido2:$fido2"; do
  file="${pair#*:}"
  [ -n "$file" ] || { echo "Error: ${pair%%:*} FILE is missing. Nothing was installed." >&2; exit 2; }
  [ -f "$file" ] && [ -x "$file" ] || { echo "Error: $file does not exist or is not a program. Nothing was installed." >&2; exit 1; }
done
if [ -n "$agent_dir" ] && [ ! -d "$agent_dir" ]; then
  echo "Error: the folder $agent_dir does not exist. Nothing was installed." >&2
  exit 1
fi
if [ -z "$init" ]; then
  if command -v systemctl >/dev/null 2>&1; then init=systemd
  elif command -v rc-service >/dev/null 2>&1; then init=openrc
  else echo "Error: this machine has neither systemd nor OpenRC. Nothing was installed." >&2; exit 1; fi
fi
case "$init" in
  systemd | openrc) ;;
  *) echo "Error: --init must be systemd or openrc." >&2; exit 2 ;;
esac

agent_home=/usr/local/lib/dds/DdsPolicyAgent.Linux
put() { # MODE SOURCE TARGET
  mkdir -p "$root$(dirname "$3")"
  # Rename into place: a running program cannot be written over.
  cp "$2" "$root$3.new"
  chmod "$1" "$root$3.new"
  mv -f "$root$3.new" "$root$3"
}

put 0755 "$node" /usr/bin/dds-node
put 0755 "$cli" /usr/bin/dds
ln -sf dds "$root/usr/bin/dds-cli"   # the name used up to 1.8.4
put 0755 "$fido2" /usr/bin/dds-fido2

for name in dds-bootstrap-domain dds-enroll-admin dds-domain dds-user dds-account \
  dds-status dds-admit-node dds-verify-replication dds-watchdog; do
  put 0755 "$here/scripts/$name.sh" "/usr/bin/$name"
done
for name in dds-purge-node-identity dds-tpm-seal dds-tpm-unseal; do
  put 0755 "$here/scripts/$name.sh" "/usr/local/sbin/$name"
done
put 0644 "$here/scripts/dds-common.sh" /usr/share/dds/dds-common.sh
put 0755 "$here/scripts/dds-helper.py" /usr/share/dds/dds-helper.py
put 0644 "$here/config/policy-agent.json" /usr/share/dds/policy-agent.json

for file in config/node.anchor.toml config/node.member.toml config/policy-agent.json examples/account-create.json; do
  put 0644 "$here/$file" "/usr/share/doc/dds-linux/examples/$(basename "$file")"
done

agent_exec=""
if [ -n "$agent_dir" ]; then
  mkdir -p "$root$agent_home"
  cp -R "$agent_dir/." "$root$agent_home/"
  find "$root$agent_home" -type d -exec chmod 0755 {} +
  find "$root$agent_home" -type f -exec chmod 0644 {} +
  # A self-contained publish brings its own program; the other kind needs dotnet.
  if [ -f "$root$agent_home/DdsPolicyAgent.Linux" ]; then
    chmod 0755 "$root$agent_home/DdsPolicyAgent.Linux"
    agent_exec="$agent_home/DdsPolicyAgent.Linux"
  fi
fi

if [ "$init" = systemd ]; then
  units=/lib/systemd/system
  put 0644 "$here/systemd/dds-node.service" "$units/dds-node.service"
  put 0644 "$here/systemd/dds-watchdog.service" "$units/dds-watchdog.service"
  put 0644 "$here/systemd/dds-watchdog.timer" "$units/dds-watchdog.timer"
  if [ -n "$agent_dir" ]; then
    put 0644 "$here/systemd/dds-policy-agent.service" "$units/dds-policy-agent.service"
    if [ -n "$agent_exec" ]; then
      sed "s#^ExecStart=.*#ExecStart=$agent_exec#" "$here/systemd/dds-policy-agent.service" \
        > "$root$units/dds-policy-agent.service"
    fi
  fi
else
  put 0755 "$here/openrc/dds-node" /etc/init.d/dds-node
  # Settings the operator changed are kept, except the program's old place:
  # with it the service would go on running the previous version.
  if [ -e "$root/etc/conf.d/dds-node" ]; then
    sed 's#^DDS_NODE_COMMAND="/usr/local/bin/dds-node"#DDS_NODE_COMMAND="/usr/bin/dds-node"#' \
      "$root/etc/conf.d/dds-node" > "$root/etc/conf.d/dds-node.new"
    mv -f "$root/etc/conf.d/dds-node.new" "$root/etc/conf.d/dds-node"
  else
    put 0644 "$here/openrc/conf.d/dds-node" /etc/conf.d/dds-node
  fi
  if [ -n "$agent_dir" ]; then
    put 0755 "$here/openrc/dds-policy-agent" /etc/init.d/dds-policy-agent
    if [ ! -e "$root/etc/conf.d/dds-policy-agent" ]; then
      put 0644 "$here/openrc/conf.d/dds-policy-agent" /etc/conf.d/dds-policy-agent
      if [ -n "$agent_exec" ]; then
        sed -e "s#^DDS_POLICY_AGENT_COMMAND=.*#DDS_POLICY_AGENT_COMMAND=\"$agent_exec\"#" \
          -e 's#^DDS_POLICY_AGENT_ARGS=.*#DDS_POLICY_AGENT_ARGS=""#' \
          "$here/openrc/conf.d/dds-policy-agent" > "$root/etc/conf.d/dds-policy-agent"
      fi
    fi
  fi
fi

mkdir -p "$root/etc/dds"
if [ -z "$root" ]; then
  mkdir -p /var/lib/dds/node /var/lib/dds/policy-agent /var/log/dds
  chmod 0700 /var/lib/dds /var/lib/dds/node /var/lib/dds/policy-agent
  chmod 0750 /var/log/dds
  [ "$init" != systemd ] || systemctl daemon-reload || true
  missing=""
  for tool in bash curl python3; do
    command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"
  done
  echo "DDS is installed."
  [ -z "$missing" ] || echo "  Install these too, the commands need them:$missing"
  echo "  Start a new domain:        sudo dds-bootstrap-domain"
  echo "  Join an existing domain:   sudo dds-node provision /path/to/provision.dds"
  echo "  Check this machine:        sudo dds-status"
fi
