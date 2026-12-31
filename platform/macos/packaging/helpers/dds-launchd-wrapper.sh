#!/bin/sh
# DDS macOS — LaunchDaemon entrypoint wrapper.
#
# Tries to unseal DDS_NODE_PASSPHRASE from the System Keychain, then
# execs `dds-node run`. Falls through cleanly when no sealed
# passphrase is configured — node keys then stay plaintext at rest,
# relying on filesystem permissions.
#
# Invoked from the LaunchDaemon plist's ProgramArguments (replacing
# the previous direct `/usr/local/bin/dds-node run` line).

set -eu

CONFIG="${DDS_NODE_CONFIG:-/Library/Application Support/DDS/dds.toml}"

# launchd starts a service again that ends, so on a Mac that belongs to no
# domain the node would fail every 10 seconds for ever. Wait for a
# configuration; setting up a Mac restarts this service.
waiting=0
while [ ! -e "$CONFIG" ] || grep -q '"__DOMAIN_ID__"' "$CONFIG"; do
    if [ "$waiting" -eq 0 ]; then
        waiting=1
        echo "$(date '+%Y-%m-%d %H:%M:%S') The node waits: this Mac belongs to no domain yet. Start one: sudo dds-bootstrap-domain, or join one: sudo dds-node provision <path to provision.dds>" >&2
    fi
    sleep 30
done

if pass="$(/usr/local/sbin/dds-keychain-unseal 2>/dev/null)" && [ -n "$pass" ]; then
    export DDS_NODE_PASSPHRASE="$pass"
elif [ -z "${DDS_NODE_PASSPHRASE:-}" ]; then
    # dds-node refuses to start in this case and only says that a variable
    # is empty. Say what is really missing, in the log people are sent to.
    data_dir="$(sed -n 's/^[[:space:]]*data_dir[[:space:]]*=[[:space:]]*"\(.*\)".*$/\1/p' "$CONFIG" 2>/dev/null | head -n 1)"
    for marker in "${data_dir:-/Library/Application Support/DDS/node-data}"/*.encrypted-marker; do
        # The domain key has its own passphrase, and the node does not use it.
        if [ -e "$marker" ] && [ "${marker##*/}" != domain_key.bin.encrypted-marker ]; then
            echo "The node key is encrypted but its passphrase was not found in the System Keychain (service 'DDS Node Passphrase'). The node cannot start." >&2
            break
        fi
    done
fi

exec /usr/local/bin/dds-node run "$CONFIG"
