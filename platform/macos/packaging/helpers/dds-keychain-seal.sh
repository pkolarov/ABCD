#!/bin/sh
# DDS macOS — seal a randomly-generated DDS_NODE_PASSPHRASE into the
# System Keychain. One-time setup; outputs the plaintext passphrase
# (base64) on stdout for the caller to feed into `dds-node provision`.
#
# Usage:
#   dds-keychain-seal [KEYCHAIN]
#
# Default KEYCHAIN: /Library/Keychains/System.keychain (the only
# keychain that's unlocked early in boot by securityd, so it's the
# one a LaunchDaemon can read without user interaction).
#
# `sudo dds-node provision` runs this by itself. By hand:
#   sudo sh -c 'DDS_NODE_PASSPHRASE="$(/usr/local/sbin/dds-keychain-seal)" &&
#     export DDS_NODE_PASSPHRASE && exec dds-node rewrap-identity --data-dir <dir>'
#
# Not with "sudo env DDS_NODE_PASSPHRASE=...": that shows the passphrase in
# the list of processes and in sudo's log.
#
# After this the dds-launchd-wrapper unseals at every service start,
# so the operator never re-enters the passphrase.
#
# On Apple Silicon the System Keychain master key is hardware-bound
# (per-machine SystemKey blob); on Intel Macs it's bound to the
# machine via the same blob. Either way the sealed passphrase does
# not unwrap on a different host.

set -eu

KEYCHAIN="${1:-/Library/Keychains/System.keychain}"
SERVICE="DDS Node Passphrase"
# A fixed name. Older versions used the short hostname, so the item was
# not found any more once the Mac was renamed and the node did not start.
ACCOUNT="dds-node"

if ! command -v security >/dev/null 2>&1; then
    echo "macOS 'security' tool not found" >&2
    exit 1
fi
if [ ! -f "$KEYCHAIN" ]; then
    echo "keychain not found: $KEYCHAIN" >&2
    exit 1
fi

# Refuse to overwrite an existing item — operator must explicitly
# delete (security delete-generic-password ...) so we never silently
# rotate a passphrase out from under encrypted node keys. Any account
# counts: an item from an older version has the hostname there.
if security find-generic-password -s "$SERVICE" "$KEYCHAIN" >/dev/null 2>&1; then
    cat >&2 <<EOF
A node passphrase is already stored in $KEYCHAIN (service '$SERVICE').
Nothing was changed: the node keys on this Mac may be encrypted with it.
Only if you are sure that they are not, delete it and run this again:
  sudo security delete-generic-password -s "$SERVICE" "$KEYCHAIN"
EOF
    exit 1
fi

# Generate base64-encoded 32 random bytes. DDS_NODE_PASSPHRASE is
# read as a UTF-8 string, so base64-encoding sidesteps NUL handling.
PASS="$(head -c 32 /dev/urandom | base64 | tr -d '\n')"

# -A allows any application to read this item without user prompt.
# The System Keychain ACL is anchored by root context — only root can
# even open the keychain in write mode, so -A is the right tradeoff
# for an unattended LaunchDaemon. If you want tighter ACL, use
# `-T /usr/local/sbin/dds-keychain-unseal -T /usr/bin/security`
# instead, but be aware that ACL breaks if the binary path changes.
security add-generic-password \
    -A \
    -s "$SERVICE" \
    -a "$ACCOUNT" \
    -w "$PASS" \
    "$KEYCHAIN"

printf '%s\n' "$PASS"
