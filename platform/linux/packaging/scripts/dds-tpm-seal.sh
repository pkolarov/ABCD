#!/bin/sh
# DDS Linux — seal a randomly-generated DDS_NODE_PASSPHRASE under TPM2.
#
# One-time setup. Run BEFORE `dds-node provision` so node_key.bin and
# p2p_key.bin land encrypted from the start. Outputs the plaintext
# passphrase (base64) on stdout for the caller to feed into provision.
#
#   sudo sh -c 'DDS_NODE_PASSPHRASE="$(/usr/local/sbin/dds-tpm-seal)" &&
#     export DDS_NODE_PASSPHRASE && exec dds-node provision <bundle>'
#
# Not with "sudo env DDS_NODE_PASSPHRASE=...": that shows the passphrase in
# the list of processes and in sudo's log.
#
# After this, the OpenRC conf.d block and systemd ExecStartPre call
# dds-tpm-unseal at every service start, so the operator never re-enters
# the passphrase.
#
# A second run would replace the only copy of the passphrase that opens
# the node keys, so it is refused unless FORCE=1 is set.
#
# Storage: $SEAL_DIR/{primary.ctx,seal.pub,seal.priv}, mode 0600 root.
# Plaintext passphrase exists only in /dev/shm during this script's
# lifetime, then is shred'd.

set -eu

SEAL_DIR="${1:-/var/lib/dds/node}"
TPM_DEV="/dev/tpm"

if [ -e "$SEAL_DIR/seal.priv" ] && [ "${FORCE:-0}" != 1 ]; then
    echo "Error: a sealed passphrase already exists in $SEAL_DIR. Replacing it makes the existing" >&2
    echo "node keys unreadable. Nothing was changed. To replace it anyway, first unlock the keys" >&2
    echo "(see SEALED-PASSPHRASE.md), then run this again with FORCE=1." >&2
    exit 1
fi
if ! command -v tpm2_createprimary >/dev/null 2>&1; then
    echo "Error: tpm2-tools is not installed. Install it (Debian/Ubuntu: apt install tpm2-tools, Alpine: apk add tpm2-tools)." >&2
    exit 1
fi
if [ ! -e "${TPM_DEV}0" ] && [ ! -e "${TPM_DEV}rm0" ]; then
    echo "Error: this machine has no TPM (${TPM_DEV}0 does not exist)." >&2
    exit 1
fi

mkdir -p "$SEAL_DIR"
chmod 0700 "$SEAL_DIR"
umask 077

# 32 bytes of randomness in tmpfs only.
PASS_BIN="$(mktemp -p /dev/shm dds-pass.XXXXXX 2>/dev/null || mktemp)"
cleanup() {
    shred -u "$PASS_BIN" 2>/dev/null || rm -f "$PASS_BIN"
    rm -f "$SEAL_DIR/primary.ctx.new" "$SEAL_DIR/seal.pub.new" "$SEAL_DIR/seal.priv.new"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
dd if=/dev/urandom of="$PASS_BIN" bs=32 count=1 2>/dev/null

# Owner hierarchy, ECC primary key, default policy.
tpm2_createprimary -Q -C o -c "$SEAL_DIR/primary.ctx.new" -G ecc

# Seal — produces seal.pub + seal.priv (must tpm2_load before unseal).
# Under temporary names, so a failure leaves an existing seal usable.
tpm2_create -Q -C "$SEAL_DIR/primary.ctx.new" -i "$PASS_BIN" \
    -u "$SEAL_DIR/seal.pub.new" -r "$SEAL_DIR/seal.priv.new"

for f in primary.ctx seal.pub seal.priv; do
    chmod 0600 "$SEAL_DIR/$f.new"
    mv -f "$SEAL_DIR/$f.new" "$SEAL_DIR/$f"
done

# Emit base64 — DDS_NODE_PASSPHRASE is read as a UTF-8 string and
# random bytes can contain NUL.
base64 < "$PASS_BIN" | tr -d '\n'
echo
