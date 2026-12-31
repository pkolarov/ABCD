# Linux — TPM-Sealed `DDS_NODE_PASSPHRASE`

This is the Linux side of the sealed-passphrase design (see
[`docs/sealed-passphrase-design.md`](../../../docs/sealed-passphrase-design.md)
for the cross-platform picture). It uses the on-host TPM2 to wrap the
node passphrase so node keys can be encrypted at rest **without** an
operator typing or touching anything at boot.

## When to use this

- Production servers where physical-disk theft is in scope.
- Hosts with a TPM (real hardware, or `swtpm` in UTM/QEMU).

If the host has no TPM, just don't seal — node keys at rest under
mode 0600 root are the default. The unseal hook is a no-op and the
service still boots.

## Prereqs

```sh
apk add tpm2-tools         # Alpine
# or
apt install tpm2-tools     # Debian/Ubuntu

ls /dev/tpm0 /dev/tpmrm0   # at least one must exist
```

The helper scripts (`/usr/local/sbin/dds-tpm-seal` and
`/usr/local/sbin/dds-tpm-unseal`) ship in the Linux package.

## One-time setup

```sh
sudo sh -c '
  DDS_NODE_PASSPHRASE="$(/usr/local/sbin/dds-tpm-seal /var/lib/dds/node)" &&
  export DDS_NODE_PASSPHRASE &&
  exec /usr/bin/dds-node provision /path/to/provision.dds'
```

This seals a new random passphrase and joins the domain with it, so
`node_key.bin` and `p2p_key.bin` are encrypted from the start. It also starts
the services and registers this machine. When sealing fails, it stops there. (A
machine that already joined uses `rewrap-identity` instead, see below.)

The passphrase stays inside the root shell. Do not give it to `sudo env NAME=...`:
every user of the machine could read it in the list of processes, and sudo
writes it into its log.

If joining stops after the passphrase was sealed, for example because of a
wrong domain passphrase, run the same command again with `dds-tpm-unseal` in
place of `dds-tpm-seal`.

From now on the service unlocks the keys by itself at every start. So do the
commands that finish an interrupted setup and that renew the certificate:

```sh
sudo dds-node provision --resume
sudo dds-node provision --renew /path/to/provision.dds
```

After this, `/var/lib/dds/node/` contains:

```
admission.cbor       # signed admission cert (plaintext, public)
domain.toml          # joined-domain info (plaintext, public)
epoch_keys.cbor      # epoch encryption keys
local_identities.json  # which device and people were registered on this machine (IDs only)
node_key.bin         # node identity, AES-GCM + Argon2id wrap
p2p_key.bin          # libp2p keypair, ChaCha20-Poly1305 + Argon2id wrap
primary.ctx          # TPM2 primary context (seal-time only; NOT used at unseal)
seal.pub seal.priv   # TPM2-sealed object holding the passphrase
```

> **Note on `primary.ctx`:** TPM transient object contexts are invalidated on
> power cycle. `dds-tpm-unseal` therefore re-derives the owner-hierarchy primary
> key fresh on every call (same `-C o -G ecc` template → same deterministic key)
> rather than reloading the saved context. `primary.ctx` is only kept for
> troubleshooting; it is not required for normal unseal operation.

## Existing already-provisioned host

Use `dds-node rewrap-identity` to re-encrypt the existing keys under
the sealed passphrase **without** rotating the PeerId or invalidating
the admission cert.

```sh
# 1. Stop the service so the node isn't holding the key files open.
sudo rc-service dds-node stop     # OpenRC
# or: sudo systemctl stop dds-node

# 2. Seal a new passphrase into the TPM and encrypt the keys with it
#    (PeerId unchanged).
sudo sh -c '
  DDS_NODE_PASSPHRASE="$(/usr/local/sbin/dds-tpm-seal /var/lib/dds/node)" &&
  export DDS_NODE_PASSPHRASE &&
  exec /usr/bin/dds-node rewrap-identity --data-dir /var/lib/dds/node'

# 3. Start the service. It unlocks the keys by itself.
sudo rc-service dds-node start
# or: sudo systemctl start dds-node
```

Backups (`<file>.bak`) of every file are written automatically before the
overwrite unless `--no-backup` is passed. They still open without a
passphrase, so delete them once the node has started.

If the keys are already encrypted under a passphrase that somebody typed, use
this in step 2. It asks for that one:

```sh
sudo bash -c '
  IFS= read -rsp "Old passphrase: " DDS_NODE_PASSPHRASE_OLD && echo &&
  DDS_NODE_PASSPHRASE="$(/usr/local/sbin/dds-tpm-seal /var/lib/dds/node)" &&
  export DDS_NODE_PASSPHRASE DDS_NODE_PASSPHRASE_OLD &&
  exec /usr/bin/dds-node rewrap-identity --data-dir /var/lib/dds/node'
```

For brand-new hosts, do the seal step **before** `dds-node provision`
so this isn't an issue.

## Replacing the sealed passphrase

`dds-tpm-seal` refuses to run when a sealed passphrase exists: it is the only
copy, and the node keys cannot be opened without it. This opens the old one,
keeps its seal as `seal.*.old`, and gives both to `rewrap-identity`:

```sh
sudo systemctl stop dds-node      # or: sudo rc-service dds-node stop
sudo sh -c '
  cd /var/lib/dds/node &&
  DDS_NODE_PASSPHRASE_OLD="$(/usr/local/sbin/dds-tpm-unseal "$PWD")" &&
  cp -p seal.pub seal.pub.old && cp -p seal.priv seal.priv.old &&
  DDS_NODE_PASSPHRASE="$(FORCE=1 /usr/local/sbin/dds-tpm-seal "$PWD")" &&
  export DDS_NODE_PASSPHRASE_OLD DDS_NODE_PASSPHRASE &&
  exec /usr/bin/dds-node rewrap-identity --data-dir "$PWD"'
sudo systemctl start dds-node     # or: sudo rc-service dds-node start
```

When the node has started, delete `seal.pub.old` and `seal.priv.old`. If
`rewrap-identity` failed, move them back to `seal.pub` and `seal.priv`: the
keys still need the old passphrase.

## Verifying the unseal works

After enabling, restart the service and inspect logs:

```sh
sudo rc-service dds-node restart
sudo tail -50 /var/log/dds/dds-node.log
```

You should see the node startup proceed and `loaded node identity` /
`loaded libp2p identity` lines without the `stored unencrypted`
informational line. The `dds-tpm-unseal --env-file` helper writes
`/run/dds/passphrase.env` (mode 0600) at every start; the systemd
`ExecStopPost=` shreds it on stop.

## Troubleshooting

**`the TPM could not unlock the node passphrase`** — the seal blobs are there
but this TPM does not open them: it was cleared, or the disk came from another
machine. No passphrase is passed on, so the node reports that its keys are
encrypted. Restore the plaintext backup of the keys, or take the machine out of
the domain (`sudo dds-purge-node-identity`) and join it again.

**`refusing to overwrite encrypted identity at … with plaintext`** —
the seal blobs are gone or unreadable, but a prior run encrypted the
keys. Either restore the seal blobs, or for a one-shot drop-back:

```sh
sudo env DDS_NODE_ALLOW_PLAINTEXT_DOWNGRADE=1 rc-service dds-node restart
```

That re-saves the keys plaintext on the next save. Use only if you've
genuinely lost the seal blobs and don't have a backup.

**`/dev/tpm0` missing in a UTM VM** — UTM doesn't expose a TPM by
default. Edit the VM (stopped) → Devices → add a TPM 2.0 device. UTM
uses `swtpm` under the hood. After boot the device shows up.

**Backup-restore on a different host** — the TPM owner-hierarchy
primary key is host-bound. Sealed blobs from one host won't unseal on
another. For DR, keep an off-TPM backup of the *plaintext* node keys
under separate access controls (or rely on re-provisioning from the
bundle).
