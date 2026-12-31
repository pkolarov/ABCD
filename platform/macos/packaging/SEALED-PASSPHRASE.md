# macOS — Keychain-Sealed `DDS_NODE_PASSPHRASE`

This is the macOS side of the sealed-passphrase design (see
[`docs/sealed-passphrase-design.md`](../../../docs/sealed-passphrase-design.md)
for the cross-platform picture). It uses the **System Keychain** to
wrap the node passphrase so node keys can be encrypted at rest
**without** an operator typing or touching anything at boot.

On Apple Silicon the System Keychain master key is hardware-bound (per-machine
`SystemKey` blob, with SEP involvement); on Intel Macs it's bound to the
machine via the same blob. Either way the sealed passphrase does not
unwrap on a different host.

## Boot timing

`securityd` unlocks `/Library/Keychains/System.keychain` very early in
boot using `/var/db/SystemKey` — well before any LaunchDaemon starts.
By the time the dds-node LaunchDaemon launches, the System Keychain is
already accessible. **No service-ordering work needed.**

## End-user flow (typical: joining an existing domain)

After `installer -pkg DDS-Platform-macOS-X.Y.Z-arm64.pkg -target /`:

```sh
sudo dds-node provision /path/to/provision.dds
```

That's it. On first run, `dds-node provision` detects the .pkg helpers
at `/usr/local/sbin/dds-keychain-{seal,unseal}` and:

1. Seals a fresh random passphrase into the System Keychain
   (service `"DDS Node Passphrase"`, account `dds-node`).
2. Stamps `DDS_NODE_PASSPHRASE` into its own process env.
3. Continues provision — `node_key.bin` and `p2p_key.bin` land
   encrypted (CBOR `v=3`, Argon2id+ChaCha20-Poly1305).

The LaunchDaemon plist
([`com.dds.node.plist`](com.dds.node.plist)) invokes
`/usr/local/sbin/dds-launchd-wrapper`, which unseals the passphrase
from the keychain at every service start. The operator never types or
touches anything after `provision` returns.

Versions before this one used the short hostname as the account, so a
node did not start any more after the Mac was renamed. Those items keep
working: the helper looks for the account `dds-node`, then for the
hostname, then for any item with the service name. Nothing has to be
migrated.

## A node outside the standard folder

Only the packaged node, with its data in
`/Library/Application Support/DDS/node-data`, uses the System Keychain. A node
with another `--data-dir` gets no sealed passphrase and does not read the one of
the packaged node. Set `DDS_NODE_PASSPHRASE` yourself there, or its keys are
stored without encryption.

## Re-provision behaviour

`dds-node provision` first tries to *reuse* an existing sealed
passphrase before creating a new one. So a re-provision (after a
`rm -rf "/Library/Application Support/DDS/node-data"`) keeps the same
keychain entry.

To get a new passphrase, first make sure that no encrypted node keys are
left in `node-data`: without the old passphrase they can never be opened
again. Then delete the keychain item:

```sh
sudo security delete-generic-password \
    -s "DDS Node Passphrase" /Library/Keychains/System.keychain
```

The next `dds-node provision` will seal a new one.

`sudo dds-uninstall` deletes the item together with the node keys.
`sudo dds-uninstall --keep-data` keeps both.

## Existing already-provisioned host

For a host that was provisioned **before** the auto-seal landed (or
manually with `DDS_NODE_PASSPHRASE=""`), use `dds-node rewrap-identity`
to re-encrypt the existing keys under the sealed passphrase **without**
rotating the PeerId or invalidating the admission cert.

```sh
# 1. Stop the LaunchDaemon.
sudo launchctl bootout system/com.dds.node

# 2. Seal a new passphrase into the System Keychain and encrypt the keys
#    with it (PeerId unchanged).
sudo sh -c '
  DDS_NODE_PASSPHRASE="$(/usr/local/sbin/dds-keychain-seal)" &&
  export DDS_NODE_PASSPHRASE &&
  exec /usr/local/bin/dds-node rewrap-identity \
    --data-dir "/Library/Application Support/DDS/node-data"'

# 3. Start it again. The wrapper unlocks the keys at every start.
sudo launchctl bootstrap system /Library/LaunchDaemons/com.dds.node.plist
```

The passphrase stays inside the root shell. Do not give it to `sudo env NAME=...`:
every user of the Mac could read it in the list of processes, and sudo writes
it into its log.

Backups (`node_key.bin.bak`, `p2p_key.bin.bak`) are written
automatically before the overwrite unless `--no-backup` is passed.

If the keys are already encrypted under a passphrase that somebody typed, use
this in step 2. It asks for that one:

```sh
sudo bash -c '
  IFS= read -rsp "Old passphrase: " DDS_NODE_PASSPHRASE_OLD && echo &&
  DDS_NODE_PASSPHRASE="$(/usr/local/sbin/dds-keychain-seal)" &&
  export DDS_NODE_PASSPHRASE DDS_NODE_PASSPHRASE_OLD &&
  exec /usr/local/bin/dds-node rewrap-identity \
    --data-dir "/Library/Application Support/DDS/node-data"'
```

`sudo dds-node provision --renew` and `--resume` unlock sealed keys by
themselves; they need no passphrase from you.

## Manual install (no .pkg)

If you're working from a hand-built dds-node and not the .pkg, the
helpers don't ship to `/usr/local/sbin/`. Auto-seal silently
falls through and `provision` writes plaintext keys. To opt in:

```sh
sudo install -m 0755 platform/macos/packaging/helpers/dds-keychain-seal.sh \
    /usr/local/sbin/dds-keychain-seal
sudo install -m 0755 platform/macos/packaging/helpers/dds-keychain-unseal.sh \
    /usr/local/sbin/dds-keychain-unseal
sudo install -m 0755 platform/macos/packaging/helpers/dds-launchd-wrapper.sh \
    /usr/local/sbin/dds-launchd-wrapper
```

Then re-run `dds-node provision` (or `rewrap-identity` for an
already-provisioned node) — auto-seal kicks in.

## Verifying

After enabling, restart the daemon and look at logs:

```sh
sudo launchctl kickstart -k system/com.dds.node
tail -50 /var/log/dds/dds-node.out /var/log/dds/dds-node.err
```

You should see `loaded node identity` / `loaded libp2p identity`
without the "stored unencrypted" informational line. The wrapper
exports `DDS_NODE_PASSPHRASE` from the keychain on every start; the
passphrase only ever exists in the wrapper's process memory and the
inherited dds-node process — never on disk.

## Troubleshooting

**`security: SecKeychainSearchCopyNext: The specified item could not be
found in the keychain.`** — sealed passphrase doesn't exist for this
host. If the node keys are plaintext, the node runs with them as they
are; follow "Existing already-provisioned host" above to encrypt them.

**`The node key is encrypted but its passphrase was not found in the
System Keychain (service 'DDS Node Passphrase'). The node cannot start.`**
in `/var/log/dds/dds-node.err` — the keychain item was deleted, or
`node-data` was copied from another Mac. Put the item back from a backup
of the keychain. Without it the keys cannot be opened: join the domain
again with `sudo dds-node provision`. Do not run `dds-keychain-seal`
here, it makes a different passphrase.

**`Error: Crypto("decrypt: aead::Error")` at startup** — keychain item
present but its value doesn't decrypt the existing node keys. Common
cause: passphrase was rotated under the keys (e.g., `delete-generic-password`
+ `dds-keychain-seal` while keys were already encrypted). Recovery:
either restore the old passphrase from a backup, or
`dds-node rewrap-identity` with `DDS_NODE_PASSPHRASE_OLD` set to the
old passphrase, or accept loss of the encrypted keys and re-provision.

**Restoring on a different Mac.** The System Keychain master key is
host-bound. Sealed items don't move between Macs. For DR, keep an
off-keychain backup of the *plaintext* node keys under separate
controls (or rely on re-provisioning from the bundle).
