# Sealed `DDS_NODE_PASSPHRASE` — cross-platform design

## Problem

Node identity (`node_key.bin`) and libp2p keypair (`p2p_key.bin`)
sit at rest under `data_dir`. Without `DDS_NODE_PASSPHRASE`, both files
are plaintext (mode 0600 root) — see
[`identity_store.rs`](../dds-node/src/identity_store.rs) and
[`p2p_identity.rs`](../dds-node/src/p2p_identity.rs). The macOS and Linux
bootstrap scripts deliberately leave them plaintext on the first machine
([`dds-bootstrap-domain.sh`](../platform/macos/packaging/dds-bootstrap-domain.sh)
sets `DDS_NODE_PASSPHRASE=""`) because the LaunchDaemon needs to start
unattended at boot — there's no admin around to type a passphrase or
touch a FIDO2 key.

The architectural intent is to bind the wrap key to OS-resident hardware
storage. The TODO at
[`service.rs`](../dds-node/src/service.rs) (security review M-22)
captures this:

> bind the wrap key to OS-bound storage (DPAPI on Windows, Keychain on
> macOS, TPM on Linux)

This document describes the **sealed-passphrase** path: a thin OS-side
wrapper that hands `DDS_NODE_PASSPHRASE` to dds-node from sealed
storage at service start. No dds-node code change required (the env-var
contract is unchanged); a follow-up could replace this with a
TPM-resident `IdentityStore` backend (M-22 proper).

## Threat model

| Adversary | Defended? | How |
|---|---|---|
| Filesystem-only attacker (lost laptop disk, backup theft) | Yes | Sealed blob is unbindable off-host without the OS hardware key |
| Same-host root with a debugger | No | Same threat model as the existing FIDO2-encrypted domain key — root can attach to the running node and read keys from memory |
| Same-host non-root | Yes | Sealed blob is mode 0600 root; OS hardware key requires the SYSTEM/root context to unseal |
| Tampered boot chain (PCR-bound seal) | Yes (Linux only, optional) | If sealed under a PCR policy, an attacker who alters early boot can't unseal |

The sealed passphrase doesn't help if the attacker already runs as root
on the live host — that's a separate problem (M-22, key-resident-in-TPM).

## Per-platform mechanics

### Linux — TPM2

- **Storage**: sealed-object blobs (`seal.pub`, `seal.priv`) under
  `data_dir`. A `primary.ctx` snapshot is also written at seal time
  but is **not** reused at unseal — the unseal script re-derives the
  owner-hierarchy primary fresh on each call (same `-C o -G ecc`
  template → same deterministic key) so that TPM transient context
  invalidation after a power cycle does not break unseal. The TPM's
  owner-hierarchy primary key is the actual hardware-bound root.
- **Tools**: `tpm2-tools` (Alpine `apk add tpm2-tools`, Debian
  `apt install tpm2-tools`).
- **Boot timing**: `/dev/tpm0` is created by the kernel TPM driver
  during early init (well before runlevel `default` / `multi-user`).
  `tpm2_unseal` talks to `/dev/tpm0` directly; `tpm2-abrmd` (the
  user-space resource manager) is **not** required for single-tenant
  unseal. So no service-dependency ordering is needed.
- **Service hook**:
  - **OpenRC**: `/etc/conf.d/dds-node` (sourced before `start_pre` and
    `supervise-daemon`) calls `dds-tpm-unseal` and exports
    `DDS_NODE_PASSPHRASE`.
  - **systemd**: `ExecStartPre=` runs `dds-tpm-unseal --env-file
    /run/dds/passphrase.env`; `EnvironmentFile=-/run/dds/passphrase.env`
    loads it. `ExecStopPost=` shreds the env-file.

Both helpers (`/usr/local/sbin/dds-tpm-{seal,unseal}`) come from
[`platform/linux/packaging/scripts/`](../platform/linux/packaging/scripts/).
Both fail-closed-but-quiet when `/dev/tpm0` or seal blobs are absent —
hosts without a TPM still boot, just with plaintext node keys.

### macOS — System Keychain (SEP-backed transparently)

- **Storage**: a generic-password item in
  `/Library/Keychains/System.keychain`. On Apple Silicon, the
  underlying wrap key is held in the SEP; on Intel Macs, the SEP isn't
  used here but the System Keychain master key is sealed against the
  hardware via the per-machine `SystemKey` blob. The item has the service
  `DDS Node Passphrase` and the account `dds-node`. Older versions used the
  short hostname as the account; those items are still found.
- **Tools**: `/usr/bin/security` (built-in).
- **Boot timing**: `securityd` unlocks the System Keychain very early
  in boot using `/var/db/SystemKey` — well before any LaunchDaemon
  runs. So when the dds-node LaunchDaemon starts, the System Keychain
  is already unlocked. No `Wants=`/`After=`-equivalent ordering work.
- **Service hook**: the LaunchDaemon's `ProgramArguments` invokes a
  wrapper at `/usr/local/sbin/dds-launchd-wrapper` that calls the
  unseal helper, exports `DDS_NODE_PASSPHRASE`, and `exec`s
  `dds-node run`. Falls through cleanly when no sealed passphrase
  exists.
- **Provision-time auto-seal**: `dds-node provision` itself looks for
  `/usr/local/sbin/dds-keychain-{seal,unseal}` (installed by the
  .pkg) and, when `DDS_NODE_PASSPHRASE` is unset, either reuses an
  existing keychain entry or seals a fresh one before writing
  `node_key.bin` / `p2p_key.bin`. End-user flow after `installer
  -pkg ...` is therefore exactly one command:
  `sudo dds-node provision /path/to/provision.dds`. Only the packaged node in
  the standard data folder does this; with another `--data-dir` set
  `DDS_NODE_PASSPHRASE` yourself. See
  [`provision.rs::try_auto_seal_passphrase`](../dds-node/src/provision.rs).
- **Helpers** (in
  [`platform/macos/packaging/helpers/`](../platform/macos/packaging/helpers/)):
  - `dds-keychain-seal.sh` — generates random passphrase, stores in
    keychain, prints to stdout (refuses to overwrite an existing item)
  - `dds-keychain-unseal.sh` — reads from keychain, prints to stdout
  - `dds-launchd-wrapper.sh` — LaunchDaemon entrypoint; calls unseal
    then `exec`s dds-node
- **Runbook**:
  [`platform/macos/packaging/SEALED-PASSPHRASE.md`](../platform/macos/packaging/SEALED-PASSPHRASE.md).
  *Status: implemented end-to-end. Provision-time auto-seal makes the
  install a single command; round-trip (seal → encrypted save →
  reload → wrong-passphrase rejection) verified locally.*

### Windows — DPAPI machine scope (TPM-backed transparently)

- **Storage**: a DPAPI-protected blob at
  `%ProgramData%\DDS\node-passphrase.dpapi`. On Windows 10+ with a TPM,
  DPAPI's machine master key is automatically TPM-sealed by the OS
  (Silent-Backup / TPM-Bind). On hosts without a TPM, DPAPI degrades to
  software protection bound to the machine — still off-host-unbindable.
- **Tools**: `CryptProtectData` / `CryptUnprotectData` with
  `CRYPTPROTECT_LOCAL_MACHINE` (no user logon required), reachable from
  PowerShell via `[System.Security.Cryptography.ProtectedData]`.
- **Boot timing**: DPAPI machine scope is available as soon as
  `LSASS` is up — very early. Any service whose start type is
  `auto-start` (the dds-node service is) already starts after `RPCSS`
  which depends on `LSASS`. So DPAPI is always available by the time
  SCM launches the service.
- **Service hook**: [`win_service.rs`](../dds-node/src/win_service.rs)
  parses `--unseal-passphrase-from <path>` before
  `service_dispatcher::start`, calls `CryptUnprotectData` via
  [`win_dpapi.rs`](../dds-node/src/win_dpapi.rs), and sets
  `DDS_NODE_PASSPHRASE` in-process. If the blob is absent (pre-provision),
  the service starts without a passphrase (keys plaintext). The MSI
  registers the service with
  `--unseal-passphrase-from %ProgramData%\DDS\node-passphrase.dpapi`.
  The `dds-node seal-passphrase [--out <PATH>]` subcommand seals a random
  passphrase at provisioning time; `Bootstrap-DdsDomain.ps1` calls it
  automatically before `gen-node-key` so keys land encrypted on first
  provision.

  *Status: **implemented** (2026-05-08). [`win_dpapi.rs`](../dds-node/src/win_dpapi.rs),
  [`win_service.rs`](../dds-node/src/win_service.rs), `main.rs::cmd_seal_passphrase`,
  WiX service args, and `Bootstrap-DdsDomain.ps1` step 2b.*

## Operational lifecycle

The flow differs by platform because PCR-policy choice on Linux is
host-specific (and shouldn't be picked silently), while macOS keychain
storage has no such knob — so macOS auto-seals at provision time.

### macOS — single command

```sh
sudo installer -pkg DDS-Platform-macOS-X.Y.Z-arm64.pkg -target /
sudo dds-node provision /path/to/provision.dds
```

`dds-node provision` detects the .pkg helpers, seals a fresh
passphrase in the System Keychain (or reuses an existing one), and
writes `node_key.bin` / `p2p_key.bin` encrypted. The LaunchDaemon
wrapper unseals at every boot. No environment variables. No manual
seal step.

### Linux — explicit seal first

```sh
# Seal a new passphrase under the TPM and join with it. This also starts the
# services and registers this machine. (PCR-policy choices belong to the
# operator, see SEALED-PASSPHRASE.md.)
sudo sh -c '
  DDS_NODE_PASSPHRASE="$(/usr/local/sbin/dds-tpm-seal /var/lib/dds/node)" &&
  export DDS_NODE_PASSPHRASE &&
  exec /usr/bin/dds-node provision /path/to/provision.dds'

# Only if it ends with "setup is NOT finished". It opens the sealed keys itself.
sudo dds-node provision --resume
```

The passphrase stays inside the root shell. As an argument of `sudo env` every
user could read it in the list of processes, and sudo would write it into its log.
OpenRC `conf.d` and systemd `ExecStartPre=` unseal it at every start.

### Windows — automatic (as of 2026-05-08)

`Bootstrap-DdsDomain.ps1` seals the passphrase automatically in step 2b
before generating any node keys. The MSI service registration always
passes `--unseal-passphrase-from %ProgramData%\DDS\node-passphrase.dpapi`.

```powershell
msiexec /i DDS-<version>-x64.msi
# Then run Bootstrap-DdsDomain.ps1 — sealed passphrase and encrypted
# node identity are set up automatically as part of the script.
```

If you need to seal a passphrase manually (e.g. on a sibling node
provisioned from a bundle rather than bootstrapped):

```powershell
# 1. Seal a passphrase.
$env:DDS_NODE_PASSPHRASE = & dds-node.exe seal-passphrase
# 2. Provision (keys land encrypted).
& dds-node.exe provision --no-start C:\path\to\bundle.dds
# 3. Clear the env var.
Remove-Item Env:\DDS_NODE_PASSPHRASE
# 4. Register this PC and start the services.
& "C:\Program Files\DDS\bin\Enroll-DdsDevice.ps1"
# Service unseals from %ProgramData%\DDS\node-passphrase.dpapi at each start.
```

### Already-provisioned node (any platform)

If keys are already on disk plaintext (or under an old passphrase) and
you want to start using a sealed passphrase, run
`dds-node rewrap-identity --data-dir <dir>` with `DDS_NODE_PASSPHRASE`
set to the new (sealed) value — that re-saves the existing keys under
the new wrap **without** changing the Ed25519 signing key or libp2p
PeerId, so the admission cert remains valid. See the per-platform
runbooks for the full procedure.

## Boot-ordering summary

| Platform | What must be up before unseal | How it's guaranteed |
|---|---|---|
| Linux | `/dev/tpm0` (kernel char device) | Kernel TPM driver loads in initramfs/early-boot; service starts in `default`/`multi-user` runlevel, much later. No explicit ordering needed. |
| macOS | System Keychain unlocked | `securityd` unlocks it during early boot, before LaunchDaemons start. Implicit. |
| Windows | DPAPI master key available | `LSASS` is up before SCM launches services; service depends transitively on `RPCSS` which depends on `LSASS`. Implicit. |

In all three cases the OS already orders things correctly. The unseal
hook just runs at the start of dds-node's own startup, sets the env
var, and falls through if any precondition is missing.

## Failure modes

| Symptom | Likely cause | Recovery |
|---|---|---|
| Service starts but `WARN refusing to overwrite encrypted identity at … with plaintext` | Seal blobs missing/corrupt; sealed passphrase isn't reaching dds-node, but a previous run wrote encrypted blobs | Verify `/dev/tpm0` exists and helper works (`dds-tpm-unseal /var/lib/dds/node`); restore seal blobs from backup, or set `DDS_NODE_ALLOW_PLAINTEXT_DOWNGRADE=1` for one start to drop encryption |
| `dds-tpm-unseal` exits 1 silently | TPM not present, tpm2-tools missing, or seal blobs absent | Falls through deliberately — node boots plaintext. If that's not the intent, install tpm2-tools and re-seal. |
| Re-imaged host with same `data_dir` backup | TPM owner-hierarchy primary key is host-bound — sealed blobs from the old TPM won't unseal on the new one | Restore from a `dds-node` backup that includes plaintext keys (DR procedure), then re-seal on the new host |

## Why not skip the wrapper and put it in dds-node?

Could be done — and probably should be the M-22 endpoint (TPM-resident
key, not just sealed passphrase). The wrapper approach ships today
without Rust changes, exercises each platform's native sealed-storage
API, and survives the eventual key-resident migration: when M-22 lands,
the passphrase becomes redundant and the wrapper goes away.
