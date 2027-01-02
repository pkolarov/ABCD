# DDS Administrator and User Guide

This guide is the reference for administering DDS (Decentralized Directory Service). For the everyday jobs, step by step, read [DDS Start Here](DDS-Start-Here.md) first. This guide assumes that DDS is installed from a release package or built from source.

How to read the examples:

- On macOS and Linux run `dds`, `dds-node` and `dds-fido2` with `sudo` on an installed machine. On Windows use a PowerShell window opened as administrator.
- `dds` finds the installed node by itself. `--node-url` is needed only for another address.
- Examples with `curl http://127.0.0.1:5551/…` need a node whose `api_addr` is `127.0.0.1:5551`. An installed node listens on a socket or a named pipe instead. On Linux write `sudo curl --unix-socket /var/lib/dds/dds.sock http://localhost/…`, on macOS `sudo curl --unix-socket "/Library/Application Support/DDS/dds.sock" http://localhost/…`.
- `/opt/dds/data` stands for the data folder of the node. Installed nodes use `/var/lib/dds/node` (Linux), `/Library/Application Support/DDS/node-data` (macOS) and `C:\ProgramData\DDS\node-data` (Windows).

For background on how DDS works internally, see the [Developer Guide](DDS-Developer-Guide.md). For the formal specification, see the [Design Document](DDS-Design-Document.md).

---

## Table of Contents

1. [Concepts](#concepts)
2. [Creating a Domain](#creating-a-domain)
3. [Adding Nodes](#adding-nodes)
4. [Revoking a Node's Admission](#revoking-a-nodes-admission)
5. [Rotating a Node's Identity](#rotating-a-nodes-identity)
6. [Phase B: Epoch Key Management](#phase-b-epoch-key-management)
7. [Hardware-Bound Admission Keys](#hardware-bound-admission-keys)
8. [Single-File Provisioning](#single-file-provisioning)
9. [Connecting over HTTPS](#connecting-over-https)
10. [Adding an Android Phone](#adding-an-android-phone)
11. [Node Configuration Reference](#node-configuration-reference)
12. [Identity Generation](#identity-generation)
13. [Enrolling Users](#enrolling-users)
14. [Enrolling Devices](#enrolling-devices)
15. [Admin Bootstrap](#admin-bootstrap)
16. [Sessions and Authentication](#sessions-and-authentication)
17. [Groups and Trust](#groups-and-trust)
18. [Policy Management](#policy-management)
19. [Windows Deployment](#windows-deployment)
20. [macOS Deployment](#macos-deployment)
21. [Linux Deployment](#linux-deployment)
22. [Upgrading from 1.8.4](#upgrading-from-184)
23. [Monitoring and Diagnostics](#monitoring-and-diagnostics)
24. [Audit Log](#audit-log)
25. [Debugging](#debugging)
26. [Air-Gapped Sync (USB Stick / Courier)](#air-gapped-sync-usb-stick--courier)
27. [Security Reference](#security-reference)
28. [Troubleshooting](#troubleshooting)

---

## Concepts

### What is DDS?

DDS is a peer-to-peer replacement for centralized directory services like Active Directory. Every node carries a full replica of the directory and can authenticate users, evaluate policy, and issue sessions **completely offline**. When nodes reconnect, they converge automatically using CRDTs (conflict-free replicated data types).

### Key Terms

| Term | Definition |
|---|---|
| **Domain** | A cryptographic realm that nodes belong to (e.g. `acme.com`). Nodes from different domains cannot communicate. |
| **Node** | A machine running `dds-node`. Each node has a libp2p `PeerId` and must hold an admission certificate for its domain. |
| **Vouchsafe ID** | A self-verifying identity URN: `urn:vouchsafe:<label>.<base32-sha256-of-public-key>`. Cannot be spoofed. |
| **Token** | A cryptographically signed record. Types: `attest` (self-declare), `vouch` (endorse another), `revoke`, `burn`. |
| **Trust Graph** | The directed graph of vouch relationships. Policy decisions walk this graph to determine access. |
| **Admission Certificate** | A domain-key-signed certificate binding a `PeerId` to a domain. Required to join the network. |
| **Domain Key** | The Ed25519 keypair created at domain genesis. Used only to sign admission certificates. |

### How Nodes Communicate

Nodes use libp2p with three discovery mechanisms:

- **mDNS** — automatic zero-config discovery on the local network (enabled by default)
- **Bootstrap peers** — explicit multiaddr for known nodes (for cross-subnet or WAN)
- **Kademlia DHT** — distributed peer discovery and routing

All communication is encrypted with the Noise protocol. Protocol strings include the domain ID, so nodes from different domains reject each other at the handshake level.

---

## Creating a Domain

A DDS domain is created once, on the first node. This is called the **genesis ceremony**.

On an installed machine `sudo dds-bootstrap-domain` (macOS, Linux) or the DDS Console (Windows) does all of this section, see [DDS Start Here](DDS-Start-Here.md). The commands below are for setting up a node by hand.

### Basic Genesis

```bash
export DDS_DOMAIN_PASSPHRASE="strong-passphrase-here"
dds-node init-domain --name acme.com --dir ./acme
```

This creates two files:

| File | Purpose | Share? |
|---|---|---|
| `acme/domain.toml` | Public domain identity (name, ID, public key) | Yes — copy to all nodes |
| `acme/domain_key.bin` | Secret signing key (encrypted with passphrase) | No — keep on admin machine only |

### FIDO2-Protected Genesis

For higher security, protect the domain key with a hardware FIDO2 authenticator instead of a passphrase:

```bash
dds-node init-domain --name acme.com --dir ./acme --fido2
# Touch your security key twice when prompted; it asks for the PIN if the key needs one
```

With FIDO2 protection, every admission signing operation requires a physical touch of the authenticator. No passphrase is needed.

> **There is no spare key.** A domain key is bound to one security key. If that security key is lost, no machine can be added, renewed or blocked any more, and the domain has to be made again.

> **Requires:** `dds-node` built with `--features fido2`, as in every release package. `dds-node --version` then says `security keys: yes`.

`init-domain` never replaces a domain: a directory that already holds `domain.toml` or `domain_key.bin` is refused.

### Hybrid (Post-Quantum) Genesis

Hybrid (Ed25519 + ML-DSA-65 / FIPS 204) is the **default** for all new domains. No extra flag is needed — the basic `init-domain` command already produces a hybrid domain:

```bash
export DDS_DOMAIN_PASSPHRASE="strong-passphrase-here"
dds-node init-domain --name acme.com --dir ./acme
```

The output confirms the hybrid scheme:

```
Domain created:
  name:        acme.com
  id:          dds-dom:XXXXX
  pubkey:      aabb...
  pq_pubkey:   SHA-256 0123456789abcdef... (1952 bytes ML-DSA-65; the whole key is in domain.toml)
  domain.toml: acme/domain.toml (share with siblings)
  domain_key:  acme/domain_key.bin (keep secret)
  scheme:      v2 hybrid (Ed25519 + ML-DSA-65), the default
  protection:  passphrase (the value of DDS_DOMAIN_PASSPHRASE; without it the key is lost)
```

A hybrid domain advertises a `pq_pubkey` (1,952 B ML-DSA-65 public) in `domain.toml` and every `AdmissionCert` / `AdmissionRevocation` minted under it carries a 3,309 B `pq_signature` alongside the Ed25519 one. Sibling nodes refuse any cert or revocation that lacks the PQ component once the domain is hybrid, and the on-disk `domain_key.bin` uses format **v4** (plain) or **v5** (encrypted — `DDS_DOMAIN_PASSPHRASE` set) so the PQ secret survives a save/load round-trip.

> **Legacy (Ed25519-only) mode** — pass `--legacy` only for benchmark or regression-test fixtures that explicitly need the old v1/v2 path. Production deployments should never use `--legacy`.

> **`--fido2` is mutually exclusive with `--legacy`** — v3 (FIDO2-protected) is Ed25519-only today; v6 hybrid+FIDO2 is a future Phase A-3 follow-up.

### What Happens at Genesis

1. An Ed25519 keypair is generated for the domain (and an ML-DSA-65 keypair is generated alongside it by default)
2. A `DomainId` is derived: `dds-dom:<base32-sha256-of-public-key>` (the Ed25519 component defines `DomainId`, so a fleet upgrading from legacy to hybrid keeps the same ID)
3. The public half is written to `domain.toml` (with `pq_pubkey` populated in the default hybrid mode)
4. The secret half is encrypted and written to `domain_key.bin`

The on-disk format depends on the protection mode and passphrase:

| Format | Mode | Notes |
|---|---|---|
| **v1** | plain Ed25519 | `--legacy`, `DDS_DOMAIN_PASSPHRASE` unset — tests/benchmarks only |
| **v2** | encrypted Ed25519 | `--legacy`, `DDS_DOMAIN_PASSPHRASE` set — tests/benchmarks only |
| **v3** | FIDO2-encrypted Ed25519 | `--fido2` |
| **v4** | plain hybrid (Ed25519 + ML-DSA-65) | default, `DDS_DOMAIN_PASSPHRASE` unset |
| **v5** | encrypted hybrid | default, `DDS_DOMAIN_PASSPHRASE` set |

The domain ID is baked into all libp2p protocol strings, so every node in the domain must share this identity.

### Back up the domain

A complete backup has three parts: `domain_key.bin`, `domain.toml`, and what opens the key (the security key or the passphrase). Keep the last part in a different place than the two files.

- `domain_key.bin` exists only on the first machine and cannot be made again.
- `domain.toml` is the same file on every machine of the domain, in the data folder of the node. If it is lost on the first machine, copy it from another one.

How to go on after the first machine is lost is in [DDS Start Here, job 8](DDS-Start-Here.md#job-8-back-up-the-domain-key).

### Completing Genesis on the Anchor Node

After `init-domain` creates the domain key files, the anchor node needs its own libp2p keypair and an admission certificate signed by that domain key. Run these two commands on the same machine where you ran `init-domain`:

```bash
# Generate the node's persistent libp2p keypair.
# Prints the PeerId and kem_pubkey_hex (used for enc-v3 gossip).
dds-node gen-node-key --data-dir ./acme

# Issue a domain-signed admission cert for this node.
# Uses the domain key and p2p keypair already in ./acme.
export DDS_DOMAIN_PASSPHRASE="strong-passphrase-here"
dds-node self-admit --data-dir ./acme
```

`self-admit` options:

| Flag | Default | Description |
|---|---|---|
| `--data-dir <DIR>` | required | Directory containing `p2p_key.bin`, `domain_key.bin`, `domain.toml`, and where `admission.cbor` will be written |
| `--domain-key <FILE>` | `<data-dir>/domain_key.bin` | Override path to the domain secret key |
| `--domain <FILE>` | `<data-dir>/domain.toml` | Override path to the domain public identity |
| `--ttl-days <N>` | never expires | Embed an expiry timestamp (`now + N * 86400` seconds) in the cert |
| `--force` | false | Overwrite an existing `admission.cbor`; fails without this flag if the file is present |

Sample output:

```
Self-admission cert issued:
  domain:     acme.com (dds-dom:XXXXX)
  peer_id:    12D3KooWAbCdEf...
  issued_at:  1714086000
  expires:    never
  kem_pubkey: set
  cert_version: v1 (no admission key — run provision-admission-key first for v2)
  out:        acme/admission.cbor
```

The resulting `admission.cbor` proves to every peer that this node's `PeerId` was admitted to the domain by the domain key — the same trust anchor used for all other nodes. Unlike `admit` (which requires the admin to be on a separate machine), `self-admit` is only appropriate for the anchor node during genesis, when the domain key and the node key legitimately share one machine.

> **If you regenerate the domain key after `self-admit`**, the existing `admission.cbor` will no longer verify — run `self-admit --force` again with the new domain key. If you rotate the node's libp2p keypair later (`rotate-identity`), you must use `admit` from the admin machine to issue a new cert for the new PeerId; `self-admit` is a genesis-only convenience.

---

## Adding Nodes

Every node needs three things to join a domain:

1. **Its own libp2p keypair** (generated locally, never leaves the machine)
2. **An admission certificate** signed by the domain key
3. **A copy of `domain.toml`**

### Step 1: Generate the Node Key

On the new machine:

```bash
dds-node gen-node-key --data-dir ~/.dds
```

Output:
```
Node libp2p identity:
  data_dir:       /home/admin/.dds
  p2p_key:        /home/admin/.dds/p2p_key.bin
  peer_id:        12D3KooWAbCdEf...
  kem_pubkey_hex: aabbccdd1122...

Send the peer_id and kem_pubkey_hex to the domain admin to obtain an
admission cert.  The admin should pass --kem-pubkey <HEX> to `admit`
so that messages to this node are encrypted from the first connection on.
```

Record both `peer_id` **and** `kem_pubkey_hex`. Send both to whoever holds the domain key.

### Step 2: Issue an Admission Certificate

On the admin machine (where `domain_key.bin` lives):

```bash
export DDS_DOMAIN_PASSPHRASE="..."
dds-node admit \
    --domain-key ./acme/domain_key.bin \
    --domain ./acme/domain.toml \
    --peer-id 12D3KooWAbCdEf... \
    --kem-pubkey aabbccdd1122... \
    --out admission-newnode.cbor \
    --ttl-days 365
```

The `--kem-pubkey` flag embeds the peer's ML-KEM-768 public key into the
admission certificate so enc-v3 encrypted gossip activates immediately on
first connect. Omitting it is allowed (the peer falls back to an
`EpochKeyRequest` recovery path) but produces a warning and leaves enc-v3
coverage at 0% until a new cert is re-issued with the key.

Alternatively, `--kem-pubkey-path <FILE>` reads the hex from a file — useful
when scripting admission for many nodes.

The `--ttl-days` flag is optional. Without it, the certificate never expires. Machines that join with a `provision.dds` file get 365 days.

### Step 3: Deploy to the New Node

Copy to the new machine:
- `domain.toml` → `~/.dds/domain.toml`
- `admission-newnode.cbor` → `~/.dds/admission.cbor`

### Step 4: Write the Node Configuration

Create `dds.toml` on the new machine:

```toml
org_hash = "acme"
data_dir = "/home/admin/.dds"
trusted_roots = []

[network]
listen_addr = "/ip4/0.0.0.0/tcp/4001"
bootstrap_peers = []      # mDNS handles LAN; add peers for WAN
mdns_enabled = true
api_addr = "unix:/home/admin/.dds/dds.sock"   # Windows: "pipe:dds-api"

[domain]
name = "acme.com"
id = "dds-dom:XXXXX"       # from domain.toml
pubkey = "XXXXX"            # from domain.toml
pq_pubkey = "XXXXX"         # from domain.toml; required unless the domain was made with --legacy
admission_path = "/home/admin/.dds/admission.cbor"
```

Do not leave out `pq_pubkey`. Without it the node starts, but checks only the classical half of every certificate. Do not use `127.0.0.1:5551` as `api_addr` for a node you want to administer: over TCP the node cannot see who is calling and refuses admin commands.

Check the file before you start the node:

```bash
dds debug config dds.toml
```

It also checks the admission certificate the way the node does at start: made for this machine and this domain, signed by the domain, and not over.

### Step 5: Start the Node

```bash
dds-node run dds.toml
```

The node will:
1. Verify its admission certificate against the domain public key
2. Start the libp2p swarm
3. Discover peers via mDNS (and/or bootstrap peers)
4. Begin syncing directory state via gossip
5. Start the local HTTP API at `api_addr`

---

## Revoking a Node's Admission

Threat-model §1 / open item #4. Once an admission certificate has been
issued, the only way to disinvite that node from the domain is to issue
a domain-signed `AdmissionRevocation`. Revocations are permanent — to
re-admit the same physical machine, generate a fresh libp2p keypair on
it (`dds-node gen-node-key`) and issue a new admission cert for the new
PeerId.

You need the peer ID of the machine. `dds-node provision` and the setup of the
first machine show it and ask you to write it down; later `sudo dds-status`
(Windows: `dds status`) shows it on the machine itself. The list of devices
(`dds platform devices`) has names and URNs but no peer IDs. So keep a note with
the name and the peer ID of every machine.

### Step 1: Issue the revocation (admin machine)

```bash
dds-node revoke-admission \
  --domain-key ./acme/domain_key.bin \
  --domain ./acme/domain.toml \
  --peer-id 12D3KooW... \
  --reason "key compromise" \
  --out admission_revocation.cbor
```

The reason is not private. A node sends its revocation list (peer ID, time and
reason of each entry) to every program that connects to it and asks, also one
that is no member of the domain. On a node reachable from the internet that is
anyone. Do not put names or other private details in `--reason`.

### Step 2: Import it on one machine that stays in the domain

```bash
dds-node import-revocation \
  --data-dir /opt/dds/data \
  --in admission_revocation.cbor \
  [--config /etc/dds/node.toml]   # optional; without it: dds.toml in the data folder or the folder above
```

Restart DDS on this machine after the import. A running node read its
revocation list when it started, so until the restart it neither refuses
the revoked machine nor passes the entry on.

The other machines get the revocation by themselves when they next connect to
a machine that has it (up to 1024 entries at a time). They check every entry
against the domain key and store it. Where that would take too long, for
example on a machine that is rarely online, import the file there, too, and
restart DDS.

> **Import it on a node that stays in the domain.** A node that finds its
> own PeerId in the list refuses to start, so a machine cannot deliver its
> own revocation.

> **Phase B (`enc-v3`) side-effect:** On domains with `capabilities = ["enc-v3"]`,
> every node that ingests a new revocation immediately schedules an epoch key
> rotation (within a random 0–30 s jitter window, to prevent a broadcast storm).
> The rotation rolls a new 32-byte AEAD epoch key, persists it atomically to
> `epoch_keys.cbor`, and fans out a fresh `EpochKeyRelease` to all admitted peers
> — excluding the revoked peer.  This ensures the revoked node cannot decrypt
> gossip or sync traffic published after the rotation even if it retained the
> pre-rotation epoch key.  You can confirm the rotation occurred by watching the
> `dds_pq_rotation_total{reason="revocation"}` counter increment or by checking
> `dds pq status` and observing the `Current epoch_id` advance.

### Step 3: Verify the revocation landed

```bash
dds-node list-revocations --data-dir /opt/dds/data [--json] [--config /etc/dds/node.toml]
```

Sample output:

```
Admission revocation list:
  data_dir: /opt/dds/data
  file:     /opt/dds/data/admission_revocations.cbor
  domain:   acme (dds:domain:acme:...)
  entries:  1

  [0] peer_id:    12D3KooW...
      revoked_at: 1714086000
      reason:     key compromise
```

For scripting, pass `--json` to emit one object per entry on stdout
(suitable for `jq` / monitoring pipelines). Both modes load the store
under the same domain-pubkey verification gate as the runtime path —
entries that fail to verify (corrupt file, foreign-domain
contamination) are dropped before they appear in the output, so the
list always reflects what the running node would actually enforce.

---

## Rotating a Node's Identity

Threat-model §2 recommendation #3 / §8 open item #9. A node's
identity is its libp2p Ed25519 keypair stored at
`<data_dir>/p2p_key.bin`. Rotation is the right response to:

- A suspected compromise of the on-disk key file.
- Routine hygiene on a published rotation cadence.

The flow is two-touch: the operator runs `rotate-identity` locally,
the admin issues a fresh admission cert (and optionally revokes the
old PeerId), the operator imports the new cert and restarts. The
admin signature is intentionally manual — a compromised node must
not be able to renew its own admission.

### Step 1: Rotate the keypair (operator, on the node)

```bash
# Stop the node first (the running process keeps the OLD keypair in
# memory; restarting after rotation will pick up the new one).
sudo systemctl stop dds-node

# Optional but recommended: set the passphrase the node uses if its
# p2p_key.bin is encrypted, so rotate-identity can read the OLD
# PeerId before overwriting.
export DDS_NODE_PASSPHRASE='…'

sudo -E dds-node rotate-identity --data-dir /opt/dds/data
```

Sample output:

```
Rotated node libp2p identity:
  data_dir:    /opt/dds/data
  p2p_key:     /opt/dds/data/p2p_key.bin
  old_peer_id: 12D3KooWOldPeer…
  new_peer_id: 12D3KooWNewPeer…
  kem_pubkey_hex: 04ab7f…<2432 hex chars>…
  backup:      /opt/dds/data/p2p_key.bin.rotated.1714090000

The existing admission cert is now invalid (it was bound to the old peer id).
Before restarting the node, the admin must:

  1. Issue a fresh admission cert for the new peer id and ship it to this node:
       dds-node admit --domain-key <FILE> --domain <FILE> \
         --peer-id 12D3KooWNewPeer… --kem-pubkey 04ab7f…<2432 hex chars>… --out admission.cbor
     Then place admission.cbor at /opt/dds/data/admission.cbor.

  2. (Recommended) Revoke the old peer id so a stolen copy of the old keypair cannot rejoin:
       dds-node revoke-admission --domain-key <FILE> --domain <FILE> \
         --peer-id 12D3KooWOldPeer… --reason "identity rotated" --out old_revocation.cbor
     Import old_revocation.cbor with `import-revocation` on one machine and restart DDS there;
     the other machines get it when they next connect to it.

  3. Restart the node so the new identity takes effect.
```

> **Note:** `kem_pubkey_hex` is printed directly when `epoch_keys.cbor` exists on the node (created
> by `gen-node-key`). For older nodes without that file, rotate-identity instead prints a hint to
> run `gen-node-key --data-dir …` to retrieve it separately.

`rotate-identity` refuses to run if `p2p_key.bin` is missing
(redirects you to `gen-node-key`) or if the existing key is
encrypted but `DDS_NODE_PASSPHRASE` is not set. The backup file is
byte-identical to the pre-rotation key, so an operator who needs to
recover from a botched rotation can restore by renaming the
`p2p_key.bin.rotated.<timestamp>` file back over `p2p_key.bin`. Pass
`--no-backup` only when on-disk space is constrained or a separate
backup workflow is in use.

### Step 2: Issue the new admission cert (admin)

Capture both PeerIds from the rotation output and produce a fresh
admission cert plus the matching revocation:

```bash
# Copy kem_pubkey_hex from the rotate-identity output above.
# (If the node predates PQC, run gen-node-key first to generate epoch_keys.cbor
#  and retrieve the kem_pubkey_hex before running admit.)
dds-node admit \
  --domain-key ./acme/domain_key.bin \
  --domain ./acme/domain.toml \
  --peer-id 12D3KooWNewPeer… \
  --kem-pubkey 04ab7f…<2432 hex chars>… \
  --out admission.cbor

dds-node revoke-admission \
  --domain-key ./acme/domain_key.bin \
  --domain ./acme/domain.toml \
  --peer-id 12D3KooWOldPeer… \
  --reason "identity rotated" \
  --out old_revocation.cbor
```

### Step 3: Land the new cert + revocation and restart (operator)

```bash
# Drop the new admission cert in place over the old one.
sudo cp admission.cbor /opt/dds/data/admission.cbor

# Import the revocation locally so the rotated node refuses to start
# under its old identity if the backup ever gets restored by mistake.
# Connected nodes pass the revocation on to each other.
sudo dds-node import-revocation \
  --data-dir /opt/dds/data \
  --in old_revocation.cbor

sudo systemctl start dds-node
```

The node will verify the new admission cert against the freshly-
rotated PeerId at startup and refuse to start if the cert was
issued for the wrong PeerId — which is the safety property that
makes the manual admin signature load-bearing.

---

## Phase B: Epoch Key Management

On domains with `capabilities = ["enc-v3"]` (Phase B PQC), each node
holds a 32-byte AEAD epoch key used to encrypt gossip and sync payloads.
The following `dds pq` subcommands let operators inspect and control the
epoch key lifecycle.

### Check PQ status (`dds pq status`)

```bash
dds --data-dir /opt/dds/data pq status
```

Sample output:

```
DDS PQ Status
  Data dir:                 /opt/dds/data
  KEM pubkey hash (sha256:8): 3f1a9b2c4d5e6f70
  KEM pubkey size:          1216 bytes
  KEM pubkey (hex):         04ab3c…  (2432 hex chars)
  Current epoch_id:         7
  Cached peer releases:     4
  Cached peer certs:        5
    With pq_kem_pubkey:     5
    v3 coverage:            100.0%
```

Key fields:

| Field | Meaning |
|---|---|
| `KEM pubkey (hex)` | 1,216-byte hybrid X25519 + ML-KEM-768 public key — pass to `dds export --encrypt-to` on another node |
| `Current epoch_id` | Monotonically increasing epoch counter; advances on every rotation |
| `Cached peer releases` | Number of inbound publisher epoch keys held in the local store |
| `v3 coverage` | Fraction of admitted peers already running Phase B (have a KEM pubkey in their cert); must reach 100 % before enabling `enc-v3` on the domain |

Reads `epoch_keys.cbor` and `peer_certs.cbor` directly — no running
node required.

### List peer KEM pubkeys (`dds pq list-pubkeys`)

```bash
dds --data-dir /opt/dds/data pq list-pubkeys
```

Sample output:

```
Cached peer admission certs (3 total)
PEER_ID                                                       KEM  KEM_HASH (sha256:8)
12D3KooWAbc…                                                1216  3f1a9b2c4d5e6f70
12D3KooWDef…                                                1216  a1b2c3d4e5f60718
12D3KooWXyz…                                                none  -
```

Use this before flipping `enc-v3` on a domain to confirm every admitted
peer has a v3 admission cert carrying a KEM pubkey.  A `none` row means
that peer is still running an older node binary (v1/v2 cert) and will
not be able to decrypt enc-v3 gossip.

### Manual epoch key rotation (`dds pq rotate`)

```bash
dds pq rotate
# Epoch key rotation triggered.
```

The command finds the installed node by itself. For a node at another
address pass `--node-url`, for example `--node-url pipe:other-name`.

Sends `POST /v1/pq/rotate` to the running node, which immediately rolls
a new epoch key, persists it to `epoch_keys.cbor`, and fans out a fresh
`EpochKeyRelease` to all admitted peers.  Use this after a suspected
epoch-key compromise or as a proactive security measure.

Automatic triggers (no operator action needed):

| Trigger | `dds_pq_rotation_total` label | Notes |
|---|---|---|
| Scheduled cadence | `reason=time` | Every `epoch_rotation_secs` (default 24 h) |
| Admission revocation | `reason=revocation` | 0–30 s jitter to prevent broadcast storm |
| This command | `reason=manual` | Immediate |

---

## Re-encrypting Node Keys Under a New Passphrase

Use `dds-node rewrap-identity` to re-encrypt all secret files of a node
(`node_key.bin`, `p2p_key.bin`, and `admission_key.bin` and
`epoch_keys.cbor` when present) under a new (or first-time) `DDS_NODE_PASSPHRASE`
**without** generating a new Ed25519 keypair. The PeerId and admission
cert are unchanged, so **no admin involvement is required**.

This is the right tool for:

- Enabling at-rest encryption on a node that was provisioned without
  `DDS_NODE_PASSPHRASE` set (e.g., migrating to the sealed-passphrase
  setup on Linux, macOS, or Windows).
- Rotating the passphrase itself (e.g., after a TPM PCR policy change
  or a keychain entry recreation).

```bash
# Stop the node so the running process isn't holding the key files.
sudo systemctl stop dds-node          # systemd
# or: sudo rc-service dds-node stop  # OpenRC
# or: sudo launchctl unload ...       # macOS LaunchDaemon

# Set the new target passphrase (for TPM-sealed setup, capture from
# the seal helper; for macOS keychain, dds-keychain-seal prints it).
export DDS_NODE_PASSPHRASE='<new_passphrase>'

# If the keys are ALREADY encrypted under a DIFFERENT old passphrase,
# also set DDS_NODE_PASSPHRASE_OLD. If they are currently plaintext
# (v=1), omit DDS_NODE_PASSPHRASE_OLD.
# export DDS_NODE_PASSPHRASE_OLD='<old_passphrase>'

sudo -E dds-node rewrap-identity --data-dir /opt/dds/data

unset DDS_NODE_PASSPHRASE DDS_NODE_PASSPHRASE_OLD

# Restart. The service's unseal hook (TPM / Keychain) will supply
# DDS_NODE_PASSPHRASE automatically on every subsequent start.
sudo systemctl start dds-node
```

Sample output:

```
rewrap-identity complete:
  data_dir:     /opt/dds/data
  peer_id:      12D3KooWXxx…  (unchanged)
  files:        node_key.bin, p2p_key.bin, epoch_keys.cbor
  encryption:   encrypted (v=3 Argon2id)
  backups:      node_key.bin.bak, p2p_key.bin.bak, epoch_keys.cbor.bak

The node's PeerId and admission cert are unchanged.
Restart dds-node now. Until then it may still write files with the old passphrase.
The .bak files still open with the old passphrase (or no passphrase).
Delete them once the node has started.
```

A backup `<file>.bak` of every file is written first unless `--no-backup`
is passed. If one file cannot be written, all of them are put back and
nothing changes. The backups still open with the old passphrase, so delete
them once the node has started. If the command was interrupted, or version
1.8.4 or older left the node half-changed, run it again with the same two
passphrases. The per-platform sealed-passphrase runbooks
([Linux](../platform/linux/packaging/SEALED-PASSPHRASE.md),
[macOS](../platform/macos/packaging/SEALED-PASSPHRASE.md)) contain
the complete seal-then-rewrap procedure for each OS.

---

## Hardware-Bound Admission Keys

By default, each node's admission key is a software Ed25519 key stored in
`<data_dir>/admission_key.bin`.  An attacker who copies `p2p_key.bin` and
`admission.cbor` off disk can clone the node on different hardware.
Hardware-bound backends prevent this by making the private key
non-exportable — tied to the Apple Secure Enclave (macOS) or TPM 2.0
(Linux/Windows, Phase A3 pending).

This section covers the currently-available **software → Secure Enclave**
migration path for macOS nodes.  The TPM 2.0 path is identical in structure
but is blocked on Phase A3 hardware testing.  See
`docs/hardware-bound-admission-plan.md` for the full plan and migration guide.

### Step 1: Generate the Hardware-Bound Key

On the node machine (macOS only for Secure Enclave):

```bash
dds-node provision-admission-key --data-dir /opt/dds/data --backend secure-enclave
```

Sample output:

```
Admission key provisioned:
  data_dir:   /opt/dds/data
  backend:    secure-enclave (system keychain label: dds-node-admission)
  pubkey_hex: 02a1b2c3d4e5f60708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20

Send the pubkey_hex to the domain admin to obtain a v2 admission cert:
  dds-node admit --domain-key <FILE> --domain <FILE> \
    --peer-id <PEER_ID> --admission-pubkey 02a1b2c3... --out admission.cbor

Because you used --backend secure-enclave, also add to dds.toml:
  [network]
  admission_key_backend = "secure-enclave"

Without this config change the node will fall back to the software backend
on startup and sign with a different key than what was provisioned.

(Omit --admission-pubkey to issue a v1 cert; v1 certs skip hardware attestation)
```

The `pubkey_hex` is the SEC1-compressed P-256 public key (33 bytes = 66 hex characters,
starting with `02` or `03`).  Copy it for Step 2.  The command is idempotent —
running it a second time prints the existing key without generating a new one.

### Step 2: Issue a v2 Admission Certificate

On the **admin machine**, bind the hardware public key into the cert:

```bash
dds-node admit \
  --admission-pubkey 02a1b2c3d4...f0 \
  --domain-key /path/to/domain_key.bin \
  --domain /path/to/domain.toml \
  --peer-id 12D3KooW... \
  --out admission.cbor
```

Sample output:

```
Admission cert issued:
  domain:      acme.com (dds-dom:XXXXX)
  peer_id:     12D3KooWAbCdEf...
  issued_at:   1714086000
  expires:     never
  kem_pubkey:  set (1216 bytes)
  cert_version: v2 (hardware-bound admission key embedded)
  out:         /opt/dds/data/admission.cbor
```

Copy the resulting `admission.cbor` to the node and place it at
`<data_dir>/admission.cbor` (the node detects the new cert on restart).

### Step 3: Configure the Node to Use the Hardware Backend

Edit `<data_dir>/dds.toml` and add the backend field under `[network]`:

```toml
[network]
admission_key_backend = "secure-enclave"
```

Restart the node.  On startup it now loads the Secure Enclave key instead
of `admission_key.bin`.  The log line will say `admission_key_backend=secure-enclave`
rather than the WARNING about software-resident keys.

### Rotating the Admission Key

If the admission key is compromised (or as a scheduled rotation), generate a
new key and re-issue the cert in one pass:

```bash
# Stop the node first.
sudo launchctl unload /Library/LaunchDaemons/com.dds.node.plist   # macOS
# sudo systemctl stop dds-node   # Linux
```

**Software backend** (default): `rotate-admission-key` handles everything in one step:

```bash
dds-node rotate-admission-key --data-dir /opt/dds/data
# Default: backs up admission_key.bin → admission_key.bin.rotated.<timestamp>
# Add --no-backup to skip the backup.
```

The command prints the old and new public keys and the admin follow-up steps
(re-issue cert, restart node) — the same workflow as Step 2 above.

**Secure Enclave backend** (macOS): `rotate-admission-key` only rotates the
software key file. For a Secure Enclave key you must delete the existing
Keychain entry first, then re-provision:

```bash
# Step 1 — Delete the old SE private key from the system keychain.
# The key is stored as a kSecClassKey item with label "dds-node-admission".
# The macOS `security` CLI does not expose a delete-key subcommand for
# kSecClassKey items. Use one of:
#
#   a) Keychain Access.app:
#      Open the System keychain → select the "Keys" category →
#      find "dds-node-admission" → right-click → Delete.
#
#   b) Swift one-liner (no Xcode required, macOS 12+):
swift - <<'EOF'
import Security
let query: NSDictionary = [
    kSecClass: kSecClassKey,
    kSecAttrKeyClass: kSecAttrKeyClassPrivate,
    kSecAttrLabel: "dds-node-admission",
    kSecMatchLimit: kSecMatchLimitAll,
]
let status = SecItemDelete(query)
print(status == errSecSuccess || status == errSecItemNotFound
    ? "deleted (or already absent)"
    : "error: \(status)")
EOF

# Step 2 — Re-provision a new SE key with the same label.
dds-node provision-admission-key --data-dir /opt/dds/data --backend secure-enclave
```

After re-provisioning, follow the same cert-reissue and restart workflow as Step 2 above.

**TPM2 backend**: rotation is pending Phase A3 (not yet implemented).
Nodes configured with `admission_key_backend = "tpm2"` cannot use
`rotate-admission-key`; the TPM key must be replaced via the TPM
management tools once Phase A3 ships.

### Domain-Wide Migration Window

During rollout, nodes with old v1 certs (no `admission_pubkey`) can still
connect because `allow_v1_certs = true` (the default).  Once **every** node
has been migrated and restarted with a v2 cert, flip the flag in every node's
`dds.toml`:

```toml
[network]
allow_v1_certs = false
```

This enforces hardware-bound identity for all future H-12 admission
handshakes.  The v2 cert carries the admission public key; peers challenge
the new joiner to prove possession — a file copy without the hardware cannot
respond.

---

## Single-File Provisioning

For faster rollout, create a `.dds` provisioning bundle that contains everything a new node needs. On an installed machine `dds-enroll-admin` (macOS, Linux) and the DDS Console (Windows) make it for you.

### Create the Bundle

On the admin machine, after genesis:

```bash
dds-node create-provision-bundle --dir ./acme --org acme --out provision.dds --config ./dds.toml
```

`--config` names the `dds.toml` of this machine, so that the bundle carries the first admin. Make the bundle after the first admin exists: machines that join with a bundle without an admin trust nobody. The command prints a fingerprint; compare it on the new machine. The bundle contains the locked domain key, so delete the copies when you are done.

### Provision a New Node

Copy `provision.dds` to the new machine (USB stick, SCP, etc.), then:

**macOS:**
```bash
sudo dds-node provision /Volumes/USB/provision.dds
```

**Windows (admin cmd):**
```cmd
dds-node.exe provision --no-start E:\provision.dds
powershell -ExecutionPolicy Bypass -File "C:\Program Files\DDS\bin\Enroll-DdsDevice.ps1"
```

Or double-click the `.dds` file.

**Linux:**
```bash
sudo dds-node provision ./provision.dds
```

On macOS and Linux this single command:
1. Shows the fingerprint of the bundle and asks whether it matches
2. Opens the domain key (touch the security key or type the passphrase)
3. Generates a node key and signs its certificate, valid for 365 days
4. Writes `dds.toml`
5. Starts the node, registers the machine and starts the policy agent

At the end it shows the peer ID of the machine. Write it down next to the name of the machine: it is needed to block the machine if it is lost.

The bundle is checked before anything from it is shown. A changed or damaged file is refused.

If it ends with "setup is NOT finished", do what the message says and then run `sudo dds-node provision --resume`.

**Where the other machines are.** The bundle names the address of the machine
that makes it: the `advertise_addrs` of `--config`, or else what it listens on
(with the address it uses to reach the network when it listens on all of them),
and the peer ID of its admission certificate, followed by that machine's own
`bootstrap_peers`. `provision` writes
them into the new machine's `bootstrap_peers`, so it connects outwards and only
the machines named there have to accept TCP connections. The addresses are signed
with the rest of the bundle (version 6, or 7 with a name or a WebSocket address);
DDS 1.8.4 and older cannot read such a bundle.

| Option of `create-provision-bundle` | What it does |
|---|---|
| `--peer-address <ADDRESSES>` | Name these instead, separated by commas, for example the public address of a router that forwards the port: `/ip4/203.0.113.7/tcp/4001/p2p/<peer ID>`. A name works only in an HTTPS address, such as `/dns4/dds.example.com/tcp/443/wss/p2p/<peer ID>`. |
| `--no-address` | Name none, for new machines with 1.8.4 or older. |

To have machines connect on another port, for example 443, set `listen_addr` to
`/ip4/0.0.0.0/tcp/443` on the first machine, restart DDS, and make the bundle
again. That traffic is not HTTPS: a proxy or a firewall that inspects it can still
stop it. For that, connect over HTTPS.

**Over HTTPS.** Nodes can talk over WebSocket on TLS, usually on port 443,
through a reverse proxy or a tunnel. See
[Connecting over HTTPS](#connecting-over-https). DDS 1.9.0 and older refuse a
bundle that names such an address.

**Renewing.** Both the certificate and the registration of a machine end after 365 days. `dds status` warns 60 days before.

| Command, on the machine itself | What it does |
|---|---|
| `sudo dds-node provision --renew <file>.dds` | New certificate, valid for 365 days. A longer end of the old certificate is kept; `--ttl-days <N>` sets another length. In the last 60 days of the registration it also registers the machine again. |
| `sudo dds-node provision --resume` | Finishes an interrupted setup. In the last 60 days of the registration it registers the machine again. |

A new registration gives the machine a new ID (URN). The old entry stays on the device list until its own date. If policies name the old ID, the command lists them and asks first; in a script add `--yes` to `--resume`. Change these policies to the new ID. The tags and the organization unit are kept when you renew before the end; afterwards they are not known any more and the machine gets the tag `auto-provisioned`. On Windows register the PC again with `Enroll-DdsDevice.ps1`.

Both commands open sealed node keys by themselves (TPM, Keychain, DPAPI). See also [DDS Start Here, job 9](DDS-Start-Here.md#job-9-renew-before-the-365-days-end).

> **Hybrid (Z-1 Phase A) domains:** when the source `domain.toml`
> advertises `pq_pubkey`, `create-provision-bundle` emits a **v4**
> `.dds` bundle (`dds-bundle-v4|` signing prefix folds the hybrid
> pubkey into the SHA-256 fingerprint and the Ed25519 signature),
> and `provision` writes `pq_pubkey` into both the new node's
> `domain.toml` and `[domain].pq_pubkey` of `dds.toml` so the
> provisioned node starts as a v2-hybrid verifier. A v1 (Ed25519-
> only) source domain still produces a byte-identical v3 bundle.
> `provision` refuses to load any v1..v3 bundle that smuggles a
> `domain_pq_pubkey` field — the version-distinct signing prefix
> would let the field slip past the v3 signature check otherwise.

The `--no-start` flag stops after writing the files, so that you can review the configuration first. `sudo dds-node provision --resume` then does the rest:

```bash
sudo dds-node provision bundle.dds --no-start
sudo dds-node provision --resume
```

---

## Connecting over HTTPS

For networks that block TCP 4001. Nodes talk over WebSocket on TLS, usually on
port 443. The nodes' own encryption (Noise) and the admission check run inside
it, so a proxy or tunnel that ends TLS cannot read or change what the nodes say.
It does see who connects, when, and how much.

One machine that the others can reach (the *anchor*) takes the connections. The
others only connect to it. DDS 1.9.0 and older cannot connect this way, so
update the machines first.

### The anchor behind a proxy or tunnel

The proxy or tunnel program runs on the anchor itself. The node listens with
plain WebSocket on the loopback address, and the proxy serves HTTPS under a
name. In `[network]` of `dds.toml` (`node.toml` on Windows):

```toml
[network]
listen_addr = "/ip4/0.0.0.0/tcp/4001"                   # machines that use TCP stay connected
extra_listen_addrs = ["/ip4/127.0.0.1/tcp/8443/ws"]     # the proxy connects here
advertise_addrs = ["/dns4/dds.example.com/tcp/443/wss"] # what others dial
```

Without TCP at all: `listen_addr = "/ip4/127.0.0.1/tcp/8443/ws"` and no
`extra_listen_addrs`. Check the file with `dds debug config <file>`, then restart
DDS. Bundles of `create-provision-bundle --config` and join files of
`admit-device` name `advertise_addrs`, so make them after this change. The node
adds its own peer ID to the address.

### What to forward, and what never

| | |
|---|---|
| Forward | HTTPS on your name to the WebSocket listener (`127.0.0.1:8443` above), path `/`. Nothing else. |
| Never | The local API (`api_addr`). The packages use a socket or a pipe; a node set up by hand listens on `127.0.0.1:5551`. A proxy connects from the loopback address, so with `trust_loopback_tcp_admin = true` everyone who reaches the proxy would be an administrator, and some reads are answered even without that. |
| Never | The metrics listener (`metrics_addr`). |
| Not needed | TCP 4001. It is not HTTP. |

Do not put a login page, a browser check or Cloudflare Access on the name: a
node cannot answer them. Anyone who reaches the name can read the domain's
revocation list, with the reasons given to `revoke-admission --reason`.

### Limits: the proxy has to count callers

All connections through a proxy come from the proxy's address, so the node cannot
tell one caller from another. Its own limits are:

- A connection that has not set up its encryption within 10 seconds is dropped,
  and one that has not shown an admission certificate within 45
  (`unadmitted_peer_timeout_secs`).
- At most 256 connections are being set up at once
  (`[network.connection_limits] max_pending_incoming`; 64 on a node without a
  WebSocket listener).
- At most 256 connections of machines that have not been admitted before are open
  (`max_established_incoming`).

A single caller that keeps opening connections can fill the last two. While as
many connections are being set up as the limit allows, no new one gets in,
members included; the last limit does not stop machines that have been admitted
before. **So limit the connections per client address in the proxy or tunnel.**
Machines and phones behind one router share an address: allow each address at
least as many connections as you have devices there. Such a limit does not stop
an attacker who has many addresses.

### Idle timeouts

Connected members exchange something at least every 60 seconds. The proxy must
leave a connection open through a longer silence than that. nginx closes after
60 seconds by default, which is too short. A connection that is cut is made
again: a machine tries each of its `bootstrap_peers` every 30 seconds while it
is not connected to it.

### nginx

```nginx
# in the http { } block
limit_conn_zone $binary_remote_addr zone=dds_open:10m;
limit_req_zone  $binary_remote_addr zone=dds_new:10m rate=2r/s;

server {
    listen 443 ssl;
    server_name dds.example.com;
    ssl_certificate     /etc/letsencrypt/live/dds.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/dds.example.com/privkey.pem;

    location = / {
        limit_conn dds_open 50;                 # open at once, per client address
        limit_req  zone=dds_new burst=50 nodelay;
        proxy_pass http://127.0.0.1:8443;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
    }
    location / { return 404; }
}
```

### Caddy

Caddy gets the certificate itself, passes WebSocket through and does not close a
silent connection.

```caddy
dds.example.com {
    handle / {
        reverse_proxy 127.0.0.1:8443
    }
    handle {
        respond 404
    }
}
```

Caddy has no limit per client address of its own. Set one in the firewall, for
example on Linux:

```bash
sudo iptables  -I INPUT -p tcp --syn --dport 443 -m connlimit --connlimit-above 50 --connlimit-mask 32 -j REJECT --reject-with tcp-reset
sudo ip6tables -I INPUT -p tcp --syn --dport 443 -m connlimit --connlimit-above 50 --connlimit-mask 64 -j REJECT --reject-with tcp-reset
```

Keep the two lines with your other firewall rules, so that they are there after a
restart.

### Cloudflare Tunnel

No port has to be open to the internet: `cloudflared` connects outwards. The name
must be in a zone of your Cloudflare account.

```bash
cloudflared tunnel login
cloudflared tunnel create dds
cloudflared tunnel route dns dds dds.example.com
```

`config.yml` (the tunnel ID and the credentials file are printed by `create`):

```yaml
tunnel: <tunnel ID>
credentials-file: /etc/cloudflared/<tunnel ID>.json
ingress:
  - hostname: dds.example.com
    service: http://127.0.0.1:8443
  - service: http_status:404
```

```bash
cloudflared tunnel --config /etc/cloudflared/config.yml run dds
```

Copy the credentials file to the path named in `config.yml`, and run
`cloudflared` as a service so that it starts with the computer. WebSockets must
be switched on for the zone (they are by default). Add a rate limiting rule for
the name, counted by client address. Cloudflare closes a WebSocket that stays
silent for a while and may restart its servers at any time; the exchange every 60
seconds and the automatic reconnect cover both.

### Without a proxy

The node ends TLS itself. It needs a certificate for the name others dial, and a
restart after the certificate is renewed. There is no limit per client address
unless the firewall has one.

```toml
[network]
listen_addr = "/ip4/0.0.0.0/tcp/443/wss"
tls_cert_path = "/etc/dds/tls/fullchain.pem"
tls_key_path = "/etc/dds/tls/privkey.pem"
advertise_addrs = ["/dns4/dds.example.com/tcp/443/wss"]
```

The service must be allowed to use port 443 and to read the two files.

### The other machines

A machine that only connects needs the address in `bootstrap_peers`:

```toml
[network]
bootstrap_peers = ["/dns4/dds.example.com/tcp/443/wss/p2p/<peer ID of the anchor>"]
```

New machines get it from a bundle made with `create-provision-bundle --config`
after `advertise_addrs` was set.
`dds status` on the anchor shows its peer ID. With a certificate from your own
authority, also set `tls_extra_ca_path` to that authority on each machine; a
bundle does not carry it (a phone's join file does). Machines behind a web proxy
that needs `CONNECT` are not supported.

In a domain that has computers already: update them all, then give each one the
`bootstrap_peers` line and restart DDS, and only then take TCP 4001 away from the
anchor.

---

## Adding an Android Phone

A phone does not take a `provision.dds` bundle: that holds the domain key. It
makes its own keys and asks the computer that has the domain key. That computer
needs a DDS version newer than 1.9.0.

1. **Phone.** Choose **Join an existing DDS domain** and send the request file
   (`.ddsreq`) to the computer.
2. **Computer**, in the folder with the file:

   ```powershell
   # Windows, PowerShell as administrator
   & "C:\Program Files\DDS\bin\dds-node.exe" admit-device .\<name>.ddsreq --config "C:\Program Files\DDS\config\node.toml" --out .\<name>.ddsjoin --peer-address /ip4/<computer IP>/tcp/4001/p2p/<peer ID>
   ```

   ```bash
   # Linux
   sudo dds-node admit-device ./<name>.ddsreq --config /var/lib/dds/dds.toml --out ./<name>.ddsjoin --peer-address /ip4/<computer IP>/tcp/4001/p2p/<peer ID>
   # macOS
   sudo dds-node admit-device ./<name>.ddsreq --config "/Library/Application Support/DDS/dds.toml" --out ./<name>.ddsjoin --peer-address /ip4/<computer IP>/tcp/4001/p2p/<peer ID>
   ```

3. **Compare the peer ID.** Before signing, the command shows the `peer_id` in
   the request file and asks. Type `yes` only if the phone shows the same one
   below its request file. The request file is not signed: another ID means it
   was changed on the way. Where there is no terminal to ask at, give the
   phone's ID with `--peer-id`, or nothing is signed.
4. Send the `.ddsjoin` file to the phone and open it there. The phone shows a
   code. Confirm on the phone only if it is the code the command printed.

| Option of `admit-device` | What it does |
|---|---|
| `--config <FILE>` | Required. The `dds.toml` of this computer's node. |
| `--out <FILE>` | Required. The join file to write. |
| `--peer-id <ID>` | The peer ID the phone shows. The command refuses a request file with another one, and does not ask. |
| `--peer-address <ADDRESS>` | Where the phone connects to, besides `advertise_addrs` of `--config`. May be given several times. Leave it out when `advertise_addrs` is set (see [Connecting over HTTPS](#connecting-over-https)); no installer sets it. |
| `--domain-key <FILE>`, `--domain <FILE>` | Default: `domain_key.bin` and `domain.toml` in the node's data directory. |
| `--ttl-days <N>` | How long the phone's certificate is valid. Without it: no end. A phone cannot renew a certificate; it has to leave the domain and join again. |

The join file holds no secrets: the phone's certificate, the domain's public
keys, the first administrators, the addresses and, if `--config` names one, the
certificate authority of `tls_extra_ca_path`.

Write the phone's peer ID down next to its name. A lost phone is locked out like
any machine, with `revoke-admission` (see [Revoking a Node's
Admission](#revoking-a-nodes-admission)).

The phone's node listens on nothing; it only connects out. To move a phone to a
new address, it has to leave the domain and join again with a new join file.

---

## Node Configuration Reference

The `dds.toml` file controls all node behavior.

### Top-Level Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `org_hash` | string | required | Organization identifier for gossip topic partitioning |
| `data_dir` | path | `~/.dds` | Storage directory for database, keys, and certs |
| `trusted_roots` | string[] | `[]` | Vouchsafe URNs of trust anchors for policy evaluation |
| `bootstrap_admin_urn` | string | _unset_ | Vouchsafe URN of the bootstrap admin. When set, this admin can vouch for any purpose; non-bootstrap admins must hold a `dds:admin-vouch:<purpose>` capability vouch from the bootstrap admin. Persists across restarts. |
| `identity_path` | path | `<data_dir>/node_key.bin` | Path to the node's Vouchsafe signing identity |
| `expiry_scan_interval_secs` | int | `60` | Seconds between expired-token sweep runs. Must be > 0. |
| `unanchored_identity_ttl_days` | int | `30` | **R1 (2026-10-13)** — days an identity may stay *unanchored* (no effective vouch from anyone with a chain to a trusted root) before its plain / user-auth attestations and vouches are pruned from this node, hourly. The clock starts at the identity's first token or at the revocation / expiry of its last vouch, whichever is later, so an offboarded user keeps their record for this long after offboarding, while a self-enrolled user nobody vouches within this period is removed however many tokens it keeps issuing and must re-enroll. Revocation records of pruned tokens are kept, so a pruned token that is replayed later is refused, not restored. Trusted roots, the bootstrap admin, the node's own identity, device-join identities and identities carrying any other document type are never pruned. Tokens older than this from an issuer no vouch claims are also refused at ingest, so pruned material does not return via anti-entropy. `0` disables both. |
| `self_update_apply` | bool | `true` | **Phase D.6** — whether the node should apply inbound `DdsSelfUpdateDocument` update manifests. When `false`, the node still ingests and propagates the manifest (so opted-in peers receive it) but logs "self-update available, apply disabled by config" and skips the install step. Set to `false` for air-gapped or regulated deployments that maintain their own change-control pipeline. When `true` (default), the node evaluates the rollout policy (Phase D.3): `Staged` rollouts use `SHA-256(PeerId \|\| JTI) mod 100` for deterministic canary cohort assignment; `Pinned` rollouts apply only when the installed version matches the allow-list; `Halt` blocks all pending updates. When the rollout decision is `ApplyNow`, the node fetches the artifact, verifies its SHA-256 and OS-vendor signature (Phase D.4), stages it to a SYSTEM-only DACL cache, and invokes the platform-native installer (`msiexec /quiet` on Windows, `installer -pkg` on macOS). |

### `[network]` Section

| Field | Type | Default | Description |
|---|---|---|---|
| `listen_addr` | multiaddr | `/ip4/0.0.0.0/tcp/4001` | libp2p listen address: TCP, WebSocket (`.../ws`) or WebSocket over TLS (`.../wss`). Empty, and no `extra_listen_addrs`: listen nowhere and only connect out. See [Connecting over HTTPS](#connecting-over-https). |
| `extra_listen_addrs` | multiaddr[] | `[]` | More listen addresses, for example TCP and a WebSocket side by side |
| `advertise_addrs` | multiaddr[] | `[]` | How others reach this node, for example `/dns4/dds.example.com/tcp/443/wss`. Written into provisioning bundles instead of the listen address; the node adds its peer ID |
| `tls_cert_path`, `tls_key_path` | path | _unset_ | Certificate chain and key (PEM, no passphrase) for `/wss` listen addresses. Only when the node ends TLS itself. Read at start |
| `tls_extra_ca_path` | path | _unset_ | A certificate authority (PEM) to trust when dialing `/wss` addresses, besides the public ones built into the program |
| `bootstrap_peers` | multiaddr[] | `[]` | Explicit peer addresses for WAN or cross-subnet |
| `mdns_enabled` | bool | `true` | Enable mDNS for LAN auto-discovery |
| `heartbeat_secs` | int | `5` | Gossipsub heartbeat interval |
| `idle_timeout_secs` | int | `60` | Close idle peer connections after this duration |
| `connection_limits.max_pending_incoming` | int | `64`, or `256` with a WebSocket listener | Incoming connections that may be in setup at once. See [Limits](#limits-the-proxy-has-to-count-callers). |
| `api_addr` | string | `127.0.0.1:5551` when the line is missing. The packages write `unix:/var/lib/dds/dds.sock` (Linux), `unix:/Library/Application Support/DDS/dds.sock` (macOS) and `pipe:dds-api` (Windows) | Local HTTP API bind. See **HTTP API transport** below. |
| `allow_legacy_v1_tokens` | bool | `false` | Accept legacy pre-canonical-CBOR token envelopes on ingest. Turn on briefly during a domain-wide v1 → v2 cutover. |
| `allow_v1_certs` | bool | `true` | Accept inbound H-12 admission requests from peers that carry a v1 cert (no `admission_pubkey`). Keep `true` during the software→hardware admission key migration window; flip to `false` once every node in the domain has been re-admitted with a v2 cert. See `docs/hardware-bound-admission-plan.md §9`. |
| `fresh_identity_budget_per_day` | int | `1000` | **R1 (2026-10-13) — identity-flood budget.** How many *fresh* identities (issuers this node has never seen a token from) one peer may introduce per 24 h that are still unanchored after `fresh_identity_grace_secs`. Real onboarding anchors its identities within minutes, so they stop counting; throw-away identities minted by a hostile node never do. Over budget: a gossip publisher is **quarantined for 24 h** (disconnected, refused admission, its messages dropped and not relayed; audit action `peer.identity-flood`, log line names the `dds-node revoke-admission` command to remove it for good) and a sync responder is **throttled** (further fresh identities from it dropped until its window resets — never disconnected, because an honest node may be relaying material it accepted before the flood was caught). `0` disables. |
| `fresh_identity_grace_secs` | int | `3600` | **R1** — seconds a fresh identity has to become anchored before it counts against the budget. |
| `fresh_identity_hard_cap_per_day` | int | `50000` | **R1** — hard ceiling on fresh identities (anchored or not) one peer may introduce per 24 h. Raise it before an unusually large bulk import; `0` disables. |
| `unanchored_token_budget_per_day` | int | `5000` | **R1 follow-up (2026-10-13 review, finding 3) — unanchored token quota.** How many tokens from *unanchored* issuers (identities with no effective vouch) one peer may deliver per 24 h, counted per gossip publisher or sync responder. The identity budget bounds how many throw-away identities a peer can introduce; this bounds how much each of them can publish, which the identity budget alone did not (a known identity was free). Legitimate unanchored traffic is a few self-enrollment tokens per new user; anchored identities are never charged. Over the quota the outcome is the same as for the identity budget: a gossip publisher is quarantined, a sync responder throttled. `0` disables. |
| `unanchored_token_bytes_per_day` | int | `16777216` | **R1 follow-up** — bytes of tokens from unanchored issuers one peer may deliver per 24 h, same accounting as `unanchored_token_budget_per_day`. `0` disables. |
| `metrics_addr` | string | _unset_ | Optional Prometheus text exposition listener (e.g. `127.0.0.1:9495`). Unset by default so existing deployments do not open a second port without opt-in. Recommended value in cluster: `127.0.0.1:9495` plus a TLS sidecar for off-host scrape. See `docs/observability-plan.md`. |
| `admission_key_backend` | `"software"` \| `"secure-enclave"` \| `"tpm2"` | `"software"` | Which backend backs the node's admission key at startup. After running `dds-node provision-admission-key --backend secure-enclave`, set this to `"secure-enclave"` so the node loads the macOS Secure Enclave key instead of `admission_key.bin`. `"tpm2"` is pending Phase A3. |

#### HTTP API transport (H-7)

`api_addr` dispatches on scheme:

| Scheme | Transport | Peer auth |
|---|---|---|
| `127.0.0.1:<port>` | loopback TCP (legacy; for hand-made test nodes) | none — the caller is `Anonymous` and is refused on admin endpoints unless `trust_loopback_tcp_admin = true` |
| `unix:/path/to/dds.sock` | Unix domain socket | `getpeereid` / `SO_PEERCRED` → uid/gid/pid |
| `pipe:<name>` | Windows named pipe (resolves to `\\.\pipe\<name>`); **Windows MSI default since A-2 (2026-04-25)** | `GetNamedPipeClientProcessId` + token-user SID |

The UDS / named-pipe paths expose a concrete `CallerIdentity` to the
admin middleware and the device-binding helper, so admin endpoints can
be gated on uid / SID and the device-scoped endpoints (`/v1/*/policies`,
`/v1/*/software`, `/v1/*/applied`, `/v1/windows/claim-account`) admit only
the principal an administrator bound to the device URN through
`POST /v1/admin/device-binding` (F2 of the 2026-09-07 security review; the
earlier trust-on-first-use binding is gone). Agents running as root /
LocalSystem, or as a UID / SID listed in `unix_admin_uids` /
`windows_admin_sids`, are admin callers and need no binding.

**Windows MSI deployments** ship pipe-first by default since **A-2
(2026-04-25)**: `node.toml` is generated with `api_addr = 'pipe:dds-api'`
and `[network.api_auth] trust_loopback_tcp_admin = false`, the Auth
Bridge reads `HKLM\SOFTWARE\DDS\AuthBridge\ApiAddr = pipe:dds-api`, and
the Policy Agent's `appsettings.json` has `NodeBaseUrl = "pipe:dds-api"`.
A hand-installed dev/test deployment that does not provision the
registry value still falls back to TCP loopback via `DdsNodePort`
(legacy behaviour preserved).

**Linux / macOS deployments** listen on a Unix socket: the packages write
`api_addr = "unix:…"` into `dds.toml`. Only a node set up by hand without an
`api_addr` line listens on TCP `127.0.0.1:5551`, and it refuses admin
commands there.

**The `dds` CLI** finds the installed node by itself: the socket on Linux and
macOS, `pipe:dds-api` on Windows. For a node at another address pass
`--node-url` or set `$DDS_NODE_URL`. It accepts `unix:<socket>`,
`pipe:<name>` (Windows only) and `http(s)://…`.

### `[network.api_auth]` Section (H-6 / H-7 / M-8)

| Field | Type | Default | Description |
|---|---|---|---|
| `trust_loopback_tcp_admin` | bool | `false` | Admit `Anonymous` (TCP) callers to admin endpoints. For test nodes only; prefer a `unix:` or `pipe:` address. |
| `unix_admin_uids` | uint[] | `[]` | Additional UIDs admitted on admin endpoints over UDS (`0` and the service UID are always admitted). |
| `windows_admin_sids` | string[] | `[]` | Primary user SIDs admitted on admin endpoints over the named pipe. `S-1-5-18` (LocalSystem) is always admitted. |
| `node_hmac_secret_path` | path | _unset_ | Per-install HMAC secret used to sign every HTTP response body with `X-DDS-Body-MAC`. The Windows Auth Bridge verifies this to defeat the H-6 challenge-substitution attack. See **Provisioning the response-MAC secret** below. |
| `strict_device_binding` | bool | `false` | Refuse `Anonymous` (TCP) callers on device-scoped reads and writes. Flip on alongside `trust_loopback_tcp_admin = false`. |

##### Provisioning a device binding (F2)

A policy agent that does not run as an admin caller must be bound to its
device URN by an administrator before it can read device-scoped policy or
post applied reports. Nothing binds a device automatically any more.

```bash
# Linux / macOS
sudo dds platform bind-device --device-urn urn:vouchsafe:... --uid 998
# Windows, as administrator
dds platform bind-device --device-urn urn:vouchsafe:... --sid S-1-5-21-...
# --replace moves a device that belongs to another account
```

The command is a wrapper around `POST /v1/admin/device-binding`. `200`
returns `{"outcome":"established"}` (or `"unchanged"` when the same
principal was already bound). `409` with `device_already_bound` means the
URN is bound to a different principal, which is never replaced silently.
To move it on purpose, use `--replace` (in the request `"replace": true`);
the answer is then `{"outcome":"replaced"}`.

**S4 (2026-09-08 follow-up review):** upgrading a node from a pre-S4 build
makes every binding that already existed on disk non-authoritative — those
entries may have been established by the old trust-on-first-use behavior
(potentially by an attacker, not an administrator) and are no longer
trusted for read/write authorization. An administrator must re-provision
each device via the same `POST /v1/admin/device-binding` call above; doing
so cleanly replaces the stale/legacy entry (`"established"`) rather than
returning `409`.

##### Provisioning the response-MAC secret

The MSI installer runs a `CA_GenHmacSecret` custom action that generates
the file at install time. To provision manually (e.g. on Linux/macOS
or in a dev loop):

```bash
dds-node gen-hmac-secret --out /var/lib/dds/node-hmac.key
# then set:
#   network.api_auth.node_hmac_secret_path = "/var/lib/dds/node-hmac.key"
# and distribute the same file to the Windows Auth Bridge
# (HKLM\SOFTWARE\DDS\AuthBridge\HmacSecretPath).
```

The file is a fresh 32-byte random key with `0o600` permissions on
Unix.

| Flag | Purpose |
|---|---|
| `--force` | Overwrite an existing secret (use for manual rotation). |
| `--keep-existing` | Silently no-op if the file already exists. Passed by the MSI `CA_GenHmacSecret` custom action on reinstall/repair so the node and Auth Bridge stay in sync. Not intended for direct operator use. |

##### Windows Auth Bridge registry knobs (`HKLM\SOFTWARE\DDS\AuthBridge`)

The Auth Bridge service reads its config from the registry. The MSI
provisions all keys at install time; operators can override per-host:

| Value | Type | MSI default | Purpose |
|---|---|---|---|
| `ApiAddr` | REG_SZ | `pipe:dds-api` | Full URL forwarded to the bridge's HTTP client. Recognised schemes mirror `api_addr`: `pipe:<name>` (preferred), `http://host:port`. **A-2 (2026-04-25)**: when set, this wins over `DdsNodePort`; empty falls back to `http://127.0.0.1:<DdsNodePort>` for legacy compatibility. Must point at the same target as the node's `api_addr`. |
| `DdsNodePort` | REG_DWORD | `5551` | Legacy TCP-only fallback port; only consulted when `ApiAddr` is empty. |
| `HmacSecretPath` | REG_EXPAND_SZ | `%ProgramData%\DDS\node-hmac.key` | Path to the H-6 response-MAC secret. Empty = MAC verification disabled (transition-only); unreadable = service refuses to start. |
| `DeviceUrn` | REG_SZ | _unset_ | Optional pin for the device URN used in enrolled-user lookups. |
| `RpId` | REG_SZ | `dds.local` | FIDO2 relying-party ID used when a key is registered and for a first sign-in. A key that is already registered keeps the ID it was registered with. |
| `FilterBuiltInProviders` | REG_DWORD | `0` | Hide other Credential Providers when DDS is configured. |
| `AllowPasswordFallback` | REG_DWORD | `1` | Allow the password-tile fallback when the FIDO2 path fails. |

A matching client knob lives in the Policy Agent's
`appsettings.json`: `DdsPolicyAgent.NodeBaseUrl`. The MSI ships
`pipe:dds-api`; flip to TCP only when reverting the cutover.

### `[domain]` Section

| Field | Type | Default | Description |
|---|---|---|---|
| `name` | string | required | Human-readable domain name |
| `id` | string | required | `dds-dom:<base32>` domain identifier |
| `pubkey` | string | required | Hex-encoded 32-byte Ed25519 domain public key |
| `pq_pubkey` | string | `""` (absent) | Hex-encoded 1,952-byte ML-DSA-65 public key. Populated automatically by `init-domain` (hybrid mode default). When non-empty, nodes reject any admission cert or revocation that lacks the ML-DSA-65 component — leaving it out is a security downgrade. When `domain.toml` in the data folder has the key and this file does not, the node warns at start, in `dds status` and in `dds debug config`. Copy it from `domain.toml`. |
| `capabilities` | array of strings | `["enc-v3"]` | Domain capability tags. `"enc-v3"` enables Phase B per-message encrypted gossip and sync (publishers wrap payloads in a hybrid ML-KEM-768 AEAD envelope; receivers reject plaintext). Set to `[]` to disable enc-v3 for benchmarks or legacy-fleet compatibility; unrecognised tags are ignored. |
| `admission_path` | path | `<data_dir>/admission.cbor` | Path to the admission certificate |
| `audit_log_enabled` | bool | `false` | Whether old audit entries may be removed. The node records events in both cases. With `false` nothing is ever removed and the two limits below have no effect. |
| `audit_log_max_entries` | int | `0` (unlimited) | Most audit entries to keep; the oldest are removed on the next sweep. Needs `audit_log_enabled = true`. |
| `audit_log_retention_days` | int | `0` (no age limit) | Oldest age of audit entries in days; older ones are removed on the next sweep. Needs `audit_log_enabled = true`. |
| `max_delegation_depth` | int | `5` | Maximum vouch chain depth (root → admin → sub-admin → user = depth 3). Bounds trust graph traversal; chains longer than this are rejected. |
| `enforce_device_scope_vouch` | bool | `false` | (M-7) When `true`, a device's self-attested `tags` / `org_unit` are only honoured for policy or software scoping if a trusted root has also vouched for the device with purpose `dds:device-scope`. Flip on once all enrolled devices have been vouched. |
| `allow_unattested_credentials` | bool | `false` | Accept FIDO2 credentials with `fmt = "none"` (no attestation). **Dev/test only** — each unattested enrollment is logged at WARN. Do not set in production. |
| `require_user_verification_for_account_claim` | bool | `false` | Refuse a Windows account claim (`POST /v1/windows/claim-account`) and a Linux PAM account authorization unless the session was minted from an assertion whose authenticator reported user verification (PIN / biometric). The Credential Provider requests UV as *discouraged*, so touch-only keys satisfy the default; flip on where MFA at logon is mandatory. Added for the 2026-09-07 security review. |
| `epoch_rotation_secs` | int | `86400` (24 h) | Phase B PQC epoch key rotation interval in seconds. The node rolls a new 32-byte AEAD epoch key and re-emits `EpochKeyRelease` to admitted peers on this cadence. Shorter values increase rekeying overhead; longer values widen the window if an epoch key is compromised. Must be > 0. |
| `fido2_allowed_aaguids` | list of UUID strings | `[]` (any AAGUID accepted) | Phase 1 of [`fido2-attestation-allowlist.md`](fido2-attestation-allowlist.md). When non-empty, enrollment rejects any FIDO2 credential whose AAGUID is not in the list. Each entry is a canonical UUID or a 32-char bare hex string. Unparseable entries make the node refuse to start. |
| `fido2_attestation_roots` | array of tables `{ aaguid, ca_pem_path }` | `[]` (no per-AAGUID strict mode) | Phase 2 of [`fido2-attestation-allowlist.md`](fido2-attestation-allowlist.md). Per-AAGUID PEM trust roots. For any listed AAGUID, enrollment requires `attStmt.x5c` and validates the chain to one of the certs in `ca_pem_path`. The leaf's `id-fido-gen-ce-aaguid` extension must match the authData AAGUID. Use `[[domain.fido2_attestation_roots]]` table-array entries in TOML. |

### Example: Minimal Config

```toml
org_hash = "acme"

[network]
api_addr = "unix:/opt/dds/dds.sock"   # Windows: "pipe:dds-api"

[domain]
name = "acme.com"
id = "dds-dom:4z2vjf6zjk3j3xkwcu58ftwks61uyd4a"
pubkey = "a1b2c3d4e5f6..."
pq_pubkey = "c1d2e3f4..."   # from domain.toml; required unless the domain was made with --legacy
```

### Example: Full Config

```toml
org_hash = "acme"
data_dir = "/opt/dds/data"
trusted_roots = ["urn:vouchsafe:root-admin.4z2vjf6zjk3j3xkwcu58ftwks61uyd4a"]
expiry_scan_interval_secs = 30

[network]
listen_addr = "/ip4/0.0.0.0/tcp/4001"
bootstrap_peers = [
    "/ip4/10.0.1.10/tcp/4001/p2p/12D3KooWXyz...",
    "/ip4/10.0.1.11/tcp/4001/p2p/12D3KooWAbc..."
]
mdns_enabled = true
heartbeat_secs = 5
idle_timeout_secs = 120
api_addr = "unix:/opt/dds/dds.sock"   # Windows: "pipe:dds-api"
# Optional Prometheus textual exposition listener (observability-plan.md
# Phase C). Default is unset so existing deployments do not open a
# second port without an opt-in. Recommended in-cluster value is
# 127.0.0.1:9495 plus a TLS sidecar for off-host scrape.
metrics_addr = "127.0.0.1:9495"

[domain]
name = "acme.com"
id = "dds-dom:4z2vjf6zjk3j3xkwcu58ftwks61uyd4a"
pubkey = "a1b2c3d4e5f6..."
pq_pubkey = "c1d2e3f4..."   # from domain.toml; required unless the domain was made with --legacy
admission_path = "/opt/dds/data/admission.cbor"
audit_log_enabled = true          # false: old entries are never removed
audit_log_max_entries = 100_000   # 0 = unlimited
audit_log_retention_days = 90     # 0 = no age limit
# Uncomment to disable enc-v3 encrypted gossip (default enabled):
# capabilities = []
# Uncomment to tune Phase B PQC epoch key rotation interval (default 24 h):
# epoch_rotation_secs = 86400
```

### Environment Variables

| Variable | Purpose |
|---|---|
| `DDS_DOMAIN_PASSPHRASE` | Opens the passphrase-protected domain key for every command that needs it, including `provision` and `dds export`. On a terminal the `dds-node` commands ask for the passphrase when it is not set. With sudo, export it first and write `sudo --preserve-env=DDS_DOMAIN_PASSPHRASE dds-node ...`. Do not write the passphrase after `sudo`: every user of the machine could read it in the list of processes. |
| `DDS_NODE_PASSPHRASE` | Encrypts/decrypts all secret files of the node |
| `DDS_NODE_URL` | Address of the node for `dds`, when it is not the installed one |
| `DDS_REQUIRE_ENCRYPTED_KEYS` | Fail-closed gate. When set to a truthy value (`1`, `true`, `yes`, case-insensitive), `dds-node` refuses to write any plaintext key blob to disk: the node identity (`node_key.bin`), the libp2p key (`p2p_key.bin`), and the domain key (`domain_key.bin` v=1 / v=4 plain hybrid). The save returns an error and writes nothing — operators must supply `DDS_NODE_PASSPHRASE` / `DDS_DOMAIN_PASSPHRASE` (or use `--fido2`) before re-running. Default off so dev workflows that intentionally write plaintext keep working; production deployments turn it on alongside the passphrase env vars. |
| `DDS_NODE_ALLOW_PLAINTEXT_DOWNGRADE` | Escape hatch for dev/testing — allows `identity_store::save` to overwrite an encrypted node-key blob with a plaintext one when `DDS_NODE_PASSPHRASE` is empty. Off by default; set to `1` to override the M-14 sticky-marker guard. |
| `RUST_LOG` | Controls log verbosity (e.g. `info`, `debug`, `dds_node=debug`) |

---

## Identity Generation

`dds identity` provides offline utilities for creating and inspecting Vouchsafe IDs. No running node is required.

### Generate an identity (`dds identity create`)

```bash
# Classical Ed25519 identity
dds identity create alice
# Generated classical (Ed25519) identity:
#   URN:    urn:vouchsafe:alice.4z2vjf6zjk3j3xkwcu58ftwks61uyd4a
#   Scheme: Ed25519
#   PubKey: 32 bytes

# Hybrid post-quantum identity (Ed25519 + ML-DSA-65)
dds identity create alice --hybrid
# Generated hybrid (Ed25519+ML-DSA-65) identity:
#   URN:    urn:vouchsafe:alice.4z2vjf6zjk3j3xkwcu58ftwks61uyd4a
#   Scheme: hybrid
#   PubKey: 1984 bytes
```

The URN printed is a self-verifying identifier derived from the public key (see **Vouchsafe ID** in Concepts). DDS commands take it wherever they ask for a URN.

> **`--hybrid` requires the `pq` feature.** Standard release builds include it. If you see `Error: hybrid crypto requires the 'pq' feature`, rebuild with `--features pq`.

> **Key material is not persisted by this command.** `dds identity create` prints the URN and exits — it does not write a key file. For enrollment flows that need long-lived credentials, use FIDO2 via `dds enroll user` or `dds-node admit`.

### Inspect a URN (`dds identity show`)

Decode a Vouchsafe URN back to its components without contacting a node:

```bash
dds identity show urn:vouchsafe:alice.4z2vjf6zjk3j3xkwcu58ftwks61uyd4a
# Identity:
#   Label: alice
#   Hash:  4z2vjf6zjk3j3xkwcu58ftwks61uyd4a
#   URN:   urn:vouchsafe:alice.4z2vjf6zjk3j3xkwcu58ftwks61uyd4a
```

Useful for verifying that a URN is well-formed before passing it to an enrollment or policy command.

---

## Enrolling Users

Users are enrolled via FIDO2/passkey attestation. Each enrollment creates a `UserAuthAttestation` token that binds a FIDO2 credential to a Vouchsafe identity. It is valid for 365 days.

To enrol a person, use one of these. They handle the security key for you:

| System | Tool |
|---|---|
| macOS, Linux | `sudo dds-user` → "Enrol a new person", or `sudo dds-fido2 new-user --label alice --display-name "Alice Smith"` |
| Windows | DDS Console → "Create a user account / manage policy" → step 2, or the DDS icon next to the clock |

The API and CLI below are for tools that talk to the security key themselves.

### Via HTTP API

```bash
curl -X POST http://127.0.0.1:5551/v1/enroll/user \
  -H "Content-Type: application/json" \
  -d '{
    "label": "alice",
    "credential_id": "<base64-credential-id>",
    "attestation_object_b64": "<base64-attestation-object>",
    "client_data_hash_b64": "<base64-client-data-hash>",
    "rp_id": "acme.com",
    "display_name": "Alice Smith",
    "authenticator_type": "cross-platform"
  }'
```

Response:
```json
{
  "urn": "urn:vouchsafe:alice.4z2vjf6zjk3j3xkwcu58ftwks61uyd4a",
  "jti": "...",
  "token_cbor_b64": "..."
}
```

A security key that is already registered is refused with `409 already_enrolled` and `existing_urn`. Send `"allow_duplicate": true` to register it again on purpose. The key of a person whose access was removed can be registered again without it.

### Via CLI

`dds enroll user` wraps the same endpoint. The b64 arguments come from a
WebAuthn registration ceremony; the CLI is used for scripting and testing.

```bash
dds enroll user \
    --label alice \
    --credential-id <base64-credential-id> \
    --attestation-object <base64> \
    --client-data-hash <base64> \
    --rp-id acme.com \
    --display-name "Alice Smith" \
    --authenticator-type cross-platform
```

> **Challenge-bound enrollment (A-1, recommended).** The example above
> runs the legacy path. To close WebAuthn §7.1 step 9 at enrollment, run
> `dds enroll challenge` first, perform the registration ceremony over the
> returned challenge, then add `--challenge-id <id>` and
> `--client-data-json <base64 of the raw clientDataJSON>` to the command.
> When both are supplied the node consumes the challenge atomically and
> verifies `type`/`origin`/`challenge`. Omitting both keeps the legacy
> no-challenge behaviour. `dds admin setup` accepts the same two flags.

### Enrollment Flow (Windows Credential Provider)

On Windows with the DDS Credential Provider installed:

1. User clicks the DDS tile on the logon screen
2. The Credential Provider triggers the Auth Bridge service
3. Auth Bridge calls the Windows WebAuthn API
4. User touches their FIDO2 key
5. The attestation is sent to the local `dds-node` at `/v1/enroll/user`
6. The signed `UserAuthAttestation` propagates to all peers via gossip

### Re-enrollment

A registration lasts one year. In its last 60 days the same security key can be registered again; before that it is refused with `already_enrolled`. The person gets a new URN: approve it, and change `claim_subject_urn` in account policies to the new URN. `dds cp enrolled-users` shows the date of everybody whose access ends within 60 days or has ended.

A user can enroll additional FIDO2 credentials (e.g. a backup key). Each enrollment creates a separate attestation with its own URN, so each one needs its own approval. Both credentials remain valid for authentication.

### Cross-platform enrollment and the `hmac-secret` requirement

A user can be enrolled from **any** node — including macOS/Linux via
`dds-fido2 new-user` — and the resulting `UserAuthAttestation` replicates
to every peer, so they will appear on a Windows logon screen. But whether
they can actually *log in* to Windows depends on a property of the
credential that is fixed **at registration time and can never be added
afterwards**: the CTAP2 `hmac-secret` extension.

Why it matters: Windows logon needs a real password for LSA, so DDS keeps
the account password in a per-machine vault
(`C:\ProgramData\DDS\vault.dat`, DPAPI machine-scope, never replicated)
sealed with AES-256-GCM whose key is the authenticator's `hmac-secret`
output used **directly, with no KDF** (`DdsAuthBridge/CredentialVault.cpp`).
The extension makes the authenticator mint a per-credential `CredRandom`
during `MakeCredential`; there is no CTAP command to add it later.

Consequences:

- A credential registered **without** `hmac-secret` yields no HMAC output
  at assertion time, and the Auth Bridge rejects the logon with
  *"This key cannot protect a Windows password (it has no hmac-secret
  support)."* — **after** `/v1/session/assert` has already succeeded. DDS-level auth passes and
  Windows still refuses, which looks like a Windows fault rather than a
  registration mistake. The only remedy is registering a **new**
  credential on the same key.
- Therefore `dds-fido2 new-user` requests `hmac-secret`, matching the
  Windows enrollment path (`DdsTrayAgent/EnrollmentFlow.cpp`:
  `true /*hmacSecret - must be enabled at create time*/`).
- `dds-fido2 admin-setup` deliberately does **not** request it (mirroring
  `AdminFlow.cpp`) — admins mint vouches, they never unseal a vault.

With `hmac-secret` present, no Windows-side enrollment is needed at all:
in first-logon **claim mode** the Auth Bridge generates the password,
creates the local account (`NetUserAdd`), and seals the vault using the
HMAC from the *live* logon assertion. See
[Windows First Account Claim](#windows-first-account-claim) for the
remaining prerequisites (a `dds:session` vouch, a published claim policy,
and a Workgroup-joined host).

#### How `dds-fido2` picks a User-Verification route

Admin vouches require UV (see the note under
[Admin Bootstrap](#admin-bootstrap)), and CTAP2 offers two routes to it.
`dds-fido2` reads `authenticatorGetInfo`'s `options` map (no touch
needed) and uses whichever the key actually offers:

| Key reports | Route used | Prompt |
|---|---|---|
| `uv = true` (e.g. `bioEnroll` fingerprint keys) | on-authenticator UV — **no PIN involved** | "verify on your key" |
| `clientPin = true` | PIN protocol | asks for the PIN |
| `clientPin = false`, no `uv` | — | offers to set a PIN first |
| neither | none available | warns that vouches will be rejected |

The `uv` option is checked **first**, because some biometric keys do not
implement `clientPin` at all — reading only `clientPin` would wrongly
conclude such a key cannot do UV. This rests on a CTAP2 subtlety worth
knowing when reading the client code: requesting built-in UV means
leaving the request's `uv: true` in place, whereas supplying a PIN
*replaces* it. The two routes are mutually exclusive per ceremony, so
asking for a PIN on a biometric-only key forfeits UV entirely — and the
resulting vouch is rejected server-side.

---

## Guided lifecycle management (DDS Console)

The Windows DDS Console (`DdsConsole.ps1`, installed to `C:\Program Files\DDS\bin`) is the recommended front end for the day-to-day identity lifecycle. Every management action follows the same **bulletproof** pattern:

1. **Journal first.** Before the security-key touch, the console writes a small journal file under `C:\ProgramData\DDS\wizard-journal\<flow>.json`. If the console crashes or is closed between the touch and the confirmation, the next launch of the Manage page detects the journal and either re-confirms the change or tells the operator the action may not have finished (re-running any of these flows is safe — they are idempotent).
2. **Sign with the admin key.** The change is minted by `dds-enroll-user.exe` under a FIDO2 **user-verified** (PIN/biometric) admin assertion.
3. **Confirm replication.** After the node accepts the change, the console calls `GET /v1/replication/confirm?jtis=<jti>` (see [Confirming replication](#confirming-replication)) and does not report success until at least one **other** node has proven it holds the new token — or, if no peer is currently connected, it says so explicitly and notes the change is committed locally and will sync when a peer connects.

Reach these flows from the Console's **Service status** page ("View status / open Tray Agent"):

- **Users & Policy…** — create a Windows account for an enrolled person (register key → approve → publish), the existing guided 1→5 flow. The approval step now confirms the approval vouch replicated before moving on.
- **Manage people & admins…** — the lifecycle surface described below.
- **Leave domain…** — decommission this machine (see [Leaving a domain](#leaving-a-domain-decommission)).

### Approving a user

An enrolled user cannot open a session until an admin **approves** (vouches for) them with the default purpose `dds:session`. In the Console this is the "Approve" step; on macOS and Linux it is `sudo dds-user` or `sudo dds-fido2 vouch --subject-urn <user-urn> --purpose dds:session`. The approval ends after 365 days. It is a `Vouch` token signed by the admin's persisted key; it **replicates to every node** so the user can sign in on any machine in the domain, not just the one where the ceremony ran.

### Removing a user (offboarding)

**Manage people & admins… → select the person → Remove access (offboard).** On macOS and Linux: `sudo dds-user`, or `sudo dds-fido2 revoke-vouch --subject-urn <user-urn>`.

Offboarding revokes the admin's `dds:session` vouch(es) for the user. Mechanically the Console runs `dds-enroll-user.exe --revoke-vouch --subject-urn <user-urn>`, which posts to `POST /v1/admin/revoke-vouch`. The node:

- mints a `Revoke` token (signed by the persisted admin key) for each of **this admin's** vouches for the subject and gossips them so peers apply the revocation too;
- returns any **foreign** vouches — grants issued by a *different* admin that this admin cannot revoke (trust-graph rule H-1: only the issuing admin can revoke its own vouch). The Console names the other admin; that admin must run the same offboarding to fully remove access. If only other admins approved the person, the answer is `409 nothing_to_revoke` with those approvals in `foreign`. If the same security key is still approved under another entry, `same_key_still_approved` names it; offboard that entry too.

What offboarding does and does not do:

- **Does:** stop *new* sign-ins across the domain (the revoked vouch no longer grants `dds:session`, so session issuance fails everywhere the revocation has replicated); hide the user's logon tile (the Credential Provider reads `GET /v1/enrolled-users`, which excludes fully-revoked users by default — the Console's "Show removed people" checkbox adds `?include_revoked=1`; on the CLI use `dds cp enrolled-users --all`).
- **Does not:** recall already-issued session tokens. Sessions are stateless bearer tokens capped at 24 h, so a session minted just before offboarding stays valid until it expires. For an immediate lock-out, also revoke the machine's admission or disable the Windows account.
- **Does not:** delete the person's Windows account or profile. Use a `Local account` policy with `action: Delete`/`Disable` (Users & Policy → Author any policy) if you also want the OS account removed.

### Adding and removing administrators

**Manage people & admins…** lists the domain's administrators (trusted roots). **Renew my admin rights…** renews the administrator of this PC for another year, see [How long an admin lasts](#where-admins-can-vouch-from-machine-bound-signing-keys).

- **Make this person an admin** vouches the chosen person for the privileged purpose `dds:admin`. Before it is signed, the full admin ID is shown. Compare every character with the ID on the new admin's own machine; the answer *No* is preselected. The same question is asked by `sudo dds-user` on Linux and macOS. When that vouch replicates, every node promotes the subject into its trusted-root set automatically (the node reconciles trusted roots against the replicated trust graph — no manual `node.toml` edit on each machine). The new admin can approve only on a machine that holds an admin signing key of theirs, see [Where admins can vouch from](#where-admins-can-vouch-from-machine-bound-signing-keys). Somebody who only registered a key to sign in cannot approve anybody, even as admin: an ID that can is made with **Make THIS PC able to approve…** (below) or, on Linux and macOS, with `sudo dds-user`.
- **Make THIS PC able to approve…** registers another administrator on a PC that has none. It creates the file `.bootstrap` in the node's data folder and runs `dds-enroll-user.exe --admin-request`, which sends `POST /v1/admin/request`. The node keeps the new admin's signing key, publishes the registration and removes the file. The new ID has **no rights** until an administrator makes it an admin as above. It is refused on a PC that keeps the key of an administrator who can still approve.
- **Remove admin rights** revokes *your* `dds:admin` vouch for that admin; nodes demote the subject when the revocation arrives. As with user offboarding, if another admin also vouched them `dds:admin`, that admin must revoke theirs too. People whom only this admin approved, and permissions to publish that only this admin gave, stop to count everywhere until another admin approves them. A removed admin stays in the list as removed and can be promoted again. The **founding (bootstrap) admin cannot be removed here** — its authority is anchored in `trusted_roots` and `bootstrap_admin_urn` in each node's configuration, not a vouch; rotate or re-bootstrap the domain to change the anchor.

> **Note on brownfield domains.** Cross-node admin promotion/demotion works because identity tokens (enrollments, approvals, admin vouches, and their revocations) now replicate via gossip like policy tokens always have. On a domain first provisioned before this change, run one admin ceremony (any approve/offboard) on each node, or restart the nodes, so their trusted-root sets reconcile against the replicated graph.

### Confirming replication

`GET /v1/replication/confirm?jtis=a,b,c` asks the node to probe its currently-connected, admitted peers over the existing anti-entropy sync protocol and report which of the listed token JTIs each peer already holds. The response:

```json
{ "admitted_connected": 2,
  "confirmed_jtis": ["revoke-abc123"],
  "results": [ { "peer_id": "12D3Koo…", "present_jtis": ["revoke-abc123"], "complete": true, "error": null } ] }
```

- `admitted_connected: 0` — no other node was reachable to ask. The change is durably committed on this node and will replicate when a peer connects; it is **not** a failure.
- A JTI in `confirmed_jtis` has been independently verified present on at least one other node.
- A per-peer result with `error` set and `complete: false` is **inconclusive**, not a denial — typically the encrypted (enc-v3) payloads from that peer could not be decrypted yet because the epoch-key exchange is still in flight. The probe triggers the key exchange as a side effect, so a retry a few seconds later normally resolves it. A JTI missing from `confirmed_jtis` means "not proven present", never "proven absent", unless every probed peer answered with `complete: true` and no `error`.

On the command line: `sudo dds debug confirm-replication --jti <id>`.

> **Encrypted gossip (enc-v3) and the admission cert's KEM pubkey.** When `enc-v3` is active every node encrypts gossip and sync under its epoch key, and epoch keys are delivered encapsulated to the *recipient's* `pq_kem_pubkey` from its admission cert. A cert issued without a KEM pubkey therefore leaves that node unable to decrypt anything its peers send — replication looks dead even though the mesh and admission handshake succeed.
>
> **`enc-v3` is on by default and is independent of the domain's signing key.** A `[domain]` block that omits `capabilities` opts into `["enc-v3"]`, so even a **legacy non-hybrid domain** (Ed25519-only, no `pq_pubkey`) encrypts its gossip — the per-node ML-KEM epoch keypair exists regardless of the domain key. Such a domain still needs cert KEM pubkeys. To run plaintext gossip instead, set `capabilities = []` under `[domain]` in each node's config and restart.
>
> Current builds repair a missing (or stale) KEM pubkey automatically: at startup, whenever `enc-v3` is active, the node attaches its own live KEM pubkey to its admission cert and persists it; peers pick it up at the next handshake. Provisioning and bootstrap also embed the KEM pubkey up front. If a fleet mixes in older builds that lack the self-repair, upgrade every node — the self-repair only runs on the fixed build, so **all** nodes must be upgraded for full bidirectional replication (a node whose cert still lacks a KEM pubkey cannot be sent its peers' epoch keys). As a manual fallback, re-issue the cert with `dds-node admit --kem-pubkey <hex>` (the hex is printed by `gen-node-key`).

The probe rides the sync protocol with no wire change, so it works even when peers run an older build.

## How the lifecycle affects FIDO2 security keys

**Short answer: you do not have to manage anything on the authenticator itself.** Setting up or tearing down domains, admins, and users never writes to, or needs to erase, credentials stored on a FIDO2 key.

Why:

- **DDS credentials are non-resident (non-discoverable).** Every enrollment path (self-enrollment, admin "register a new person", admin setup) calls the Windows WebAuthn API with `bRequireResidentKey = FALSE`. The credential is *not* stored on the authenticator — the credential ID handed back is a self-contained wrapped-key blob that the key can re-derive on demand. So a security key holds **no per-domain or per-account state** for DDS login, and there is nothing occupying its limited resident-credential slots.
- **Removing access is a server-side trust change, not a key operation.** Offboarding a user, removing an admin, or decommissioning a machine revokes tokens in the trust graph and replicates the revocation. The authenticator-side credential still *exists* (it always did — it lives in the key's master secret, not a slot), but any assertion it produces is rejected because the vouch chain backing it is revoked. Nothing needs to be, or can be, deleted from the key by DDS.
- **A departing person keeps their key; that is fine.** Because DDS stores no secrets from your domain on the key, a former user's authenticator is not a residual credential you must reclaim. If the *person* wants to wipe their key (e.g. it was enrolled elsewhere too), that is an optional, user-initiated **authenticator factory reset** performed outside DDS (Windows Settings → Sign-in options → Security Key → Reset, or the vendor tool). DDS neither requires nor performs it.
- **Lost or stolen key.** Offboard the affected identity (revoke its vouches) and, if the person is still active, re-enroll them with a new key — enrollment adds a *separate* attestation, so multiple keys per person are supported and retiring one is just a revoke of that credential's grant. There is no authenticator-side cleanup step.

The DDS credential-provider/auth-bridge stack has no code to enumerate or delete credentials from an authenticator (no CTAP `authenticatorCredentialManagement`, no WebAuthn platform-credential deletion), by design — non-resident credentials give it nothing to manage.

---

## Leaving a domain (decommission)

**View status → Leave domain…** wipes this machine's DDS domain identity (node key, `domain.toml`/`domain_key.bin`, admission cert) and stops the three services, returning the machine to an un-provisioned state so it can be uninstalled or re-join a different domain. Windows accounts already created on the PC are **not** deleted.

**If this machine holds the domain key** (`domain_key.bin`), leaving deletes it here. Without that key nobody can revoke a node or make new provision bundles for the domain again, and it cannot be recreated. The page therefore requires two things before **Leave domain / wipe state** becomes available:

1. **Save a copy of the domain key…** copies `domain_key.bin` and `domain.toml` into a new folder at a place you choose, for example a USB stick, and checks the copy. Folders that DDS deletes when leaving or uninstalling are refused. The copy still needs the passphrase or FIDO2 key that protects the domain key, so keep that too.
2. A separate tick box confirms that the copy is in a safe place and that the key may be deleted here.

**Revoking this machine.** Until it is revoked, other nodes keep trusting its peer id, at most until its admission cert expires. If the domain key is on this machine, tick **"Also sign a revocation of this machine"**. The Console signs the revocation before the wipe (with a passphrase-protected key it asks for the passphrase in a new window) and saves it next to the copy of the domain key as `revocation-<COMPUTERNAME>.cbor`, with instructions in `READ-ME-revocation.txt`.

The signed file has no effect until you import it on **one other machine that is still in the domain** and restart DDS there. From that machine it spreads to the others. On Windows, in PowerShell as administrator:

```powershell
& "C:\Program Files\DDS\bin\dds-node.exe" import-revocation `
    --data-dir "C:\ProgramData\DDS\node-data" `
    --config   "C:\Program Files\DDS\config\node.toml" `
    --in       ".\revocation-PC1.cbor"
Restart-Service DdsNode -Force
```

`READ-ME-revocation.txt` has the same commands for Linux and macOS. Do not take `domain_key.bin` to that machine.

If the domain key lives elsewhere, the revocation cannot be signed here. After leaving, the page shows this machine's peer id and the `dds-node revoke-admission` command to run on the machine that holds the key (see [Revoking a Node's Admission](#revoking-a-nodes-admission)).

If the copy or the requested signing fails, nothing is deleted. If the wipe itself does not finish, the page says so and its log lists what is left.

On macOS and Linux: `sudo dds-domain` → "Decommission this node". To confirm, type `WIPE`, or the name of the domain on the machine with the domain key.

- **Linux:** the command behind it is `sudo dds-purge-node-identity`. DDS stays installed, so the machine can join again. In scripts use `--force`, and on the machine with the domain key additionally `--delete-domain-key`.
- **macOS:** the menu item runs `sudo dds-uninstall`, which removes DDS completely. `sudo dds-uninstall --keep-data` removes only the programs.

Admin signing keys that were made on the machine are deleted. Accounts that DDS made stay, but DDS does not manage them any more. The other machines keep the machine in their list until its registration ends.

---

## Enrolling Devices

Devices are enrolled to bind a machine identity to the directory. The setup tools do this for you: `dds-bootstrap-domain` and `dds-node provision` on macOS and Linux, `Enroll-DdsDevice.ps1` and the DDS Console on Windows. A registration is valid for 365 days; how to renew it is in [Provision a New Node](#provision-a-new-node). The commands below are for other tools. `dds platform devices` lists the registered devices.

```bash
curl -X POST http://127.0.0.1:5551/v1/enroll/device \
  -H "Content-Type: application/json" \
  -d '{
    "label": "win11-pc",
    "device_id": "DDS-WIN-PC-001",
    "hostname": "WIN11-PC",
    "os": "Windows 11",
    "os_version": "24H2",
    "tags": ["windows", "engineering"]
  }'
```

Response:
```json
{
  "urn": "urn:vouchsafe:win11-pc.7k3mf9...",
  "jti": "...",
  "token_cbor_b64": "..."
}
```

### Via CLI

```bash
dds enroll device \
    --label win11-pc \
    --device-id DDS-WIN-PC-001 \
    --hostname WIN11-PC \
    --os "Windows 11" \
    --os-version 24H2 \
    --tag windows --tag engineering
```

Use `--tag` multiple times to attach several tags. Optional fields
`--tpm-ek-hash` and `--org-unit` are accepted for devices that report
TPM EK attestation or belong to an organizational unit.

The device URN is used to scope policy queries (e.g. "what policies apply to this device?").

---

## Admin Bootstrap

The first admin on a freshly-provisioned domain must be created by a
special bootstrap path that does not require an existing vouching admin.
After that, every further admin or user vouch is a normal signed
`vch:vouch` token.

### First admin (`dds admin setup`)

Run this **once per domain**, on the first node, with a security key plugged in:

| System | Command |
|---|---|
| macOS, Linux | `sudo dds-enroll-admin` |
| Windows | DDS Console → "Start a new DDS domain" asks for it at the end, or DDS icon next to the clock → Admin Setup |
| node set up by hand | `sudo dds-fido2 admin-setup --label <name>` |

Before the first admin is set up, an empty file named `.bootstrap` must exist
in the data folder of the node; otherwise the node answers
`setup_not_opened`. The packaged setup scripts create it, so run
`sudo dds-enroll-admin` on the machine where the domain was created (on Windows:
Admin Setup in the DDS tray menu there). Only on a node set up by hand create it
yourself: `sudo touch /opt/dds/data/.bootstrap`.

The node adds this admin to `trusted_roots` and `bootstrap_admin_urn` in
`dds.toml` by itself and removes the `.bootstrap` file.

`dds admin setup` sends the same request for tools that already have the raw
security-key data. The request shape is identical to `enroll user`:

```bash
dds admin setup \
    --label root-admin \
    --credential-id <base64> \
    --attestation-object <base64> \
    --client-data-hash <base64> \
    --rp-id acme.com \
    --display-name "Root Admin" \
    --authenticator-type cross-platform
```

Response includes the admin URN, the attestation JTI, and the
CBOR-encoded token.

### Subsequent vouches (`dds admin vouch`)

Once the first admin exists, further admins and users are added with a
FIDO2 *assertion* (proof-of-possession): the admin signs a challenge
with their already-enrolled credential, and `dds-node` issues the vouch
on their behalf.

People use `sudo dds-user` or `sudo dds-fido2 vouch` (on Windows the DDS
Console or `dds-enroll-user.exe --vouch`), which handle the security key:

```bash
sudo dds-fido2 vouch --subject-urn urn:vouchsafe:bob.7k3mf9... --purpose dds:session
```

`dds admin vouch` is for tools that already have the key's signature.

> **UV required (v1.4.1).** The node rejects admin-vouch assertions
> whose User-Verification (UV) flag is not set — a touch (User
> Presence) alone is not enough; the authenticator must perform
> PIN or biometric verification during the assertion. This means the
> vouching admin's credential must live on a UV-capable authenticator
> with a PIN (or biometric) configured; bare U2F/CTAP1-only keys
> without a PIN cannot perform admin vouches. (Windows-enrolled admin
> credentials already require UV at registration time, so any admin
> enrolled through the tray agent is unaffected.) There is no way to
> approve people without a security key.

The ceremony is two steps: fetch a server-issued challenge, perform the
FIDO2 assertion over it, then submit the assertion outputs together with
the `challenge_id` (required — the node rejects vouch requests without
it):

```bash
# Step 1: obtain a fresh challenge (returns challenge_id + challenge bytes).
dds admin challenge

# Step 2: after the authenticator signs the challenge, submit the vouch.
dds admin vouch \
    --subject-urn urn:vouchsafe:bob.7k3mf9... \
    --credential-id <b64> \
    --challenge-id <challenge_id from step 1> \
    --authenticator-data <b64> \
    --client-data-hash <b64> \
    --client-data-json <b64, recommended> \
    --signature <b64> \
    --purpose group:admins
```

The response includes the vouch JTI, the subject URN, and the admin URN
that signed it. An approval ends after 365 days.

`sudo dds admin list` shows the admins this node trusts and until when.

### Where admins can vouch from (machine-bound signing keys)

Vouching needs **two** things, and only one of them travels:

| Requirement | Where it lives | Portable? |
|---|---|---|
| Admin URN present in `trusted_roots` | `dds.toml`, or auto-promoted (below) | ✅ yes |
| Admin's Ed25519 **signing key** | `<data_dir>/admin_keys/<sha256(urn)>.key`, AES-256-GCM sealed under `SHA256(that node's own signing key ‖ "admin-key-wrap")` | ❌ **no** |

Because the wrap key is derived from the node's own identity key, an
admin-key blob is decryptable *only by the node that wrote it* — copying
the file to another machine cannot work. And the only code path that ever
writes one is `admin_setup`. A person who merely holds a `dds:admin`
vouch is therefore **recognised** as a root everywhere but can only
**issue** vouches from a node where an `admin_setup` ceremony minted a
signing key for them.

> **TODO(security) / M-22:** the wrap key is not yet bound to OS-backed
> storage (DPAPI / Keychain / TPM), so compromise of a node's key file
> also exposes that node's admin keys.

**Automatic root promotion.** `reconcile_trusted_roots` promotes any
subject holding a live `dds:admin` vouch issued by a *current* trusted
root, and demotes it when that vouch is revoked, expires, or the issuer
is itself demoted (transitively, and co-vouch aware). Promotion is
local-but-deterministic: the vouch replicates by gossip and each node
reaches the same conclusion. The config-anchored `bootstrap_admin_urn` is
never demoted.

**Making a second node able to vouch.** On macOS and Linux:

1. On the new node: `sudo dds-user` → "Make THIS machine able to approve
   things". It creates an admin with its own signing key there. The new admin
   enters the PIN and touches the key four times. The menu then shows the full
   admin ID and can wait for the approval.
2. On the node that holds the existing admin's signing key: `sudo dds-user` →
   "Promote a person to admin". Pick the new admin, compare the full ID on both
   machines and touch the key. On Windows use **Make this person an admin…** or
   `dds-enroll-user.exe --vouch --subject-urn <new-admin-urn> --purpose dds:admin`.

The menu item empties `trusted_roots` of the new node for a moment, runs
`dds-fido2 admin-setup`, and lets the new admin give itself three rights:
`dds:admin-vouch:dds:session`, `dds:admin-vouch:dds:admin` and
`dds:admin-vouch:dds:policy-publisher-linux` (on macOS `-macos`). Then it puts
`dds.toml` back byte for byte. `bootstrap_admin_urn` stays the first admin of the
domain. If it is interrupted, start `sudo dds-user` again; it repairs the node.

The rights count only while another admin approves the new admin. Before step 2
the new admin can approve nothing, not even on the own machine.

| Who | May approve |
|---|---|
| first admin of the domain (`bootstrap_admin_urn`) | everything |
| every other admin | people (`dds:session`), admins (`dds:admin`), and publishing for the system of the machine where the admin was made |

Everything else, for example `dds:software-publisher`, groups, or publishing for
another system, must be given by the first admin.

> **Admins made with 1.8.4 or older.** These versions left the new admin as
> `bootstrap_admin_urn` on its own machine. That one machine then follows this
> admin for ever, also after a demotion, and `sudo dds-status` warns about it. Run
> the same menu item once on that machine to put it right (three touches).

On Windows use DDS Console → **Manage people & admins…** → **Make THIS PC able
to approve…** on the new PC, then **Make this person an admin…** on the PC of an
administrator. It sends `POST /v1/admin/request`. Nothing is emptied or restarted:
the node creates the admin with its signing key and writes down
`dds:admin-vouch:<purpose>` for **every** fixed purpose (session, admin, the three
policy publishers, software publisher, self-update publisher, device scope). As
on Linux and macOS these count only while another admin approves the new admin.
Only the PC on which an admin was set up can approve with that admin.

**How long an admin lasts, and renewal.** An admin's registration ends after 365
days, and so does a `dds:admin` approval, which is honoured only while the admin
who signed it is one. Each admin renews with their own security key, on their own
machine, **before** the registration ends: `sudo dds-user` → **Renew my
administrator rights**, or DDS Console → **Manage people & admins…** → **Renew my
admin rights…**. It sends `POST /v1/admin/renew`. The node signs a new
registration with the admin's key and the admin's own `dds:admin-vouch:*` rights
again, for 365 days; nothing that was there is revoked. An approval pins one
registration and is not moved to the new one, so after renewing, another
administrator approves the renewed admin again (for a second admin: the first
admin). The menus say which approvals to ask for. A registration that has ended
cannot be renewed; when the first admin's has, an administrator has to be set up
again by hand on every machine. Nobody can approve themselves as `dds:admin`. The
yearly steps are in
[DDS Start Here](DDS-Start-Here.md#every-year-renew-the-admins).

A node remembers which trusted roots it promoted because of an approval
(`promoted_roots` in `dds.toml` / `node.toml`, written by the node). When that
approval ends, the node takes the admin off the trusted list also if the expired
record was already cleared away. A node on which an earlier version had lost that
record cannot tell, and keeps the admin: remove the URN from `trusted_roots` there.

If you run `dds-fido2 admin-setup` by hand instead, note that it sets the new
node's `trusted_roots` to *its own* admin only. The node does not trust the
original admin until you also add that URN to its `dds.toml` (see
[Node Configuration Reference](#node-configuration-reference)). For
read-only trust — resolving another admin's vouches and accepting policy
they published, without gaining the ability to vouch — copying
`trusted_roots` + `bootstrap_admin_urn` into the config is sufficient on
its own and needs no ceremony.

---

## Sessions and Authentication

Sessions are short-lived tokens issued after authenticating a user. They are the DDS equivalent of Kerberos tickets.

### Issue a Session (from FIDO2 Assertion)

Session issuance requires FIDO2 proof-of-possession. The client proves possession of a FIDO2 credential, and the node verifies it against a previously enrolled `UserAuthAttestation`.

**Step 1 — fetch a server challenge (single-use, 300 s TTL):**

```bash
curl http://127.0.0.1:5551/v1/session/challenge
```

```json
{
  "challenge_id": "chall-session-17...",
  "challenge_b64url": "<43-char base64url nonce>",
  "expires_at": 1712957100
}
```

**Step 2 — build `clientDataJSON` and compute `client_data_hash`:**

```text
clientDataJSON = {"type":"webauthn.get","challenge":"<challenge_b64url>","origin":"https://<rp_id>"}
client_data_hash = SHA-256(clientDataJSON)   # base64-encode for the request
```

No spaces. Field order must be exactly: `type`, `challenge`, `origin`.

**Step 3 — call your FIDO2 authenticator** with `client_data_hash` as the clientDataHash, collect `authenticator_data` and `signature`.

**Step 4 — submit the assertion:**

```bash
curl -X POST http://127.0.0.1:5551/v1/session/assert \
  -H "Content-Type: application/json" \
  -d '{
    "credential_id": "<base64url>",
    "challenge_id": "<challenge_id from step 1>",
    "client_data_hash": "<base64(SHA-256(clientDataJSON))>",
    "authenticator_data": "<base64>",
    "signature": "<base64>"
  }'
```

Response:
```json
{
  "session_id": "sess-...",
  "token_cbor_b64": "...",
  "expires_at": 1712956800
}
```

The `challenge_id` is single-use: a second POST with the same ID is rejected with 401.

### Via CLI

```bash
# Step 1: obtain a single-use challenge.
dds cp session-challenge

# Step 2: after the authenticator signs the challenge, assert.
dds cp session-assert \
    --credential-id <b64> \
    --challenge-id <challenge_id from step 1> \
    --authenticator-data <b64> \
    --client-data-hash <b64> \
    --client-data-json <b64, recommended> \
    --signature <b64> \
    --duration-secs 3600
```

Optional: `--subject-urn <urn>` names the person, `--duration-secs` sets how long the session is valid.

If the person's key is not approved, the node answers `403 not_approved`: "Your security key is registered, but it is not approved for sign-in".

### Session Expiry

A session is valid for 1 hour unless the request asks for another time; 24 hours is the longest. The node runs an expiry sweep every `expiry_scan_interval_secs` (default 60s) that removes expired tokens — sessions included — from the trust graph, deletes their bytes and operations from the store, and stops serving them to peers, together with any revocation that named them. The JTI stays marked revoked, so an expired token can never be re-admitted. Since v1.8.3 a node also clears such leftovers from earlier builds at startup; before, every expired session stayed in the anti-entropy cache and was re-served to fresh nodes, which must refuse it.

---

## Groups and Trust

DDS uses a **vouch chain** instead of hierarchical groups. An admin vouches for a user with a stated purpose, creating a directed edge in the trust graph.

### Approve a person

```bash
sudo dds-fido2 vouch --subject-urn urn:vouchsafe:bob.7k3mf9... --purpose dds:session
```

Or use the menu `sudo dds-user`. Other purposes, such as `group:backend`, work the same way. On Windows: `dds-enroll-user.exe --vouch --subject-urn <urn> --purpose <purpose>`.

### Take approvals back

```bash
sudo dds-fido2 revoke-vouch --subject-urn urn:vouchsafe:bob.7k3mf9... --purpose group:backend
```

Without `--purpose` all approvals of this admin are taken back. The command fails when nothing was taken back, for example because another admin gave the approval. Because DDS uses remove-wins CRDT semantics, a concurrent add and remove resolves to **removed** (safer to deny access that should be granted than to grant access that should be denied).

`dds group vouch` and `dds group revoke` only write test data to a local store and need `--demo`. They cannot give anybody access.

### Trust Graph Structure

```
OrgRoot (vch:attest, trusted_root in config)
├── vouch → Admin-A (purpose: "admin ou:engineering")
│   ├── vouch → User-1 (purpose: "group:backend")
│   ├── vouch → User-2 (purpose: "group:backend group:oncall")
│   └── vouch → SubAdmin-B (purpose: "admin group:frontend")
│       └── vouch → User-3 (purpose: "group:frontend")
└── vouch → Admin-C (purpose: "admin ou:operations")
    └── vouch → ServiceAcct-1 (purpose: "group:monitoring")
```

Policy evaluation walks from a user's node upward through the vouch chain, collecting purposes, and checks them against policy rules.

---

## Policy Management

### Evaluate Policy

```bash
# Ask the running node
dds policy check \
    --user urn:vouchsafe:bob.7k3mf9... \
    --resource repo:main \
    --action read \
    --remote

# Via HTTP API
curl -X POST http://127.0.0.1:5551/v1/policy/evaluate \
  -H "Content-Type: application/json" \
  -d '{
    "subject_urn": "urn:vouchsafe:bob.7k3mf9...",
    "resource": "repo:main",
    "action": "read"
  }'
```

Policy evaluation is offline and targets sub-millisecond latency. It uses only the local trust graph and policy rules — no network calls.

These checks use application access rules, which an installed node does not have. Without rules the answer is always DENY, with the reason "This node has no access rules configured, so this check cannot tell you anything." To see who can sign in, use `dds cp enrolled-users`. To see which policies a device receives, use `dds platform <windows|macos|linux> policies --device-urn <urn>`.

### Publishing policy — publisher capabilities (C-3)

Policy and software documents are **only** admitted into the trust
graph when the issuer chains back to a trusted root with the matching
publisher-capability vouch. The supported purposes are:

| Purpose | Covers |
|---|---|
| `dds:policy-publisher-windows` | `WindowsPolicyDocument` attestations |
| `dds:policy-publisher-macos` | `MacOsPolicyDocument` attestations |
| `dds:policy-publisher-linux` | `LinuxPolicyDocument` attestations |
| `dds:software-publisher` | `SoftwareAssignment` attestations |

Before an operator identity can publish policy or software, an admin
must vouch for that identity with the right purpose. Example:

```bash
# Assume `alice-ops` is already enrolled as a DDS user.
# Give her permission to publish Windows policy:
sudo dds-fido2 vouch --subject-urn urn:vouchsafe:alice-ops.7k3mf9... --purpose dds:policy-publisher-windows
```

On Windows: `dds-enroll-user.exe --vouch --subject-urn <urn> --purpose <purpose>`.

Attestations from any other issuer are rejected at gossip ingest and
also filtered at serve time as defense in depth. Operators migrating
from a pre-C-3 deployment should vouch their existing publishers
before the first ingest restart.

### Authoring and publishing policy (Users & Policy)

Policy documents are authored and published locally, then replicate to
peers via gossip. There are three ways to publish, from most to least
convenient:

**DDS Console — Users & Policy page.** The GUI (Start menu → DDS → DDS
Console → "Create a user account / manage policy", or
`DdsConsole.ps1 -Mode UsersPolicy`, or the **Users & Policy…**
button on the Service status page) provides:

- **Create a Windows account for a person** — the passwordless first-logon
  claim. Register the person's key or pick an enrolled person, enter the
  Windows username / groups / target device, and click **Publish -- create
  this account**. This emits a `WindowsPolicyDocument` whose
  `local_accounts` entry carries `action: Create` + `claim_subject_urn`
  (see [Windows First Account Claim](#windows-first-account-claim)).
- **Author any policy** — a platform picker plus ready-to-edit templates
  (registry value, service config, password policy, local account) in a
  JSON editor, published with one click.

A banner at the top shows whether this node is **authorized to publish**
and, if not, a button **Authorize this machine** (see below).

**CLI.** Author a policy document as JSON and publish it. On macOS and Linux
`sudo dds-account` does this for local accounts with questions instead of a file.

```bash
# Publish a policy document or a software assignment from a JSON file.
dds policy publish-windows  --from-file claim.json
dds policy publish-macos    --from-file mac-policy.json
dds policy publish-linux    --from-file linux-policy.json --auto-version
dds policy publish-software --from-file package.json

# What is published now (also when it is switched off).
dds policy current --platform linux --policy-id accounts/staff

# May this node publish, and if not, what to do.
dds policy publisher-status --platform linux
```

**Versions must increase.** A version that is not newer than the published one
is refused and nothing changes; publishing exactly the same document again
reports that there is nothing to do. `--auto-version` takes the next free
version number.

**Signatures last one year.** `dds status` warns 60 days ahead. Publish the same
file again in that time to renew it; the version may stay the same. When a
policy or software assignment ends, machines act as if it was withdrawn.

**When a document was published.** DDS writes `published_at` into every document
at a real publish and keeps it when the document is only renewed. Where two
policies set the same thing on a Linux machine, the later one wins, and a renewal
does not change which one that is. The setting is refused in your own file.

**Withdrawing.** Publish the document again with `"enforcement": "Disabled"` and
the same `scope`. It then counts as withdrawn, and what it had set up is cleaned
up. For a software assignment Windows machines uninstall the package if DDS
installed it; on macOS uninstall it by hand. Machines whose node still runs 1.8.4
ignore this for software and install it.

The answer names the new version, whom the policy applies to and how many
enrolled devices match now. Devices usually apply it within about two minutes.

**HTTP.** `POST /v1/policy/publish` with `{"platform":"windows","document":{...}}`;
`GET /v1/policy/publisher-status?platform=windows`. Both are admin-gated.
`platform` may also be `software`. The node checks the document before
signing it. It refuses unknown settings (`unknown_field`; names starting with
`_` are comments), a file for another platform or without settings
(`empty_policy`), and a version that is not higher than the live one
(`version_not_newer`, with `current_version`). With `"auto_version": true` it
chooses the next version itself. The answer lists `matching_devices`,
`matching_hostnames` and `warnings`.
`GET /v1/policy/current?platform=P&policy_id=ID` returns the live document,
also when it is switched off.

Under the hood the node signs the document with its own identity into a
Vouchsafe attestation, applies it to the local trust graph + store, and
gossips it on the Operations topic; peers ingest it exactly as any other
attestation (subject to the same C-3 capability gate).

#### Authorizing a node to publish

Because of C-3, the publishing node's URN must hold the matching
`dds:policy-publisher-*` capability, or its policy is rejected fleet-wide.
Two cases:

- **The node is a domain trusted root** (e.g. a genesis / admin node whose
  URN is in `trusted_roots`): it self-vouches the capability inline on the
  first publish — no setup, fully touchless.
- **Any other node**: authorize it once per platform. Publish the node's
  identity so an admin's vouch can bind to it, then have an admin (a trusted
  root) grant the capability:

  ```bash
  # 1. On the publishing node (the console does this automatically
  #    when it detects the node is unauthorized).
  sudo dds policy publisher-init --platform linux

  # 2. An admin grants the capability (security-key touch, one time):
  sudo dds-fido2 vouch --subject-urn <node-urn> --purpose dds:policy-publisher-linux
  ```

  On Windows the second command is
  `dds-enroll-user.exe --vouch --subject-urn <node-urn> --purpose dds:policy-publisher-windows`.
  `publisher-init` and `publisher-status` print it with the right URN and
  purpose, ready to paste.

  The permission lasts one year. When it ends, everything of that kind the
  machine published stops applying. A trusted machine renews it when it
  publishes in the last 60 days; for other machines an administrator repeats
  the approval that `dds status` shows. Only the first admin of the domain can
  allow `software` and publishing for another system, see
  [Where admins can vouch from](#where-admins-can-vouch-from-machine-bound-signing-keys).

  After the vouch replicates, the node publishes touchlessly. Until then,
  `dds policy publish-*` is refused with an explanation and nothing is
  published.

### Windows Policy (GPO Equivalent)

DDS distributes Windows policy as `WindowsPolicyDocument` tokens, which are the decentralized equivalent of Group Policy Objects.

Query policies for a device:

```bash
# HTTP
curl "http://127.0.0.1:5551/v1/windows/policies?device_urn=urn:vouchsafe:win11-pc.7k3mf9..."

# CLI
dds platform windows policies --device-urn urn:vouchsafe:win11-pc.7k3mf9...
dds platform windows software --device-urn urn:vouchsafe:win11-pc.7k3mf9...
```

The Windows DDS Policy Agent service polls this endpoint for post-boot
enforcement. The first sign-in to an account bound with `claim_subject_urn`
is handled by the native DDS Auth Bridge, see
[Windows First Account Claim](#windows-first-account-claim).

The `WindowsSettings` bundle supports five directive types:

| Field | Type | Enforcer | Description |
|---|---|---|---|
| `registry` | `[RegistryDirective]` | `RegistryEnforcer` | Set or delete registry values. Only in `LocalMachine`, below `SOFTWARE\Policies\`, `SOFTWARE\DDS\` and `SYSTEM\CurrentControlSet\Services\` |
| `local_accounts` | `[AccountDirective]` | `AccountEnforcer` | Create, disable, enable accounts; manage group membership (workgroup machines only) |
| `password_policy` | `PasswordPolicy` | `PasswordPolicyEnforcer` | Minimum length, max age, complexity, lockout |
| `software` | (via `SoftwareAssignment` token) | `SoftwareInstaller` | Install, update or uninstall packages. `source` must point to an .msi or .exe file. An .exe runs with `/quiet /norestart` and needs `silent: true`. DDS can only uninstall .msi packages; an .exe package has to be removed by hand. Set `display_name` to the name shown under Installed apps, so that DDS can find the package again. To replace an installed package by a newer version use the action `Update`; `Install` does nothing when the package is already there. |
| `services` | `[ServiceDirective]` | `ServiceEnforcer` | Configure start type, start, or stop Windows services |

**`services` directive example:**

```json
{
  "windows": {
    "services": [
      {
        "name": "RemoteRegistry",
        "display_name": "Remote Registry (DDS-managed)",
        "start_type": "Disabled",
        "action": "Stop"
      },
      {
        "name": "Spooler",
        "start_type": "Automatic",
        "action": "Start"
      }
    ]
  }
}
```

`action` values: `Configure` (set start type / display name only), `Start` (configure + ensure running), `Stop` (configure + ensure stopped). The optional `display_name` field sets the human-readable name shown in the Services snap-in; it is written to `HKLM\SYSTEM\CurrentControlSet\Services\<name>\DisplayName` and is capped at 256 characters. Service names are validated against `^[A-Za-z0-9_\-]{1,256}$` before any SCM call. If the service does not exist on the endpoint, the directive is a no-op (logged at warn). All actions are idempotent.

**`local_accounts` directive example:**

```json
{
  "windows": {
    "local_accounts": [
      {
        "username": "svc-backup",
        "action": "Create",
        "full_name": "Backup Service Account",
        "description": "DDS-managed service account",
        "groups": ["Backup Operators"],
        "password_never_expires": true
      },
      {
        "username": "old-svc",
        "action": "Disable"
      }
    ]
  }
}
```

`action` values: `Create` (idempotent — creates if missing, applies groups and `password_never_expires` whenever the policy changes; `full_name` and `description` are only set at creation), `Delete`, `Disable`, `Enable`. An account that was there before DDS gets the settings, but DDS never disables or deletes it when the policy is withdrawn. One policy may contain `Create` and `Enable` (or `Disable`) for the same account; `Create` alone does not turn on an account that somebody disabled. `Enable` for an account that does not exist is reported as failed, `Disable` as skipped. `Create` and `Delete` are only applied on workgroup machines (the `AccountEnforcer` refuses all operations on AD-joined or Entra hybrid-joined machines). Usernames are validated with an allowlist: 1–20 characters, only ASCII letters, digits, `.`, `_`, and `-`; must not end with `.`. Group names in the `groups` array are validated against the SAM-forbidden character set (`" / \ [ ] : ; | = , + * ? < > @`) plus control characters, and may not end with `.` or space (max 256 characters; spaces within the name are allowed, e.g. "Remote Desktop Users"). Invalid names are rejected with `EnforcementStatus.Failed` before any Win32 call.

### Windows First Account Claim

For passwordless Windows logon, DDS can now bind a local account to a DDS
subject without ever putting a plaintext password in policy.

1. An admin publishes a `WindowsPolicyDocument` whose
   `local_accounts[]` entry has `action: Create` and
   `claim_subject_urn: "<subject URN>"`.
2. The user selects the DDS tile on the Windows logon screen and
   completes a FIDO2 assertion.
3. The native DDS Auth Bridge verifies that assertion through
   `POST /v1/session/assert`.
4. If the selected credential has no local vault entry yet, the bridge
   sends the freshly issued local DDS session token to
   `POST /v1/windows/claim-account`.
5. `dds-node` resolves the one claimable local account for that subject
   and device. The bridge then creates the local Windows account, or takes
   the one the policy agent already created, applies group membership / `password_never_expires`, generates
   a random password locally, wraps that password with FIDO2
   `hmac-secret`, and completes the current logon.
6. Later logons reuse the vault entry and no longer hit the claim path.

Notes:
- Passwords are never carried in `WindowsPolicyDocument`.
- The policy agent creates the account within about a minute after the
  policy arrives. The person can use it from their first sign-in with the
  security key on.
- Conflicting claim mappings are rejected by `dds-node`
  (`account_policy_conflict`).
- The current implementation refuses first-account claim on
  domain-joined Windows machines.
- **The credential must carry the CTAP2 `hmac-secret` extension**, which
  is only settable at registration (step 5 seals the vault with it).
  Credentials minted by `DdsEnrollUser.exe` or by `dds-fido2 new-user`
  do; one registered by other means may not, and the claim then fails at
  the touch with *"This key cannot protect a Windows password (it has no
  hmac-secret support)."* **after** `/v1/session/assert` already succeeded. See
  [Cross-platform enrollment and the `hmac-secret` requirement](#cross-platform-enrollment-and-the-hmac-secret-requirement).
- The subject also needs a live vouch (purpose `dds:session`) chaining to
  a trusted root, or step 3 fails with *"Your security key is not
  approved for sign-in, or its approval was removed."* The node log says
  *"subject has no granted purposes"*.

### Prerequisite checklist

| # | Requirement | Where it must be true |
|---|---|---|
| 1 | `UserAuthAttestation` replicated | that Windows node's local trust graph |
| 2 | Credential has `hmac-secret` | fixed at registration — cannot be retrofitted |
| 3 | Live `dds:session` vouch from a trusted root | that node's `trusted_roots` view |
| 4 | Claim policy: `action: Create` + matching `claim_subject_urn`, scope matches device, issuer holds `dds:policy-publisher-windows` | published + replicated |
| 5 | Host is Workgroup-joined; Auth Bridge has `DeviceUrn` configured | that machine |

The vault is per-machine, so steps 4–5 apply to **each** Windows host the
user should be able to log in to; the vault entry is created independently
on each at its own first logon.

### macOS Policy (MDM Equivalent)

Query macOS policies for a device:

```bash
# HTTP
curl "http://127.0.0.1:5551/v1/macos/policies?device_urn=urn:vouchsafe:mac-1.7k3mf9..."

# CLI
dds platform macos policies --device-urn urn:vouchsafe:mac-1.7k3mf9...
dds platform macos software --device-urn urn:vouchsafe:mac-1.7k3mf9...
```

The macOS DDS Policy Agent enforces:
- Managed preferences (plist-backed)
- Local accounts (`dscl`, `pwpolicy`, `sysadminctl`, `dseditgroup`) — including supplementary group memberships via the `groups` array
- launchd services
- Configuration profiles: removal only. macOS 11 and later no longer allow profiles to be installed from the command line. Use an MDM, or set the same values in the `preferences` section.
- Software installation (signed `.pkg` with SHA-256 verification). A `post_install_script` that fails is run again every minute until it succeeds, so write it so that it can run twice.

**`local_accounts` directive example:**

```json
{
  "macos": {
    "local_accounts": [
      {
        "username": "svc-dds",
        "action": "Create",
        "full_name": "DDS Service Account",
        "shell": "/usr/bin/false",
        "admin": false,
        "hidden": true,
        "groups": ["staff", "com.apple.access_ssh"]
      },
      {
        "username": "old-admin",
        "action": "Disable"
      }
    ]
  }
}
```

`action` values: `Create` (idempotent — creates if missing; `full_name`, `shell` and `groups` are applied whenever the policy changes), `Delete`, `Disable`, `Enable`, `Modify`. One policy may contain `Create` and `Enable` (or `Disable`) for the same person; `Create` alone does not turn on an account that somebody disabled. `Enable` and `Modify` for an account that does not exist are reported as failed, `Disable` as skipped. `Create` and `Delete` are only applied on standalone Macs — the enforcer refuses mutation on directory-bound or Platform SSO managed machines. `username` must be 1–255 chars, ASCII letters/digits/`.`/`_`/`-`, not starting with `-`. Shell must be an absolute path with no spaces or metacharacters. Group names in `groups` must not start with `-`, must contain no control characters, and are capped at 255 chars; invalid group names are skipped with a warning and the rest of the directive continues. The agent never touches `root` or accounts whose name starts with `_`. `Delete` only removes accounts that DDS created on this Mac and keeps the home folder. For any other account the report says so; publish `Disable` to block sign-in.

### Linux Policy

Query Linux policies for a device:

```bash
# HTTP
curl "http://127.0.0.1:5551/v1/linux/policies?device_urn=urn:vouchsafe:linux-1.7k3mf9..."

# CLI
dds platform linux policies --device-urn urn:vouchsafe:linux-1.7k3mf9...
dds platform linux software --device-urn urn:vouchsafe:linux-1.7k3mf9...
```

The `LinuxSettings` bundle supports seven directive types:

| Field | Type | Enforcer | Description |
|---|---|---|---|
| `local_users` | `[LinuxUserDirective]` | `UserEnforcer` | Create, delete, lock, unlock, or modify local POSIX accounts |
| `sudoers` | `[LinuxSudoersDirective]` | `SudoersEnforcer` | Write drop-in files under `/etc/sudoers.d/` |
| `files` | `[LinuxFileDirective]` | `FileEnforcer` | Atomically write or delete files, or ensure directories exist, at allowlisted paths |
| `systemd` | `[LinuxSystemdDirective]` | `SystemdEnforcer` | Enable, disable, start, stop, restart, mask, or unmask systemd units; write or remove override drop-in files |
| `packages` | `[LinuxPackageDirective]` | `PackageEnforcer` | Install or remove distro packages via `apt`/`dnf`/`zypper` |
| `sysctl` | `[SysctlDirective]` | `SysctlEnforcer` | Persist kernel parameters to `/etc/sysctl.d/60-dds-managed.conf` |
| `ssh` | `Option<SshdPolicy>` | `SshdEnforcer` | Write an SSH daemon drop-in at `/etc/ssh/sshd_config.d/60-dds.conf` |

**`files` directive example:**

```json
{
  "linux": {
    "files": [
      {
        "path":           "/etc/dds/motd.txt",
        "action":         "Set",
        "content_b64":    "<base64-encoded file content>",
        "content_sha256": "<lowercase hex SHA-256 of the raw bytes>",
        "owner":          "root:root",
        "mode":           "0644"
      },
      {
        "path":   "/etc/dds/banner.txt",
        "action": "Delete"
      },
      {
        "path":  "/etc/dds/conf.d",
        "action": "EnsureDir",
        "owner": "root:dds",
        "mode":  "0750"
      }
    ]
  }
}
```

Valid `action` values: `Set`, `Delete`, `EnsureDir`. `Set` atomically writes the file (temp-file + rename); `Delete` removes a file — only files previously written by DDS are eligible (tracked in the applied-state store); `EnsureDir` creates the directory if it does not exist and applies `owner`/`mode`. The `owner` field accepts `"user"` or `"user:group"` in POSIX name characters (`[a-zA-Z0-9_.-]`, ≤ 32 chars each). The `mode` field accepts 3–4 octal digits (`"644"` or `"0644"`). Content integrity is verified via `content_sha256` (lowercase hex SHA-256 of the raw decoded bytes) before any write is attempted.

Allowed places are `/etc/dds/`, `/etc/ssh/sshd_config.d/`, `/etc/sysctl.d/`, `/etc/systemd/system/` and `/usr/local/lib/dds/`. The path may not contain `..` or end with `/`. A file that already has the wanted content, owner and mode is left as it is and is not deleted when the policy is withdrawn. The same applies to sudo rules and systemd drop-ins.

**`sysctl` directive example:**

```json
{
  "linux": {
    "sysctl": [
      { "key": "net.ipv4.ip_forward",  "value": "1",  "action": "Set" },
      { "key": "net.ipv6.conf.all.forwarding", "value": "0", "action": "Set" },
      { "key": "vm.swappiness",        "action": "Delete" }
    ]
  }
}
```

Keys must be dotted alphanumeric/underscore identifiers (e.g. `net.ipv4.ip_forward`). Values are validated to contain only printable ASCII with no shell metacharacters. `Delete` removes the key from the DDS-managed drop-in; it does not touch other drop-ins. Changes are applied via `sysctl --system` and survive reboots.

**`ssh` policy example:**

```json
{
  "linux": {
    "ssh": {
      "password_authentication": false,
      "permit_root_login": "prohibit-password",
      "pubkey_authentication": true,
      "allow_groups": ["sshusers", "dds-ops"]
    }
  }
}
```

Only the fields present in the policy are written. A machine uses the SSH section of one policy only: the one published last. Put all SSH settings for a machine into one policy. Valid `permit_root_login` values are `"yes"`, `"no"`, `"prohibit-password"`, and `"forced-commands-only"`.

Leave `ssh` out to remove the DDS settings again. The agent checks the new settings with `sshd -t` before sshd uses them, puts the old ones back if the check or the reload fails, and reloads sshd after every change, also after a removal. A list with a name that is not valid is not changed. A setting that another file overrules, for example `50-cloud-init.conf` on cloud images, is reported as failed: remove that line from the other file.

> Keep a second way into the machine when you change `password_authentication`, `allow_users` or `allow_groups`.

**`systemd` directive example:**

```json
{
  "linux": {
    "systemd": [
      { "unit": "ntp.service",     "action": "Enable"  },
      { "unit": "ntp.service",     "action": "Start"   },
      { "unit": "telnet.service",  "action": "Mask"    },
      {
        "unit":           "sshd.service",
        "action":         "ConfigureDropin",
        "dropin_name":    "dds-hardening",
        "dropin_content": "[Service]\nLimitNOFILE=1024\n"
      }
    ]
  }
}
```

Valid `action` values: `Enable`, `Disable`, `Start`, `Stop`, `Restart`, `Mask`, `Unmask`, `ConfigureDropin`, `RemoveDropin`. `Mask` links the unit file to `/dev/null` so it cannot be started by any means; `Unmask` reverses this. `ConfigureDropin` writes an override file under `/etc/systemd/system/<unit>.d/<dropin_name>.conf` and triggers `daemon-reload`; both `dropin_name` (alphanumeric, hyphens, underscores only — no dots) and `dropin_content` are required. `RemoveDropin` removes that file and triggers `daemon-reload`. Drop-in files written by DDS are tracked in `/var/lib/dds/policy-agent/applied-state.json` and removed during reconciliation when the corresponding directive is no longer present. Unit-state directives (`Enable`, `Disable`, `Start`, `Stop`, `Restart`, `Mask`, `Unmask`) are applied on the forward pass only — reversing them is not done automatically.

**`packages` directive example:**

```json
{
  "linux": {
    "packages": [
      { "name": "ntp",   "action": "Install" },
      { "name": "telnet","action": "Remove"  }
    ]
  }
}
```

Package names are validated against a safe-character allowlist before any package manager call. `Remove` is refused for packages that DDS did not install itself (tracked in `/var/lib/dds/policy-agent/applied-state.json`). A package that was already there before the policy is left alone when the policy is withdrawn.

To pin a version add `"version"`, written as the package manager of the machine shows it: `1.24.0-2ubuntu7` for apt, `1.24.0-2.fc40` for dnf and zypper. An older version than the installed one is a downgrade: dnf does it, apt and zypper refuse and the policy is reported as failed. Installing needs apt, dnf or zypper; rpm alone cannot fetch packages.

**`sudoers` directive example:**

```json
{
  "linux": {
    "sudoers": [
      {
        "filename":       "dds-ops",
        "content":        "%dds-ops ALL=(ALL) NOPASSWD: /usr/bin/systemctl",
        "content_sha256": "<lowercase hex SHA-256 of the content string>"
      },
      {
        "filename": "dds-readonly",
        "content":  ""
      }
    ]
  }
}
```

`filename` must be a safe alphanumeric stem (letters, digits, hyphens, underscores; 1–64 chars; no path separators or dots). `content` is the raw sudoers fragment written to `/etc/sudoers.d/<filename>`. The agent checks the rule with `visudo` before it is used, first alone and then together with all other sudo rules of the machine. A rule with a mistake is taken back and reported as failed. Setting `content` to an empty string deletes the drop-in. `content_sha256` (optional) is the lowercase hex SHA-256 of the `content` string; when present the enforcer verifies integrity before writing.

**`local_users` directive example:**

```json
{
  "linux": {
    "local_users": [
      {
        "username": "svc-dds",
        "action":   "Create",
        "uid":      1500,
        "shell":    "/usr/sbin/nologin",
        "groups":   ["dds-ops"],
        "full_name": "DDS service account"
      },
      {
        "username": "bob",
        "action":   "Modify",
        "shell":    "/bin/bash",
        "groups":   ["dds-ops", "docker"]
      },
      {
        "username": "alice",
        "action":   "Disable"
      }
    ]
  }
}
```

Valid `action` values: `Create`, `Delete`, `Disable`, `Enable`, `Modify`. `Create` is idempotent — the account is created if it does not already exist; supplementary `groups` are added via `usermod -aG` whenever the policy is applied. A new account has no password: set one with `sudo passwd <user>`, or use an SSH key. `Delete` is refused for accounts that DDS did not create. It removes the account and keeps the home directory. An account that existed before DDS is never disabled or deleted when a policy is withdrawn. `Disable` locks the password and expires the account (`usermod -L -e 1`), which also blocks new sign-ins with an SSH key; people who are already signed in stay signed in. For root and other accounts with a user id below 1000 it only locks the password. `Enable` removes both again. It does not remove an end date that somebody set on the machine; if that date has passed, the policy is reported as failed with the command that lifts it. `Modify` and `Enable` are reported as failed when the account does not exist, `Disable` as skipped. All of them keep the home directory and files. `Modify` updates the `shell`, `full_name`, and `groups` fields on an existing account. `uid` must be ≥ 1000 (the enforcer refuses UIDs below this threshold to prevent tampering with system accounts). The `shell` field must be an absolute path with no whitespace or shell metacharacters. `full_name` maps to the GECOS field (`-c` on `useradd`/`usermod`). Group names in `groups` must not start with `-` (flag-injection guard), must contain only ASCII letters, digits, underscores, and hyphens, and are capped at 32 chars; invalid group names are skipped with a warning. Supplementary group memberships added by DDS are tracked in `applied-state.json` and removed via `gpasswd -d` during reconciliation when the group is no longer listed in any current policy for that user.

**Two policies for the same thing.** When two policies set the same file, sudo rule, sysctl value, systemd drop-in or the SSH section differently, the policy published last wins. The other one says in its report which policy wins. When the later policy is withdrawn, the other one is applied again.

### Linux Login and SSH Integration

DDS ships a PAM authentication module (`pam_dds.so`) and a companion helper
binary (`dds-pam-helper`) that together extend FIDO2-backed authentication to:

- **console / display-manager login** — via the PAM stack for `login`, `gdm`,
  `sddm`, or any other display manager that supports PAM;
- **`sudo` elevation** — via PAM's `auth` service;
- **SSH** — via PAM when `UsePAM yes` is set in sshd (the default on most
  distros).

The v1 design is intentionally conservative: DDS authenticates and authorises
**existing local accounts** only — it does not synthesise NSS users on the fly.
A Linux policy document maps a DDS subject to a local POSIX account through
the `local_users` directive's `claim_subject_urn` (F4 of the 2026-09-07
security review): the node authorises the tuple *(device, authenticated DDS
subject, requested Unix account)* and refuses everything else, so a valid DDS
credential can never satisfy PAM for an account it was not explicitly mapped
to. The `dds-account` wizard prompts for the claim subject when it creates or
modifies an account.

> **Status:** `pam_dds` is built by the workspace but is not yet shipped by
> any installer, and the `fido2-assert` path below has been written against
> the libfido2 manual and unit tests without a hardware run. Validate on a
> real authenticator before enabling it on a production PAM stack.

#### How it works

1. The PAM framework calls `pam_sm_authenticate` in `pam_dds.so`.
2. The module reads the username from the PAM stack and spawns `dds-pam-helper`
   with `--user` and, when configured, `--device-urn`. Without it the helper
   reads `DeviceUrn` from `/etc/dds/policy-agent.json`.
3. The helper fetches a FIDO2 challenge from the local `dds-node` via
   `GET /v1/session/challenge` (Unix socket at `/var/lib/dds/dds.sock`).
4. The helper asks `GET /v1/linux/account/login-options?device_urn=&username=`
   which enrolled, vouched credentials are mapped to that account on this
   device, and collects an assertion for one of them — from a FIDO2 hardware
   key via `fido2-assert` (device from `fido2-token -L`; client-data hash,
   relying-party id and credential id on stdin, per the libfido2 manual) or
   from a pre-computed assertion JSON file for scripted / CI workflows.
5. The assertion is submitted to `POST /v1/session/assert`; `dds-node` binds
   the session to the credential's owner.
6. The helper posts the session to `POST /v1/linux/account/authorize` with
   the device URN and the requested username. The node re-checks the
   subject's live grants and requires an applicable Linux policy whose
   directive for that account names the subject in `claim_subject_urn`.
7. On success the helper exits 0 and writes a JSON result carrying
   `authorized_user`; the module returns `PAM_SUCCESS` only when that equals
   the PAM user. Anything else returns `PAM_AUTH_ERR`.

`pam_dds.so` is stateless and lightweight — it never parses trust-graph data
itself.  All policy decisions remain inside `dds-node`.

#### Installation

```bash
# Copy the module and helper (paths from the DEB/RPM package)
install -m 0755 dds-pam-helper          /usr/lib/dds/dds-pam-helper
install -m 0644 libpam_dds.so           /lib/x86_64-linux-gnu/security/pam_dds.so
```

The helper must be owned by `root` and not world-writable.

#### PAM configuration

Add `pam_dds` to the service's PAM stack.  For example, to protect `sudo`:

```
# /etc/pam.d/sudo
auth   sufficient   pam_dds.so node_sock=/var/lib/dds/dds.sock
auth   required     pam_unix.so
```

Using `sufficient` lets users fall back to password authentication if their
FIDO2 key is unavailable.  Use `required` to mandate DDS authentication.
With `required` nobody can log in or use sudo while the DDS service is stopped.
Keep a root shell open while you test it, and keep another way in.

For a login from another machine (SSH) the person sees only that it did not
work. The reason is in the system log (authpriv).

**Supported module arguments:**

| Argument | Default | Description |
|---|---|---|
| `node_sock=PATH` | `/var/lib/dds/dds.sock` | Unix socket path for `dds-node` |
| `helper=PATH` | auto-detected | Explicit path to `dds-pam-helper` |
| `device_urn=URN` | `DeviceUrn` from `/etc/dds/policy-agent.json` | Device URN the node authorises the account mapping against |
| `debug` | off | Enable verbose syslog output |

The helper is located automatically in `/usr/lib/dds/`, `/usr/local/lib/dds/`,
`/usr/libexec/`, and `/usr/local/libexec/` when `helper=` is not specified.

#### Using a pre-computed assertion (CI / scripted environments)

For automated pipelines where a physical key is not available, supply a
pre-computed assertion JSON file:

```bash
dds-pam-helper --node-sock /var/lib/dds/dds.sock \
               --user alice \
               --device-urn urn:vouchsafe:device.xxx \
               --assertion-json ./assertion.json
```

The pre-computed assertion still goes through the account authorisation
step: the helper succeeds only if an applicable Linux policy maps the
credential's subject to `alice` on that device.

The JSON schema:

```json
{
  "credential_id":       "<base64url>",
  "authenticator_data":  "<base64url>",
  "client_data_hash":    "<base64url>",
  "signature":           "<base64url>",
  "client_data_json_b64": "<base64-standard, optional>",
  "subject_urn":          "dds:user:alice (optional)"
}
```

DDS has no working integration for the sshd option `AuthorizedKeysCommand`. For
SSH use `pam_dds` with `UsePAM yes`, or ordinary SSH keys.

### Report Applied State

After applying policy, the agents report the result to their node by
themselves (`POST /v1/windows/applied`, `/v1/macos/applied`,
`/v1/linux/applied`). The node accepts these reports only from the account
that is bound to the device, or from an administrator. An unchanged result is sent
once an hour; every change is sent at once.

To see what was applied on a machine:

| System | Do this |
|---|---|
| macOS, Linux | `sudo dds-status`: every policy with its version and *applied*, or *FAILED* with the reason |
| Windows | DDS Console → Service status → tab **Policies and software on this PC**: *Applied*, *Failed*, *Skipped* or *Audit only, nothing changed*, with the time and the reason. The list comes from `C:\ProgramData\DDS\applied-state.json` |

`dds platform windows applied --from-file <file>` (also `macos`, `linux`) sends a report by hand, for tests.

The Windows Auth Bridge calls `/v1/windows/claim-account` at a first sign-in.
For tests the same endpoint is reachable with
`dds platform windows claim-account --device-urn <urn> --session-token-b64 <base64>`.

### Reconciliation & Drift Detection

The Windows, Linux, and macOS policy agents automatically reconcile endpoint
state with the current policy on every poll cycle (every 60 seconds).

#### Windows Reconciliation

**Stale-item cleanup.** When you remove a directive from a policy (e.g., delete
a registry entry from the `registry` array, remove a user from `local_accounts`,
or unassign a software package), the agent detects that the item was previously
managed by DDS but is no longer desired. It then cleans up:

| Category | Cleanup action |
|---|---|
| Registry values | Deleted (within allowlist only). For the (Default) value only that value is deleted; the key goes too when nothing else is in it. |
| Local accounts | Disabled (not deleted, to preserve profiles) |
| Group memberships | User removed from the group |
| Software packages | Uninstalled silently with `msiexec /x` when DDS installed the package from an .msi. Packages that were on the PC before DDS stay, and so do packages recorded by version 1.8.4 or older. An .exe package is reported once as `[MANUAL]`. |
| Services | No stale-item cleanup — service directives are applied on the forward enforcement pass only. Removing a `services` entry from policy stops future enforcement but does not revert prior start/stop actions, because reversing "Stop" or "Configure" is ambiguous. |
| Password policy | No automatic stale-item cleanup — when the `password_policy` section is removed from all active policies, the agent emits a `[MANUAL]` reconciliation report reminding the operator to review the OS password-policy knobs manually. DDS cannot automatically revert OS-level password settings because the prior state is not tracked; this mirrors the same `[MANUAL]` pattern used by `services`. |

**Drift correction.** The Windows agent applies a policy again only when its
content changes, when the last attempt failed, or when the PC joins or leaves
a domain. Manual changes to DDS-managed settings are not corrected until then.
To force it, publish the policy with a higher version.

**Audit mode.** If any policy in the current cycle uses `enforcement: Audit`,
the reconciliation pass logs what *would* be cleaned up but does not actually
remove anything. Use this for dry-run validation before switching to `Enforce`.

**Safety guarantees:**
- Accounts and group memberships that were there before DDS are never
  disabled, deleted or removed. The same holds for packages, and for a registry
  value that already had the wanted content.
- If DDS replaced a different registry value, that earlier value is not restored:
  the value is deleted. Write down the earlier value if you need it.
- A cleanup that fails is reported as `failed` and tried again on every poll
  until it works.
- An account that was disabled because its policy was withdrawn is enabled
  again when the policy comes back.
- Registry cleanup respects the same allowlist as forward enforcement.
- The agent tracks managed items in `%ProgramData%\DDS\applied-state.json`
  under the `managed_items` key. If this file is damaged, the agent sets it aside
  with the ending `.damaged` and uses the backup copy. Without a backup DDS no
  longer knows which accounts and settings it made. It will not remove them when a
  policy is withdrawn; check them by hand.

**Example: removing a registry entry from policy.**

Before (policy has the entry):
```json
{
  "windows": {
    "registry": [
      {"hive":"LocalMachine","key":"SOFTWARE\\Policies\\DDS\\Feature","name":"Enabled","value":{"Dword":1},"action":"Set"}
    ]
  }
}
```

After (entry removed from policy): the agent detects `Enabled` is no longer
desired, deletes it from the registry, and updates its managed-items tracking.

#### Linux Reconciliation

**Stale-item cleanup.** The Linux agent runs the same reconciliation algorithm.
After applying all current policies, it computes the difference between the
set of DDS-managed resources from the previous cycle and the resources declared
in the current policy set. Items no longer desired are cleaned up:

| Category | Cleanup action |
|---|---|
| Local users | Disabled with `usermod -L -e 1` (not deleted, to keep home directories and logs); for accounts with a user id below 1000 only the password is locked. Enabled again when a policy asks for the account again. |
| Supplementary group memberships | Removed via `gpasswd -d <user> <group>` for each `username:group` pair that was previously managed but is no longer declared in any current policy |
| Managed files | Deleted from the filesystem |
| Packages | Removed via the host package manager (`apt-get remove`, `dnf remove`, etc.) |
| `sysctl` keys | Removed from `/etc/sysctl.d/60-dds-managed.conf` and `sysctl --system` re-run |
| `ssh` drop-in | Removed from `/etc/ssh/sshd_config.d/60-dds.conf` if no current policy declares an `ssh` field with at least one recognized valid directive (absent field, `null`, or all-invalid values are all treated the same). sshd is reloaded afterwards. |
| `systemd` drop-ins | Deleted from `/etc/systemd/system/<unit>.d/` when the `ConfigureDropin` directive is removed; `daemon-reload` is triggered after each deletion |
| `systemd` unit state | No stale-item cleanup — enable/disable/start/stop directives are applied on the forward pass only; reversing them is ambiguous |
| `sudoers` drop-ins | Deleted from `/etc/sudoers.d/` when the `content` field is empty or the directive is removed |

A clean-up that fails is reported as failed, stays in the inventory and is
tried again on every poll. In the state file it is the entry
`_reconciliation`.

**Drift correction.** The Linux agent uses a content-hash idempotency model: a
policy is re-applied only when its content changes. Manual changes to DDS-managed
files, kernel parameters, or sshd drop-ins are **not** automatically corrected
until the policy is next updated. To force re-application, bump the policy
version so the hash changes. A policy that failed is tried again on every poll
until it works; only the parts that already restarted a service are not
repeated. An unchanged failure is reported to the node once an hour; every
change is reported at once.

**Audit mode.** `AuditOnly: true` in `/etc/dds/policy-agent.json` stops every
change on this device, even for a policy marked `Enforce`. The agent logs what
it would do and reports the policies as skipped with the reason. Set it to
`false` and restart `dds-policy-agent` to apply them. To try a single policy,
leave `AuditOnly` at `false` and set `"enforcement": "Audit"` in that policy.

**Safety guarantees:**
- Only items that DDS previously created/set are touched — pre-existing system
  state (users, files, packages not managed by DDS) is never modified.
- User deletion is refused for accounts not tracked in the DDS managed-set,
  preventing accidental removal of pre-existing local accounts.
- Package removal is refused for packages not previously installed by DDS.
- The agent tracks managed items in `/var/lib/dds/policy-agent/applied-state.json`
  under the `managed_usernames`, `managed_paths`, `managed_packages`,
  `managed_sudoers_filenames`, `managed_systemd_dropins`, and `managed_groups` keys.

#### macOS Reconciliation

**Stale-item cleanup.** The macOS agent runs the same reconciliation algorithm.
After applying all current policies, it computes the difference between the
set of DDS-managed resources from the previous cycle and the resources declared
in the current policy set. Items no longer desired are cleaned up:

| Category | Cleanup action |
|---|---|
| Managed preferences | Preference key deleted via `defaults delete` |
| Local accounts | Disabled (not deleted, to preserve home directories) via `dscl` |
| Group memberships | User removed from group via `dseditgroup` |
| launchd jobs | Unloaded via `launchctl bootout` |
| Configuration profiles | Removed via `profiles remove -identifier` |
| Software packages | Audit-log only — macOS has no universal package-remove primitive; stale packages are flagged for manual uninstall |

**Drift correction.** The macOS agent uses a content-hash idempotency model: a
policy is re-applied only when its content changes. Manual changes to
DDS-managed preference plists, launchd jobs, or profiles are **not**
automatically corrected until the policy is next updated. To force
re-application, bump the policy version so the hash changes.

**Audit mode.** If any policy in the current cycle uses `enforcement: Audit`,
the global mode is demoted to Audit for that cycle. The reconciliation pass logs
what *would* be cleaned up but does not remove or disable anything.

**Safety guarantees:**
- Accounts and group memberships that were there before DDS are never
  disabled, deleted or removed. The same holds for launchd jobs and packages, and
  for a preference that already had the wanted value.
- If DDS replaced a different preference value, that earlier value is not restored:
  the value is deleted. Write down the earlier value if you need it.
- A cleanup that fails is reported as `failed` and tried again on every poll
  until it works.
- An account that was disabled because its policy was withdrawn is enabled
  again when the policy comes back.
- Account disablement is refused for accounts not tracked in the DDS managed-set,
  preventing accidental disablement of pre-existing local accounts.
- Explicit `Uninstall` directives are now supported via the `uninstall_script` field (requires `AllowInlinePackageScripts: true`). Stale packages (previously installed but no longer in any applicable policy) still require manual removal — there is no automatic reconciliation-driven uninstall.
- The agent tracks managed items in `/Library/Application Support/DDS/state/applied-state.json`
  under the `managed_items` key, keyed by enforcer category (`preferences`,
  `accounts`, `account_groups`, `launchd`, `profiles`, `software_managed`). If this
  file is damaged and there is no backup, DDS no longer knows which accounts and
  settings it made. It will not remove them when a policy is withdrawn; check them
  by hand.

---

## Windows Deployment

### Components

| Component | Type | Purpose |
|---|---|---|
| `dds-node.exe` | Rust binary (Windows Service) | P2P node + HTTP API |
| `dds.exe` | Rust binary (CLI) | Admin and operator commands (same binary as `dds` on Linux/macOS) |
| DDS Credential Provider | C++ COM DLL | Logon screen FIDO2 tile |
| DDS Auth Bridge | C++ Windows Service | Mediates between CP and dds-node |
| DDS Policy Agent | .NET Windows Service | Enforces GPO-equivalent policy |
| DDS Tray Agent | C++ desktop app | Enrollment, vault-refresh, and notification UI; auto-starts on every interactive logon |
| DDS Console | PowerShell WPF GUI | Start or join a domain, people, admins, accounts, policies and service status (`DdsConsole.ps1`) |

### Architecture

```
Windows Logon Screen
  └── DDS Credential Provider (COM DLL)
        └── Named pipe (TLV protocol)
              └── DDS Auth Bridge (Windows Service)
                    └── Named pipe dds-api
                          └── dds-node (Windows Service)
```

### Installation

**Option A — MSI installer (recommended):**

Download or build the MSI package, then run:

```powershell
msiexec /i DDS-<version>-x64.msi /qn
```

The MSI installs all components to `C:\Program Files\DDS\`, registers three
Windows Services (`DdsNode`, `DdsAuthBridge`, `DdsPolicyAgent`), registers
the Credential Provider COM DLL in System32, and creates
`C:\ProgramData\DDS\` for vault/logs/state. Configuration templates are
installed to `C:\Program Files\DDS\config\` (`node.toml` and
`appsettings.json`). `C:\Program Files\DDS\bin\` is appended to the
machine-wide `PATH` (`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`)
so `dds` and the other helper binaries are available from every shell opened
after the installation; it is removed cleanly on uninstall.

A scheduled task runs every 5 minutes, also on battery. It starts DDS services
that stopped with an error (event 1003) and restarts the node when a machine
stays connected but not admitted. A service that you stop or disable yourself
stays stopped. Event 1004 means that the services could not be checked.

**Firewall.** The MSI does not open the Windows firewall. Run both commands on
every Windows PC, in PowerShell as administrator:

```powershell
New-NetFirewallRule -DisplayName 'DDS TCP 4001' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 4001 -Program 'C:\Program Files\DDS\bin\dds-node.exe' -Profile Private,Domain
New-NetFirewallRule -DisplayName 'DDS UDP 5353' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 5353 -Program 'C:\Program Files\DDS\bin\dds-node.exe' -Profile Private,Domain
```

TCP 4001 is for the connection between the machines, UDP 5353 for finding each
other in the same network. For machines in different networks see
[No peers connecting](#no-peers-connecting).

To build the MSI locally:

```powershell
cd platform\windows\installer
.\Build-Msi.ps1 -Platform x64   # or arm64
```

**Option B — Manual build:**

```cmd
cargo build --workspace --release
msbuild platform\windows\native\DdsNative.sln /p:Configuration=Release /p:Platform=x64
dotnet publish platform\windows\DdsPolicyAgent\DdsPolicyAgent.csproj -c Release --runtime win-x64 --self-contained -p:PublishSingleFile=true
```

Then register services and the Credential Provider COM DLL manually.
The MSI source (`platform/windows/installer/DdsBundle.wxs`) documents the
exact registry keys, service definitions, and COM registration needed.

### Uninstallation

Use `platform\windows\installer\scripts\Uninstall-Dds.ps1` for a full,
clean removal. The script self-elevates via UAC and goes beyond
`msiexec /x` to strip residue the MSI deliberately leaves behind:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File `
    "C:\Program Files\DDS\bin\Uninstall-Dds.ps1" -Force
```

Flags:

- `-Force` — skip the `WIPE` confirmation prompt
- `-KeepData` — uninstall the MSI and remove the Credential Provider, but
  preserve `C:\ProgramData\DDS\`, `%LOCALAPPDATA%\DDS\`,
  `HKLM\SOFTWARE\DDS`, and `%TEMP%\dds-*.log` transcripts. Use when
  reinstalling the same domain identity.
- `-InstallRoot <path>` / `-DataRoot <path>` — override the defaults
  (`C:\Program Files\DDS` and `C:\ProgramData\DDS`).

What it removes:

1. Resolves every installed `ProductCode` under the DDS `UpgradeCode`
   (`{F1A2B3C4-…}`) via the `WindowsInstaller` COM object and runs
   `msiexec /x /qn /norestart /l*v` against each — survives version
   bumps without hardcoding a ProductCode.
2. Stops `DdsPolicyAgent`, `DdsAuthBridge`, `DdsNode`. Force-deletes
   any leftover service via `sc.exe delete`.
3. Strips the Credential Provider, which `DdsBundle.wxs` marks
   `Permanent="yes"` (logonui.exe may have the DLL mapped at LSA-logon
   time):
   - `C:\Windows\System32\DdsCredentialProvider.dll` (falls back to
     `MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT)` if the file is locked —
     in that case the script reports `REBOOT REQUIRED`)
   - `HKLM\SOFTWARE\Classes\CLSID\{a7f3b2c1-…}` (and `InprocServer32`)
   - `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{a7f3b2c1-…}`
4. Removes the `DdsAuthBridge` event-log source
   (`HKLM\SYSTEM\…\EventLog\Application\DdsAuthBridge`) — registered at
   first run by `EventLogger.cpp` and never tracked by the MSI.
5. Wipes (unless `-KeepData`):
   - `C:\Program Files\DDS\` — the entire install dir. `node.toml` and
     `appsettings.json` are `NeverOverwrite + Permanent`, so MSI uninstall
     keeps them, and a surviving `node.toml` would tie a fresh install to
     the old domain.
   - `C:\ProgramData\DDS\` — node identity, vault, FIDO2 state, audit logs
   - `%LOCALAPPDATA%\DDS\`
   - `HKLM\SOFTWARE\DDS` (entire subtree — covers AuthBridge stamp,
     `Version`, future stamps)
   - `%TEMP%\dds-{bootstrap,bootstrap-console,console,deviceenroll,enroll,enroll-out,join}-*.log`
     wizard transcripts (`dds-bootstrap-console-*` and `dds-enroll-out-*`
     are produced by `DdsConsole.ps1`). The script's own
     `%TEMP%\dds-uninstall-*.log` files are kept so a failed run
     remains debuggable.
6. Final sanity check verifies no services, install dir, data dir, or
   credential-provider registry keys are left. Exits `1` with a residue
   report otherwise.

If this PC holds the domain signing key, the script and the MSI uninstall
first copy it to `%ProgramData%\DDS-domain-key-<domain>-<time>`, a folder only
administrators can open. Move it to a safe place. `-KeepData` works with DDS
versions after 1.8.4; for older versions the script stops before it removes
anything.

Exit codes: 0 = removed, 1 = failed, 3 = cancelled.

> **Warning:** wiping `C:\ProgramData\DDS\` destroys the node's libp2p
> PeerId, admission cert, vault, and FIDO2 enrollment. The reinstalled
> node must be re-admitted by an admin (see
> [Adding Nodes](#adding-nodes)) and any users must re-enroll FIDO2
> credentials. Use `-KeepData` to retain the identity across a
> reinstall of the same MSI.

For per-domain reset (wipe identity but leave the MSI installed), use
[`Reset-DdsBootstrap.ps1`](#reset-ddsbootstrapps1) instead.

### Data Paths (Windows)

| Path | Purpose |
|---|---|
| `C:\Program Files\DDS\bin\` | Binaries (dds-node, **dds** CLI, Auth Bridge, Policy Agent, Tray Agent). This directory is appended to the machine-wide `PATH` by the MSI. |
| `C:\Program Files\DDS\config\node.toml` | Node configuration |
| `C:\Program Files\DDS\config\appsettings.json` | Policy Agent configuration |
| `C:\ProgramData\DDS\` | Runtime data directory (vault, logs, applied-state). MSI install applies SDDL `D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` so only `LocalSystem` and `BUILTIN\Administrators` have access — child files inherit. See `dds-node restrict-data-dir-acl` and the MSI's `CA_RestrictDataDirAcl` custom action. |
| `C:\ProgramData\DDS\node-data\` | Node database, keys, admission cert |
| `C:\ProgramData\DDS\node-data\domain.toml` | Domain public identity |
| `C:\ProgramData\DDS\node-data\admission.cbor` | Admission certificate |
| `C:\ProgramData\DDS\applied-state.json` | What the policy agent applied on this PC |
| `C:\ProgramData\DDS\logs\dds-node.log` | Log of the DdsNode service, including why it stopped; the previous one is `dds-node.log.1` |
| `C:\Windows\System32\DdsCredentialProvider.dll` | Credential Provider COM DLL |

### Validating

Run the full Windows E2E smoke test:

```powershell
.\platform\windows\e2e\smoke_test.ps1
```

Or test individual layers:

```powershell
# Rust FIDO2 E2E
cargo test -p dds-node --test cp_fido_e2e

# .NET policy agent tests
dotnet test
```

See [platform/windows/e2e/README.md](../platform/windows/e2e/README.md) for the full test matrix.

### Windows MSI Helper Commands

The MSI installer runs several `dds-node.exe` custom actions during install and
repair. These commands are safe to run manually for debugging or re-application.

#### `dds-node stamp-agent-pubkey`

Derives the node's Ed25519 public key from `<data_dir>/node_key.bin` (creating
the identity if absent) and writes the Base64-encoded key into the
`DdsPolicyAgent.PinnedNodePubkeyB64` field of the Policy Agent's
`appsettings.json`. The Policy Agent fails closed when this field is empty, so
without this stamp the service would crash-loop on first start.

```powershell
dds-node.exe stamp-agent-pubkey `
    --data-dir   "C:\ProgramData\DDS\node-data" `
    --config-dir "C:\Program Files\DDS\config"
```

Sample output (file present):

```
Stamped Policy Agent PinnedNodePubkeyB64 from C:\ProgramData\DDS\node-data\node_key.bin into appsettings.json (config_dir=C:\Program Files\DDS\config)
```

If `appsettings.json` is not found in `config_dir` (or
`%ProgramFiles%\DDS\config\` as a fallback), the command succeeds silently
with a "nothing to stamp" notice. This is the expected outcome on dev/loadtest
hosts without the Policy Agent installed.

The command is idempotent — re-running after a repair or re-provision prints
the same pubkey and leaves `appsettings.json` unchanged.

MSI custom action: `CA_StampAgentPubkey` (runs after `CA_Provision`).

#### `dds-node seal-passphrase` (Windows only)

Generates a cryptographically random 32-byte passphrase, DPAPI-seals it for
the local machine account, and writes the sealed blob to
`%ProgramData%\DDS\node-passphrase.dpapi`. The plaintext passphrase is printed
to stdout once so the operator can set `DDS_NODE_PASSPHRASE` for the initial
`rewrap-identity` call.

```powershell
# Run once during initial setup (requires elevation for %ProgramData%\DDS\):
$pass = dds-node.exe seal-passphrase
$env:DDS_NODE_PASSPHRASE = $pass
dds-node.exe rewrap-identity --data-dir "C:\ProgramData\DDS\node-data"
```

An existing blob is refused unless `--force` is passed (overwriting makes
previous node keys unreadable unless `rewrap-identity` is also run):

```powershell
dds-node.exe seal-passphrase --force          # regenerate
dds-node.exe seal-passphrase --out <PATH>     # write to a custom path
```

The sealed blob is consumed at node start by the built-in `service-run`
subcommand. The MSI registers the Windows service with:

```
dds-node.exe service-run --config "<DIR_CONFIG>node.toml"
    --unseal-passphrase-from "%ProgramData%\DDS\node-passphrase.dpapi"
```

`service-run` reads the DPAPI blob at `--unseal-passphrase-from`, calls
`CryptUnprotectData`, sets `DDS_NODE_PASSPHRASE` in-process, and then
starts the node — all before the Service Control Manager dispatcher is
entered. See `platform/windows/installer/DdsBundle.wxs` and
`dds-node/src/win_service.rs` for the full sequence.

> **Note:** `service-run` is an internal SCM dispatch path used only by
> the service registration. Do not invoke it directly from a shell — use
> `dds-node run <config.toml>` for interactive starts.

> **Note:** `seal-passphrase` is only functional on Windows (DPAPI). On
> macOS/Linux the equivalent is the `dds-keychain-seal` / `dds-tpm-seal`
> helper scripts described in the sealed-passphrase runbooks.

#### `dds-node restrict-data-dir-acl`

Applies a restrictive DACL (`D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`) to
`<data_dir>` so that only `LocalSystem` and `BUILTIN\Administrators` have
access — child files inherit. On non-Windows this is a friendly no-op.

```powershell
dds-node.exe restrict-data-dir-acl --data-dir "C:\ProgramData\DDS"
```

MSI custom action: `CA_RestrictDataDirAcl` (runs before `CA_Provision`).

### Using the `dds` CLI on Windows

The MSI places `dds.exe` on the machine-wide `PATH` (see [Installation](#installation)). On Windows the CLI defaults to `pipe:dds-api` — no `--node-url` flag is required for a standard MSI installation. Open the window as administrator:

```powershell
dds status           # the running node: machines, admins, what needs attention
dds status --local   # counters from the files, node stopped
dds health           # orchestrator-friendly /readyz check
dds stats            # more counters of the running node
```

All three CLI transport schemes work on Windows; pass `--node-url` to
override the default:

| `--node-url` value | When to use |
|---|---|
| _(omitted)_ → `pipe:dds-api` | Standard MSI install (default) |
| `pipe:<name>` | Custom `api_addr = "pipe:<name>"` in `node.toml` |
| `http://127.0.0.1:<port>` | Dev or hand-installed node still on TCP loopback |

> **Note:** `unix:` URLs are not supported on Windows; use `pipe:` instead.

### DDS Console

The MSI installs a PowerShell WPF GUI (`DdsConsole.ps1`) reachable from the
Start menu under **DDS → DDS Console**. It wraps the most common operator
workflows in a graphical interface and requires no CLI familiarity.

The start page asks what you would like to do:

| Choice | What it does |
|---|---|
| **Start a new DDS domain** | Runs `Bootstrap-DdsDomain.ps1`: domain name, organization tag, security key or passphrase. At the end **Register admin key** creates the first admin and **Save provision bundle...** saves the file for more machines. |
| **Join an existing DDS domain** | Pick or drop the `.dds` file. A second window opens for the fingerprint check and the admin's security key or passphrase. Afterwards `Enroll-DdsDevice.ps1` registers this PC and starts the services. Double-clicking a `.dds` file opens this page too. |
| **Set up passwordless sign-in for this account** | Registers a security key for the Windows account that is signed in. |
| **Create a user account / manage policy** | The Users & Policy page: register a person, approve them, create their Windows account, and publish any other policy. |
| **View status / open Tray Agent** | The Service status page, see below. |

The **Service status** page shows the three services (`DdsNode`,
`DdsAuthBridge`, `DdsPolicyAgent`), the connection to the node and the end of
`authbridge.log`. Its buttons start or stop the services, open
**Users & Policy...**, **Manage people & admins...** and **Leave domain...**,
save the provision bundle, and run **Check replication**
(`Verify-DdsReplication.ps1`). When `DdsNode` stopped, the page says why. It also
shows the warnings of the node and until when this PC is a member of the domain.
The tab **Policies and software on this PC** lists what was applied here, with the
reason when something failed.

**Check replication** needs the console opened as administrator. It ends with one
line, *Replication: OK* or *Replication: PROBLEM (see above)*. As a script it ends
with exit code 0 or 1.

### Windows Onboarding Scripts

The wizard (`DdsConsole.ps1`) delegates its three setup branches to three
standalone PowerShell scripts. These scripts can also be run directly —
useful for automated or unattended deployments and for troubleshooting
wizard failures.

All scripts self-elevate via UAC when not already running as Administrator.

#### `Bootstrap-DdsDomain.ps1`

Automates the full 9-step first-node setup (the Branch A / "New Domain"
path). Equivalent to the manual steps in
[Creating a Domain](#creating-a-domain) and [Adding Nodes](#adding-nodes)
run together on the first Windows host.

```powershell
# Interactive (prompts for name + org hash):
& "C:\Program Files\DDS\bin\Bootstrap-DdsDomain.ps1"

# Scripted (no prompts):
& "C:\Program Files\DDS\bin\Bootstrap-DdsDomain.ps1" `
    -Name    acme.corp `
    -OrgHash acme

# Passphrase mode instead of FIDO2:
& "C:\Program Files\DDS\bin\Bootstrap-DdsDomain.ps1" `
    -Name acme.corp -OrgHash acme -NoFido2

# Skip confirmation when re-bootstrapping over existing state:
& "C:\Program Files\DDS\bin\Bootstrap-DdsDomain.ps1" `
    -Name acme.corp -OrgHash acme -Force

# The same on a machine that holds the existing domain's key.
# Copy domain_key.bin and domain.toml to a safe place first:
& "C:\Program Files\DDS\bin\Bootstrap-DdsDomain.ps1" `
    -Name acme.corp -OrgHash acme -Force -DeleteDomainKey
```

What it does (steps printed as `[N/9] …` to stdout):

1. `init-domain` — creates the domain key (FIDO2 or passphrase).
2. `create-provision-bundle` — writes `C:\ProgramData\DDS\provision.dds`
   for sibling nodes.
3. `seal-passphrase` and `gen-node-key` — generates and DPAPI-seals a random
   node passphrase, so the `DdsNode` service can unseal it at every start
   without operator input, then generates the libp2p peer identity.
4. `admit` — self-issues an admission cert (10-year TTL).
5. Writes `C:\Program Files\DDS\config\node.toml` with the operator's SID
   added to `windows_admin_sids` so bootstrap-time API calls succeed.
6. Starts `DdsNode` and waits for the named-pipe API.
7. `POST /v1/enroll/device` — registers this machine.
8. Stamps `DeviceUrn` + `PinnedNodePubkeyB64` into `appsettings.json` and
   `HKLM\SOFTWARE\DDS\AuthBridge\DeviceUrn`.
9. Starts `DdsAuthBridge` and `DdsPolicyAgent`.

On completion a human-readable summary and `C:\ProgramData\DDS\bootstrap.env`
are written. A progress transcript is saved to `%TEMP%\dds-bootstrap-*.log`.

> **Re-bootstrap:** Running the script when `domain.toml` or `node_key.bin`
> already exist prints a list of existing files and asks for `WIPE`
> confirmation (bypassed by `-Force`). Any users and sibling nodes must
> re-enroll.
>
> If `domain_key.bin` is on the machine, the script needs a separate yes,
> because the existing domain cannot be managed without that key: type
> `DELETE KEY` at the second prompt, or pass `-DeleteDomainKey`. With
> `-Force` alone it stops before changing anything (exit code 3). Before it
> wipes the key, the script saves a copy in a new folder
> `%ProgramData%\DDS-domain-key-...` that only Administrators can open. In the
> wizard, **Wipe any existing domain state** saves and checks a copy of the
> key, at a place you choose, first.

#### `Enroll-DdsDevice.ps1`

Handles steps 6–9 only: start the node, enroll this machine, stamp
`appsettings.json`, start the remaining services. Always run with
`--no-start` on the preceding provision call (the wizard does this
automatically):

```powershell
# Wizard / scripted Join path — provision first (no-start), then enroll:
dds-node.exe provision --no-start D:\provision.dds
& "C:\Program Files\DDS\bin\Enroll-DdsDevice.ps1"

# Explicit org_unit override:
& "C:\Program Files\DDS\bin\Enroll-DdsDevice.ps1" -OrgUnit acme
```

`dds-node provision --no-start` writes `admission.cbor` and `domain.toml`
into `%ProgramData%\DDS\node-data\` and a complete node config to
`%ProgramData%\DDS\dds.toml`. Because the DdsNode Windows service reads
`C:\Program Files\DDS\config\node.toml` (the MSI-shipped stub that has no
`[domain]` section), `Enroll-DdsDevice.ps1` automatically patches `node.toml`
from `dds.toml` before starting the service. This is transparent and
idempotent — re-running the script on an already-patched node is safe.

On Windows `dds-node provision` only writes the files, with or without
`--no-start`; it ends with "On Windows, finish setup with
Enroll-DdsDevice.ps1." Use `--no-start` anyway: versions up to 1.8.4 need it.

The script registers the PC again each time it runs: the PC gets a new URN.
Policies that name the old URN must be changed then.

The script emits `##DDS-DEVICE-ENROLL## phase=<slug>` markers that the
wizard tails for progress. Useful for scripted provisioning pipelines that
want to parse completion state without screen-scraping.

#### `Get-DdsOnboardingState.ps1`

A read-only probe that returns a `[pscustomobject]` describing the current
install and provisioning state. Used by the wizard to pick the initial
branch; also useful in deployment scripts.

```powershell
$state = & "C:\Program Files\DDS\bin\Get-DdsOnboardingState.ps1"
$state.Branch              # Recommended wizard branch
$state.DomainProvisioned   # $true when domain.toml + admission.cbor exist
$state.NodeServiceState    # 'Running', 'Stopped', 'NotRegistered', …
$state.NodePipeOpen        # $true when \\.\pipe\dds-api is available
$state.VaultHasCurrentUser # $true / $false / $null (unknown / unreadable)
```

Possible `Branch` values:

| Value | Meaning |
|---|---|
| `NewDomain` | No `domain.toml` — run `Bootstrap-DdsDomain.ps1` |
| `JoinDomain` | No `domain.toml` but `-BundlePath` was supplied — run `dds-node provision --no-start` then `Enroll-DdsDevice.ps1` |
| `EnrollUser` | Domain provisioned, current user not in vault — user should enroll FIDO2 |
| `Health` | Fully provisioned and current user enrolled |
| `ResumeBootstrap` | A `.in-progress.json` resume marker exists (bootstrap interrupted) |
| `Welcome` | Provisioned but vault state unknown — let the user decide |

Pass `-BundlePath <path.dds>` to pre-load a provision bundle:

```powershell
$state = & "C:\Program Files\DDS\bin\Get-DdsOnboardingState.ps1" `
    -BundlePath "D:\provision.dds"
if ($state.Branch -eq 'JoinDomain') {
    dds-node.exe provision --no-start "D:\provision.dds"
    & "C:\Program Files\DDS\bin\Enroll-DdsDevice.ps1"
}
```

#### `Reset-DdsBootstrap.ps1`

Wipes DDS provisioning state on the local machine so the onboarding wizard
can restart bootstrap from a clean slate. Leaves the MSI's installed binaries,
services registrations, and data-dir DACL intact — only the per-domain identity
is removed. Intended for the wizard's "Discard and restart" button and for
operator recovery after a failed or partial bootstrap.

```powershell
# Interactive (prompts for 'WIPE' confirmation):
& "C:\Program Files\DDS\bin\Reset-DdsBootstrap.ps1"

# Skip confirmation prompt:
& "C:\Program Files\DDS\bin\Reset-DdsBootstrap.ps1" -Force

# The same on a machine that holds the domain key.
# Copy domain_key.bin and domain.toml to a safe place first:
& "C:\Program Files\DDS\bin\Reset-DdsBootstrap.ps1" -Force -DeleteDomainKey
```

What it does:

1. Self-elevates via UAC if not already running as Administrator.
2. Lists what will be removed and asks for `WIPE`. If the domain signing key
   (`node-data\domain_key.bin`) is on this PC, it asks for `DELETE KEY` too
   (`-DeleteDomainKey` answers that one). With `-Force` alone it refuses at
   this point and changes nothing.
3. Stops `DdsPolicyAgent`, `DdsAuthBridge`, and `DdsNode` and waits up to
   30 seconds for each.
4. Removes the following files and directories:
   - `%ProgramData%\DDS\node-data\` (entire directory — libp2p keypair,
     domain key, admission cert, node database)
   - `%ProgramData%\DDS\node_key.bin`
   - `%ProgramData%\DDS\node-passphrase.dpapi`
   - `%ProgramData%\DDS\provision.dds`
   - `%ProgramData%\DDS\dds.toml`
   - `C:\Program Files\DDS\config\node.toml` (replaced by the unconfigured
     template `config\node.toml.dist`)
   - `%ProgramData%\DDS\bootstrap\.in-progress.json` (resume marker)
   - `%ProgramData%\DDS\join.env`
   - `%ProgramData%\DDS\bootstrap.env`
5. Clears the `DeviceUrn` value under `HKLM\SOFTWARE\DDS\AuthBridge` and the key
   `HKLM\SOFTWARE\DDS\State`, which hold what DDS noted about the old domain. The
   Auth Bridge writes `State` again when it starts. The vault with the stored
   Windows passwords is kept.
6. Checks what is left. If something could not be removed, it prints
   "Reset is NOT complete" with the list.

Exit codes: `0` wiped; `3` nothing was changed (cancelled, or refused because
of the domain key); `4` something could not be removed; `1` another error.

After reset, re-run the onboarding wizard (or `Bootstrap-DdsDomain.ps1` /
`Enroll-DdsDevice.ps1` directly) to bootstrap or join again.

> **Note:** `Reset-DdsBootstrap.ps1` is a lighter alternative to
> `Uninstall-Dds.ps1` when you want to keep the MSI installed. For a full
> removal of all DDS components, use `Uninstall-Dds.ps1 -Force` instead.

Parameters:

| Parameter | Default | Description |
|---|---|---|
| `-Force` | `$false` | Skip the `WIPE` confirmation prompt. Does not cover the domain key |
| `-DeleteDomainKey` | `$false` | Also delete `domain_key.bin` if it is on this machine. Back it up first |
| `-InstallRoot` | `C:\Program Files\DDS` | DDS install directory |
| `-DataRoot` | `C:\ProgramData\DDS` | DDS data directory |

### DDS Tray Agent — Autostart and Vault Refresh

The MSI installs an `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
entry that launches `DdsTrayAgent.exe --minimized` for every interactive
logon (all users on the machine). There is one tray per signed-in session.
The auto-started tray has no administrator rights; steps that change protected
data ask for them. The Auth Bridge publishes which accounts have a stored
password (SIDs only) and whether this PC is in a domain in
`HKLM\SOFTWARE\DDS\State`, so the tray can show the status and the password
prompt without those rights.

If the domain has no administrator yet, choose **Admin Setup** in the DDS tray
menu on the PC where the domain was created. DDS Console offers this step only at
the end of its New Domain wizard.

The Tray Agent includes a **PasswordChangeMonitor** that detects Windows and
AD password changes and prompts the user to refresh the DDS vault:

| Trigger | Mechanism |
|---|---|
| Logon / session unlock | `WTSRegisterSessionNotification` |
| Mid-session password change | 60-second `SetTimer` poll |

Detection uses `NetUserGetInfo` level 11 (`password_age` field). The
computed "password set time" (`now − password_age`) is persisted to
`%LOCALAPPDATA%\DDS\pwd_state.txt` so the monitor does not re-prompt across
reboots. `DsGetDcNameW` is used to target a domain controller for AD users;
local SAM accounts fall back to a NULL server argument.

The monitor only prompts when the user has a vault entry (no prompt for
users who have never enrolled), applies a 300-second tolerance to absorb
clock jitter, and suppresses overlapping prompts.

When the user confirms the refresh, the Tray Agent runs `RefreshVaultFlow`,
which checks the new password with Windows, re-derives the FIDO2 `hmac-secret`
and re-encrypts the password in the vault. The Auth Bridge notices the
refreshed entry, so the next sign-in is not held back by the 15-minute
lockout protection.

---

## macOS Deployment

### Components

| Component | Type | Purpose |
|---|---|---|
| `dds-node` | Rust binary (LaunchDaemon) | P2P node + HTTP API |
| DDS Policy Agent | .NET self-contained binary (LaunchDaemon) | Enforces macOS policy (preferences, accounts, launchd, profiles, software) |
| `dds-bootstrap-domain` | Shell script | Genesis ceremony + first-node setup |
| `dds-enroll-admin` | Shell script | First admin and the join file `provision.dds` |
| `dds-domain` | Shell script | Menu: start a domain, add or join a machine, status, decommission |
| `dds-user` | Shell script | Menu: enrol, approve and offboard people, promote and demote admins |
| `dds-account` | Shell script | Menu: local accounts by policy |
| `dds-status` | Shell script | Health of this node and the policies applied here |
| `dds-verify-replication` | Shell script | Checks that this node is in sync with the others |
| `dds-admit-node` | Shell script | Issues admission certs for sibling nodes |
| `dds-uninstall` | Shell script | Removes DDS from this Mac |
| `dds-fido2` | Rust binary | Security-key ceremonies |
| `dds-fido2-test` | Rust binary | Interactive FIDO2 enrollment + auth testing |

### Architecture

```
launchd (system domain)
  ├── com.dds.node (LaunchDaemon)
  │     └── dds-node run /Library/Application Support/DDS/dds.toml
  │           └── Unix socket: /Library/Application Support/DDS/dds.sock
  └── com.dds.policyagent (LaunchDaemon)
        └── /usr/local/sbin/dds-policyagent-wrapper   (waits until this Mac is set up)
        └── DdsPolicyAgent.MacOS
              └── polls GET /v1/macos/policies, /v1/macos/software
              └── enforces via plutil, dscl, launchctl, profiles, installer
              └── reports POST /v1/macos/applied
```

### Enterprise Account Models

DDS treats three identities separately on macOS:

- the DDS subject in the trust graph;
- the local macOS account that owns the home folder and FileVault relationship;
- the enterprise directory / IdP identity that may own the login window.

The schema now has dedicated document types for the last two relationships:
`MacAccountBindingDocument` and `SsoIdentityLinkDocument`. Dedicated CLI / HTTP
admin flows for issuing those documents are still future work, but the model is
part of the design now and should guide deployments.

#### Standalone Macs (no external directory or IdP)

Use this model for field laptops, disconnected Macs, or small fleets where DDS
is allowed to own local account lifecycle.

- DDS can manage `local_accounts` policy entries.
- Users still sign in to macOS with the local account; DDS session bootstrap
  happens after OS login.
- The account is created with a random password that is not shown. Before the
  person can sign in, an administrator sets one on that Mac:
  `sudo sysadminctl -resetPasswordFor <user> -newPassword -`.
- DDS owns trust, device policy, software assignment, and local account policy.

Recommended flow:

1. Install the DDS macOS package.
2. Bootstrap or join the DDS domain.
3. Enroll the device and the user/admin FIDO2 credentials.
4. Publish `MacOsPolicyDocument` policy, including `local_accounts` if you want
   DDS-managed local users.
5. Keep the macOS login window and FileVault tied to the local macOS account.

#### Directory-bound or Platform SSO-managed Macs

Use this model for enterprise fleets where AD, Open Directory, LDAP, or MDM +
Platform SSO already owns login and account provisioning.

- Bind or enroll the Mac into that external identity system first.
- Install DDS after the Mac already has its enterprise login path.
- Do **not** rely on DDS `local_accounts` policy for these hosts.
- Use DDS for device enrollment, policy, software, trust graph, and post-login
  session/bootstrap work.

Recommended flow:

1. Complete directory binding or Automated Device Enrollment + Platform SSO.
2. Install the DDS macOS package.
3. Enroll the device into the DDS domain.
4. Enroll the user's DDS credential.
5. Let the user keep signing in through the existing directory / IdP path.
6. Use DDS after login for policy, software, and trust-based authorization.

Current limitation:

- The macOS policy agent refuses `local_accounts` mutation on directory-bound
  hosts today.
- Platform SSO coexistence is modeled in the DDS schema, but the login-window /
  FileVault integration path is still future `DdsLoginBridge` work.

### Installation

**Option A: Install the .pkg (recommended)**

Download the latest `DDS-Platform-macOS-<version>-<arch>.pkg` from the GitHub Releases page, or build it locally:

```bash
cd platform/macos/packaging
make pkg                              # release build
# or: make pkg BUILD_MODE=debug       # faster, for testing
```

Install:

```bash
sudo installer -pkg DDS-Platform-macOS-<version>-<arch>.pkg -target /
```

This installs:
- `/usr/local/bin/dds-node`, `dds`, `dds-fido2`, `dds-fido2-test`
- the `dds-…` scripts of the table above in `/usr/local/bin/`
- `/usr/local/lib/dds/DdsPolicyAgent.MacOS` + `appsettings.json`
- `/usr/local/sbin/dds-policyagent-wrapper`, which starts the policy agent
- `/Library/LaunchDaemons/com.dds.node.plist` (disabled)
- `/Library/LaunchDaemons/com.dds.policyagent.plist` (disabled)
- `/Library/Application Support/DDS/dds.toml.template`

Both LaunchDaemons start **disabled**. The bootstrap script enables them.

Installing a newer package over a joined node restarts DDS by itself and prints the new version. Services you disabled with `launchctl disable` stay off. An upgrade also repairs agent settings of early versions and shortens a policy agent log above 100 MB.

**Option B: Build from source**

```bash
cargo build --release -p dds-node -p dds-cli -p dds-fido2-cli --features dds-node/fido2
dotnet publish platform/macos/DdsPolicyAgent/DdsPolicyAgent.MacOS.csproj \
  -c Release -r osx-arm64 --self-contained true -p:PublishSingleFile=true
```

### First Node Setup (Genesis)

After installing the .pkg, bootstrap the first node:

```bash
sudo dds-bootstrap-domain
```

This interactive script:
1. Prompts for the domain name and a short organization name
2. Asks whether to protect the domain key with FIDO2 or a passphrase
3. Creates the domain (`init-domain`)
4. Generates a node key, self-admits, writes `dds.toml`
5. Starts `dds-node` via launchctl
6. Enrolls this Mac as a device
7. Starts the policy agent via launchctl
8. Saves state to `/Library/Application Support/DDS/bootstrap.env`

If a step fails or you press Ctrl-C, run the command again. It continues at the step where it stopped.

### Admin Enrollment (FIDO2)

After the domain is bootstrapped, enroll the first admin:

```bash
sudo dds-enroll-admin
```

This script:
1. Registers the admin with your security key
2. The node adds the admin to `trusted_roots` in `dds.toml` by itself; no restart is needed
3. Creates `/Library/Application Support/DDS/provision.dds` with this admin in it

If only the last step fails, repeat it with `sudo dds-enroll-admin --update-bundle`.

### Adding Sibling Nodes

**Option A: Single-file provisioning (recommended)**

`dds-enroll-admin` creates the `provision.dds` bundle. Run `sudo dds-domain` and choose "Add another machine to this domain" to see its path and fingerprint, then copy it to the new Mac (USB, SCP, etc.):

```bash
# On the new Mac (after installing the .pkg):
sudo dds-node provision /Volumes/USB/provision.dds
```

This single command:
1. Shows the fingerprint for comparison and opens the domain key (security-key touch or passphrase)
2. Generates a node key and signs an admission cert
3. Writes `dds.toml`
4. Starts both `dds-node` and the policy agent via launchctl
5. Enrolls the device
6. The domain key is zeroed in memory — never written to disk on the new machine

If it ends with "setup is NOT finished", do what the message says and run `sudo dds-node provision --resume`.

**Option B: Manual admission**

On the new Mac:

```bash
sudo dds-node gen-node-key --data-dir "/Library/Application Support/DDS/node-data" > join-request.txt
```

Copy `join-request.txt` to the admin Mac. There run:

```bash
sudo dds-admit-node
```

and give it the path of the file. It writes `admission.cbor`, `domain.toml` and `dds.toml` to `/Library/Application Support/DDS/join-<last 8 characters of the peer ID>/` and prints the commands for the new Mac. The Mac is then a member but not a registered device, so no policy reaches it until you run `sudo dds-node provision --resume` there.

**Option C: Windows sibling**

A Windows machine joins the same domain using the same `provision.dds` bundle:

```cmd
REM After installing the DDS MSI:
dds-node.exe provision --no-start E:\provision.dds
powershell -ExecutionPolicy Bypass -File "C:\Program Files\DDS\bin\Enroll-DdsDevice.ps1"
```

This joins the domain, registers the PC and starts the DDS services. Double-clicking the .dds file does the same in the DDS Console. The Windows Credential Provider tile appears on the logon screen once enrolled users sync via gossip (~60 seconds).

### Data Paths (macOS)

| Path | Purpose |
|---|---|
| `/Library/Application Support/DDS/node-data/` | Node database, keys, admission cert |
| `/Library/Application Support/DDS/dds.toml` | Node configuration |
| `/Library/Application Support/DDS/state/` | Applied policy state, launchd bindings |
| `/Library/Application Support/DDS/packages/` | Package download cache |
| `/Library/Application Support/DDS/profiles/` | Profile payload hashes |
| `/Library/LaunchDaemons/com.dds.node.plist` | dds-node LaunchDaemon |
| `/Library/LaunchDaemons/com.dds.policyagent.plist` | Policy agent LaunchDaemon |
| `/Library/Managed Preferences/` | Managed preference plists |
| `/var/log/dds/` | dds-node logs |
| `/var/log/dds-policyagent.{out,err}` | Policy agent logs |

### Policy Agent Configuration

The policy agent reads from `/Library/Application Support/DDS/appsettings.json`:

```json
{
  "DdsPolicyAgent": {
    "DeviceUrn": "urn:vouchsafe:...",
    "PinnedNodePubkeyB64": "<base64 ed25519 public key>",
    "NodeBaseUrl": "unix:/Library/Application Support/DDS/dds.sock",
    "PollIntervalSeconds": 60,
    "StateDir": "/Library/Application Support/DDS/state",
    "ManagedPreferencesDir": "/Library/Managed Preferences",
    "LaunchDaemonPlistDir": "/Library/LaunchDaemons",
    "LaunchAgentPlistDir": "/Library/LaunchAgents",
    "RequirePackageSignature": true,
    "AllowInlinePackageScripts": false
  }
}
```

`AllowInlinePackageScripts` (default `false`): must be set to `true` to run `pre_install_script`, `post_install_script`, or `uninstall_script` fields from `SoftwareAssignment` tokens. Leave disabled unless your policy model requires it.

Settings can also be overridden via environment variables (prefix `DdsPolicyAgent__`).

Both `DeviceUrn` and `PinnedNodePubkeyB64` are required: the agent does not
start without them. It prints one line that names the file, the setting and
the fix, and ends with exit code 78. `dds-bootstrap-domain` and
`dds-node provision` populate both fields automatically — the device
URN comes from the enrollment response and the pubkey is read from
`GET /v1/node/info` (or derived locally during single-file
provisioning). To rotate the pinned pubkey by hand (e.g. after
`dds-node rotate-identity`), `curl --unix-socket
/Library/Application\ Support/DDS/dds.sock http://localhost/v1/node/info`
returns the canonical `node_pubkey_b64` to copy in.

### Policy Enforcement Capabilities

| Capability | Backend | Notes |
|---|---|---|
| Managed preferences | `plutil` (binary plist) | Writes to `/Library/Managed Preferences/` |
| Local accounts | `dscl`, `pwpolicy`, `sysadminctl`, `dseditgroup` | Create/delete/disable users, admin group, hidden flag, and supplementary group memberships. `username` must be 1–255 chars, ASCII letters/digits/`.`/`_`/`-`, not starting with `-`. Shell must be an absolute path with no spaces or metacharacters. Group names in the `groups` array are validated (max 255 chars; must not start with `-`; no control characters) before each `dseditgroup` call; supplementary groups are applied whenever the policy is applied. Use only on standalone Macs; refuses on directory-bound machines today. |
| launchd services | `launchctl` bootstrap/bootout/kickstart | Configure, load, unload managed LaunchDaemons/Agents |
| Configuration profiles | `profiles` | Removal only. Installing from the command line is not possible on macOS 11 and later; the agent reports it as skipped with the reason. |
| Software install/uninstall | `/usr/sbin/installer` + `pkgutil` + `/bin/zsh` | HTTP download, SHA-256 verify, optional signature check. `Uninstall` action supported via `uninstall_script` field in the `SoftwareAssignment` token (requires `AllowInlinePackageScripts: true` in agent config); macOS has no universal package-removal primitive so the admin supplies an inline shell removal recipe. |

### Service Management

```bash
# Check service status
sudo launchctl list | grep dds

# Restart dds-node
sudo launchctl kickstart -k system/com.dds.node

# Restart policy agent
sudo launchctl kickstart -k system/com.dds.policyagent

# Stop services
sudo launchctl bootout system/com.dds.node
sudo launchctl bootout system/com.dds.policyagent

# View logs
tail -f /var/log/dds/dds-node.err
tail -f /var/log/dds-policyagent.err
```

If the policy agent log says "The policy agent waits, no policies are applied",
the setup of this Mac is not finished. Run the command that the line names.

`sudo dds-status` shows the services, the peer ID and the device ID of this Mac,
how many machines are connected and admitted, warnings, and every policy and
software assignment with its result. A line with *PROBLEM* or *ATTENTION* says
what to run. *audit* means that the policy only reports what it would change.

### Validating

Run the single-machine smoke test (no sudo required):

```bash
platform/macos/e2e/smoke-test.sh
```

This validates the full loop: domain init, node start, device enrollment, policy publish via gossip, agent enforcement (preferences, launchd state), and applied-state tracking.

For a full two-Mac mesh deployment test, see [platform/macos/e2e/README.md](../platform/macos/e2e/README.md).

Run the .NET unit tests:

```bash
dotnet test platform/macos/DdsPolicyAgent.Tests/DdsPolicyAgent.MacOS.Tests.csproj
```

---

## Linux Deployment

### Components

| Component | Type | Purpose |
|---|---|---|
| `dds-node` | Rust binary (systemd / OpenRC service) | P2P node + HTTP API + Unix domain socket |
| DDS Linux Policy Agent | .NET self-contained binary (systemd service) | Enforces Linux policy (accounts, files, packages, sudoers, sysctl, sshd, systemd units) |
| `dds` | Rust binary (CLI) | Admin and operator commands |
| `dds-fido2` | Rust binary | Security-key ceremonies |
| `dds-domain`, `dds-user`, `dds-account` | Shell scripts | Menus: machines and domain, people and admins, local accounts by policy |
| `dds-bootstrap-domain`, `dds-enroll-admin` | Shell scripts | First machine and first admin of a domain |
| `dds-status`, `dds-verify-replication` | Shell scripts | Health and applied policies; replication check |
| `dds-purge-node-identity` | Shell script | Takes this machine out of its domain |

### Architecture

```
systemd (Ubuntu/Debian/Fedora) or OpenRC (Alpine)
  ├── dds-node.service
  │     └── dds-node run /var/lib/dds/dds.toml
  │           └── Unix socket: /var/lib/dds/dds.sock (SO_PEERCRED gated)
  └── dds-policy-agent.service
        └── DdsPolicyAgent.Linux
              └── polls GET /v1/linux/policies
              └── enforces via useradd/usermod/userdel, apt-get/dnf/zypper, visudo,
                  sysctl --system, systemctl, sshd_config.d drop-ins
              └── reports POST /v1/linux/applied
```

The Linux agent does not install software assignments; it reports them as
skipped. List packages in the `packages` section of a Linux policy instead.

The API is the Unix domain socket `/var/lib/dds/dds.sock`. Admin commands are
accepted from root. The packages do not open a TCP port for the API.

### Installation

**Option A — Debian/Ubuntu `.deb` package (recommended):**

Released .deb packages are attached to each GitHub release from the version after 1.8.4 on. Build one yourself only for a system with an older C library than Ubuntu 24.04, for example Debian 12.

Install build dependencies on the build machine:

```bash
sudo platform/linux/packaging/debian/install-build-deps-ubuntu.sh
```

Build artifacts and package:

```bash
export DDS_DEB_ARCH="$(dpkg --print-architecture)"
case "$DDS_DEB_ARCH" in
  arm64) export DDS_DOTNET_RID=linux-arm64 ;;
  amd64) export DDS_DOTNET_RID=linux-x64 ;;
esac

cargo build --release -p dds-node -p dds-cli -p dds-fido2-cli --features dds-node/fido2

dotnet publish platform/linux/DdsPolicyAgent/DdsPolicyAgent.Linux.csproj \
  -c Release -r "$DDS_DOTNET_RID" --self-contained true \
  /p:UseAppHost=true \
  -o "artifacts/linux-$DDS_DEB_ARCH/DdsPolicyAgent.Linux"

platform/linux/packaging/debian/build-deb.sh \
  --version <version> \
  --arch "$DDS_DEB_ARCH" \
  --node target/release/dds-node \
  --cli target/release/dds \
  --fido2 target/release/dds-fido2 \
  --agent-dir "artifacts/linux-$DDS_DEB_ARCH/DdsPolicyAgent.Linux"
```

Install the package on the target host:

```bash
sudo apt install "./platform/linux/packaging/debian/dist/dds-linux_<version>_${DDS_DEB_ARCH}.deb"
```

Nothing runs after the first installation. Start a new domain with `sudo dds-bootstrap-domain`, or join one with `sudo dds-node provision /path/to/provision.dds`. An update restarts the services that run, and starts those that start at boot but were stopped.

**Option B — Manual build from source:**

```bash
cargo build --release -p dds-node -p dds-cli -p dds-fido2-cli --features dds-node/fido2
dotnet publish platform/linux/DdsPolicyAgent/DdsPolicyAgent.Linux.csproj \
  -c Release -r linux-arm64 --self-contained true -p:UseAppHost=true \
  -o artifacts/DdsPolicyAgent.Linux
```

Check the result with `target/release/dds-node --version`; it must say `security keys: yes`. The build needs `libudev-dev`.

Install the files, on systemd and on Alpine (OpenRC):

```bash
sudo sh platform/linux/packaging/install-files.sh \
  --node target/release/dds-node \
  --cli target/release/dds \
  --fido2 target/release/dds-fido2 \
  --agent-dir artifacts/DdsPolicyAgent.Linux
```

For Alpine build on Alpine and publish the agent for `linux-musl-x64` or `linux-musl-arm64`, see [platform/linux/e2e/ALPINE-UTM.md](../platform/linux/e2e/ALPINE-UTM.md).

### Node Setup

After installing, provision or bootstrap the node:

**Option A — Single-file provisioning (recommended for member nodes):**

Copy `provision.dds` from an existing node (macOS, Windows, or another Linux node), then:

```bash
sudo dds-node provision /path/to/provision.dds
```

This opens the domain key (touch the security key or type the passphrase), creates the node key and its certificate, writes `/var/lib/dds/dds.toml`, starts `dds-node.service`, registers the machine and starts the policy agent. If something fails, the command says what and exits with 1; after fixing it, run `sudo dds-node provision --resume`.

**Option B — Genesis (first node in a new domain):**

```bash
sudo dds-bootstrap-domain
sudo dds-enroll-admin
```

The first command creates the domain, starts the node and configures the policy agent. If it is interrupted, run it again; it continues. The second creates the first admin and the join file for other machines.

**Option C — Manual admission cert for a member node:**

```bash
# On the member node:
sudo mkdir -p /var/lib/dds/node
sudo dds-node gen-node-key --data-dir /var/lib/dds/node
# Copy the peer_id and kem_pubkey_hex lines it prints.
```

On the machine with the domain key run `sudo dds-domain` and choose 5 (Advanced: admit a machine by its peer ID). It writes `admission.cbor`, `domain.toml` and `dds.toml` into one folder and shows the commands to run on the new machine.

### Policy Agent Setup

`dds-bootstrap-domain` and `dds-node provision` do this section for you. By hand, after `dds-node.service` is running and a device URN has been enrolled:

```bash
sudo cp platform/linux/packaging/config/policy-agent.json /etc/dds/policy-agent.json
```

Edit `/etc/dds/policy-agent.json` and fill in the two required fields:

```json
{
  "DdsPolicyAgent": {
    "DeviceUrn": "urn:vouchsafe:device:...",
    "PinnedNodePubkeyB64": "<base64 ed25519 public key from /v1/node/info>",
    "NodeBaseUrl": "unix:/var/lib/dds/dds.sock",
    "PollIntervalSeconds": 60,
    "StateDir": "/var/lib/dds/policy-agent",
    "EnvelopeMaxClockSkewSeconds": 300,
    "AuditOnly": false
  }
}
```

`PinnedNodePubkeyB64` can be read from the running node:

```bash
sudo curl -s --unix-socket /var/lib/dds/dds.sock http://localhost/v1/node/info | jq -r '.node_pubkey_b64'
```

`AuditOnly` is `false`, so policies are applied as soon as the agent runs. Set it to `true` to only log what the agent would do on this device; no policy can override that. Versions up to 1.8.4 shipped it as `true` and applied policies marked `Enforce` anyway: after an upgrade set it to `false` on machines that should apply policies and run `sudo systemctl restart dds-policy-agent`.

Start the agent:

```bash
sudo systemctl enable --now dds-policy-agent.service
```

If the file is missing or not filled in, the agent prints one line that names the setting and the fix, and stops with exit code 78. systemd does not start it again until you run `sudo systemctl restart dds-policy-agent`. The line is shown by `systemctl status dds-policy-agent`.

Settings can also be given as environment variables with the prefix `DdsPolicyAgent__`, for example `DdsPolicyAgent__PollIntervalSeconds=30`. A value in the file wins over the environment variable.

### Data Paths (Linux)

| Path | Purpose |
|---|---|
| `/usr/bin/dds-node`, `/usr/bin/dds`, `/usr/bin/dds-fido2` | Programs |
| `/usr/bin/dds-domain`, `dds-user`, `dds-account`, `dds-status`, … | Menus and scripts |
| `/usr/local/lib/dds/DdsPolicyAgent.Linux/` | Policy agent binaries |
| `/var/lib/dds/dds.toml` | Node configuration |
| `/var/lib/dds/node/` | Node database, keys, admission cert (`node_key.bin`, `domain_key.bin`, `admission.cbor`) |
| `/var/lib/dds/dds.sock` | Unix domain socket (API) |
| `/var/lib/dds/provision.dds` | Join file for more machines |
| `/var/lib/dds/policy-agent/` | Policy agent applied-state store |
| `/etc/dds/policy-agent.json` | Policy agent configuration |
| `/var/log/dds/` | dds-node logs (OpenRC) |
| `journalctl -u dds-node.service` | dds-node logs (systemd) |
| `journalctl -u dds-policy-agent.service` | Policy agent logs (systemd) |
| `/etc/sysctl.d/60-dds-managed.conf` | DDS-managed kernel parameter drop-in |
| `/etc/ssh/sshd_config.d/60-dds.conf` | DDS-managed sshd drop-in |
| `/etc/sudoers.d/` | DDS-managed sudoers drop-ins |

### Policy Enforcement Capabilities

| Capability | Backend | Notes |
|---|---|---|
| Local users | `useradd`, `usermod`, `userdel`, `gpasswd` | Create, modify, disable, delete accounts. Supplementary group memberships (via `usermod -aG`) are tracked and removed via `gpasswd -d` when dropped from policy. Stale accounts that DDS created are disabled (`usermod -L -e 1`), not deleted. Delete keeps the home directory. |
| Files and directories | `File.WriteAllBytes` / `File.Delete` | Managed file and directory state with SHA-256 idempotency. Only files previously written by the agent are eligible for deletion. |
| Package installation | `apt-get` / `dnf` / `zypper` (auto-detected) | Install and remove packages. Detection order: `apt-get` → `dnf` → `zypper` → `rpm`. |
| Sudoers drop-ins | `visudo -cf` + `/etc/sudoers.d/` | Validates each drop-in with `visudo` before writing; safe-delete on reconciliation. |
| Kernel parameters | `sysctl --system` + `/etc/sysctl.d/60-dds-managed.conf` | Atomic drop-in write; keys not in any policy are pruned from the drop-in on reconciliation. |
| SSH daemon config | `sshd -t`, `systemctl reload sshd` + `/etc/ssh/sshd_config.d/60-dds.conf` | New settings are checked first and taken back when sshd does not accept them. The drop-in is removed when no policy declares an `ssh` field. |
| systemd units | `systemctl enable/disable/start/stop/restart/mask/unmask` + override drop-ins | Full unit lifecycle (Enable, Disable, Start, Stop, Restart, Mask, Unmask); `ConfigureDropin` / `RemoveDropin` write override files under `/etc/systemd/system/<unit>.d/` and trigger `daemon-reload`. |

### Service Management

```bash
# Check service status
sudo systemctl status dds-node.service dds-policy-agent.service

# Restart dds-node
sudo systemctl restart dds-node.service

# Restart policy agent
sudo systemctl restart dds-policy-agent.service

# Stop services
sudo systemctl stop dds-node.service dds-policy-agent.service

# View logs (systemd)
journalctl -u dds-node.service -n 100 --no-pager
journalctl -u dds-policy-agent.service -n 100 --no-pager

# Check node API via Unix socket
sudo curl --unix-socket /var/lib/dds/dds.sock http://localhost/readyz
sudo curl --unix-socket /var/lib/dds/dds.sock http://localhost/v1/status | jq
```

To take a machine out of its domain run `sudo dds-purge-node-identity`. On the machine with the domain key it also asks for the domain name. In scripts use `--force`, and there additionally `--delete-domain-key`.

On **Alpine / OpenRC**:

```sh
sudo rc-service dds-node status
sudo rc-service dds-node restart
tail -f /var/log/dds/dds-node.err
```

OpenRC starts both services again when they end: the node after 5 seconds, at
most 60 times in 10 minutes; the policy agent after 5 seconds, at most 5 times in
a minute. After that the service stays stopped until you start it.

### Validating

Run the .NET unit tests:

```bash
dotnet test platform/linux/DdsPolicyAgent.Tests/DdsPolicyAgent.Linux.Tests.csproj
```

For a single-host smoke test, follow the steps in
[platform/linux/e2e/README.md](../platform/linux/e2e/README.md). The test covers:
node start, Unix socket availability, `/readyz` and `/v1/status` health, peer-ID
stability across restarts, and policy agent `GET /v1/linux/policies` + `POST /v1/linux/applied`
round-trip.

Distribution-specific runbooks:

- Ubuntu 24.04 LTS: [platform/linux/e2e/UBUNTU.md](../platform/linux/e2e/UBUNTU.md)
- Debian 12: [platform/linux/e2e/DEBIAN.md](../platform/linux/e2e/DEBIAN.md)
- Alpine 3.20 (UTM): [platform/linux/e2e/ALPINE-UTM.md](../platform/linux/e2e/ALPINE-UTM.md)

---

## Upgrading from 1.8.4

The steps are in [DDS Start Here, job 10](DDS-Start-Here.md#job-10-upgrade-from-184): back up the domain key, install the new package over the old one, look at `AuditOnly` on Linux, then check the machine. Old and new versions work together. Update the machines where administrators approve and remove people first: with 1.8.4 another machine of the domain can block the key of the first administrator there.

This is what behaves differently afterwards.

### All systems

- **Versions must increase.** A changed policy with the same or a lower version is refused. Use `--auto-version` in scripts. Unknown setting names, empty policies and policies for another system are refused, too.
- **`Disabled` means withdrawn.** A policy or software assignment with `"enforcement": "Disabled"` is not applied, and what it had set up is cleaned up. This also happens for software assignments that were already disabled under 1.8.4.
- **Failures are visible.** A setting that fails is reported as failed and tried again every minute. Version 1.8.4 reported many of them as applied.
- **Accounts that were there before DDS** are never disabled or deleted when a policy is withdrawn. Accounts in the list of 1.8.4 stay managed.
- **Admins made on a second machine with 1.8.4 or older:** run `sudo dds-user` → **Make THIS machine able to approve things** once on that machine. Until then that one machine follows this admin for ever.
- **Removing an admin** now also ends the approvals and permissions that only this admin gave.
- **The node ends with an error** when it cannot open its API or the port for the other machines. Before, it went on without them.
- **Audit log:** nothing changes in what is recorded. `audit_log_enabled = false` only means that old entries are never removed.
- **Monitoring:** the version in CEF lines and in `dds_build_info` is the release version; it was always `0.1.0`. Change rules that look for `0.1.0`. The alert `DdsBuildSkew` can fire while you upgrade one machine after the other.

### Linux

- **`AuditOnly: true` stops every change**, also for policies marked `Enforce`. Version 1.8.4 installed it as `true`. The upgrade does not change it. Set it to `false` in `/etc/dds/policy-agent.json` and run `sudo systemctl restart dds-policy-agent`. Everything that waited is then done at once, also the clean-up after policies that were withdrawn in the meantime.
- **Run `sudo dds-status` once** on every machine. If it says that the policy agent is not set up, run the command it names.
- **Every policy is applied once more.** Changes that somebody made by hand to settings from a policy are overwritten. Services are not restarted by this.
- **SSH settings and package versions for `dnf`** from policies never worked in 1.8.4. They wait, and the policy is shown as failed, until you publish it again with `--auto-version`. First check `allow_users`, `allow_groups` and `password_authentication`, and keep a second way into the machine. `dnf` may install an older version than the present one.
- **`Disable` also blocks SSH keys.** Version 1.8.4 locked only the password.
- **Two policies for the same setting:** the one published last wins.
- **Services:** the package also starts DDS services that start at boot but were stopped.
- **Node in the home directory.** With 1.8.4, `sudo dds-node provision` without `--data-dir` put the node into `.dds` in the home directory. Add `--data-dir /root/.dds` to `--renew` and `--resume` there.

### macOS

- A Mac whose policy agent did not work for a long time may start to apply policies again.
- The policy agent waits with one line in its log until the Mac is set up, and does not restart every 10 seconds any more.

### Windows

- **Software assignments are installed now.** Version 1.8.4 could not install any. Look at your assignments before you upgrade. Packages that 1.8.4 only recorded are not uninstalled later.
- A service that stopped with an error is started again within about 5 minutes. `DdsNode` writes its log to `C:\ProgramData\DDS\logs\dds-node.log`.
- Reset, uninstall and a new domain first copy the domain key to `C:\ProgramData\DDS-domain-key-<domain>-<time>`. Move the copy to a safe place.

### Scripts and tools

- Unknown options and wrong usage end with exit code 2. Version 1.8.4 ignored unknown options.
- `dds-fido2` ends with exit code 1 when an action fails; it was 2.
- `dds-node provision` asks whether the fingerprint matches. In scripts use `--fingerprint <HEX>` or `--yes`. It ends with 1 when the setup is not finished.
- `dds status` asks the running node. `dds status --local` reads the files as before.
- `dds audit list` shows the newest entries first, 50 by default.
- `dds policy check` needs `--remote`. `dds group vouch` and `dds group revoke` need `--demo`.
- The publisher commands (`publisher-init`, `publisher-status`) use the system of this machine by default; it was `windows`.
- `dds debug config` ends with exit code 1 when the admission certificate is over or belongs to another machine.
- The HTTP API answers a request with wrong fields with 400; it was 422. Every error has a stable code in `error` and a sentence in `message`.

---

## Monitoring and Diagnostics

DDS exposes four distinct surfaces for operations tooling — pick by the
question you are trying to answer:

| Surface | Purpose | Auth |
|---|---|---|
| `/v1/status` (HTTP) + `dds status`, `dds stats` | Composite snapshot for humans / scripts | Same as the API listener (loopback or H-7 transport) |
| `/healthz` + `/readyz` (HTTP) + `dds health` | Orchestrator probes (Kubernetes / systemd / Nomad) | Unauthenticated by design — see below |
| `/metrics` (HTTP, opt-in) | Prometheus textual exposition | Unauthenticated; bind to a trusted scrape network |
| Audit chain (`dds audit ...`) | Tamper-evident per-action log for SIEM | Same as the API listener |

### Node Status

```bash
# Composite snapshot — peer ID, uptime, peer count, trust-graph + store
# sizes, audit chain length and head age. observability-plan.md Phase F.
dds stats                # pretty-printed
dds stats --format json  # one JSON object — pipe to jq / Prometheus textfile

# The running node: machines, admins, and what needs attention
dds status

# Counters from the files (node stopped)
dds status --local
```

`dds status` ends with a `Warning:` line for everything that needs attention: a membership, administrator, person, machine, policy, software assignment or permission to publish that ends within 60 days, a missing `pq_pubkey`, or stored records that cannot be read. In `/v1/status` these are the sentences in `warnings`; `admission_expires_at` is when this machine's domain membership ends (Unix seconds, or null).

`dds stats` composes `/v1/status` and `/v1/audit/entries` into one
report so an operator can answer "is this node healthy and how busy is
it?" without two separate queries. The pretty-printed `Store` block
includes a `Bytes per table:` sub-block with one indented row per redb
table (the same per-table snapshot the `dds_store_bytes{table=...}`
Prometheus gauge reads — surfaced over `/v1/status` so the CLI does
not have to scrape `/metrics`); `(unsupported)` denotes an older node
that omits the field, `(none)` denotes a backend that reports an empty
map (in-memory test harnesses). The pretty-printed `Admission` block
shows the timestamp + age of the most recent non-`ok` H-12 handshake
(the same `dds_admission_handshake_last_failure_seconds` gauge,
plumbed through `/v1/status::last_admission_failure_ts`); `(none since
boot)` denotes a fresh process or older node that has not stamped a
value.

### Node Identity (`GET /v1/node/info`)

Returns static identity fields for the local node plus one runtime
flag that client tools use to pre-check before triggering FIDO2 flows.
Auth: same transport as the API listener (loopback TCP, UDS, or Windows
named pipe — no session token required).

```bash
curl http://127.0.0.1:5551/v1/node/info | jq
# macOS UDS:  curl --unix-socket /Library/Application\ Support/DDS/dds.sock http://localhost/v1/node/info | jq
# Linux UDS:  curl --unix-socket /var/lib/dds/dds.sock http://localhost/v1/node/info | jq
```

Response fields:

| Field | Type | Description |
|---|---|---|
| `node_urn` | string | Stable Vouchsafe URN for this node's admission key (e.g. `urn:vouchsafe:mynode.ab12…`). Persists across restarts; changes only on `dds-node rotate-identity`. |
| `node_pubkey_b64` | string | Base64-encoded (standard alphabet) Ed25519 admission public key. Used by Policy Agent `PinnedNodePubkeyB64` and by `stamp-agent-pubkey`. Rotate via `dds-node rotate-identity`. |
| `peer_id` | string | libp2p peer ID derived from the P2P identity key (distinct from the admission key). Changes on `rotate-identity`. |
| `admin_setup_available` | bool | `true` iff `POST /v1/admin/setup` would currently be accepted: the `trusted_roots` list is still empty **and** the `<data_dir>/.bootstrap` sentinel file exists. Client tools (e.g. the Windows tray agent's Admin Setup flow) check this flag before opening a WebAuthn ceremony — a `false` response means the bootstrap window is closed and the ceremony would be rejected by the C-2 gate. |

The `admin_setup_available` flag is a read-only pre-flight check; it
does not consume the sentinel. Once `dds admin setup` succeeds, the
sentinel is removed and this field returns `false` permanently.

### List Enrolled Users

```bash
dds cp enrolled-users          # name, status and URN of every person
dds cp enrolled-users --all    # also people whose access was removed
```

The status is "Waiting for approval", "Approved", "Admin" or "Removed". The end
date is shown when it is less than 60 days away or over. Admins are shown as
"<name> (DDS Administrator)". Entries whose ID contains characters that DDS does
not use are left out, and the list says how many.

The HTTP endpoint is `GET /v1/enrolled-users`. `device_urn` is optional. Each entry has `is_admin` and `expires_at`.

### Health Endpoints (Kubernetes / systemd / Nomad)

The node exposes two **unauthenticated** orchestrator probes on the
same axum listener as `/v1/status`. Both are H-6-signed so a MITM
cannot manufacture a bogus 200 / 503; they carry no node-internal
state, so leaving them open to the orchestrator is safe.

```bash
# Liveness — returns 200 whenever the axum task is scheduling. A
# poisoned redb still answers liveness so the orchestrator does not
# flap a recovering node before /readyz is ready.
curl -fsS http://127.0.0.1:5551/healthz
# 200 ok

# Readiness — 200 with {ready: true, checks: {...}} when ready,
# 503 with {ready: false, checks: {...}} otherwise. Checks: identity
# loaded, redb round-trip via audit_chain_head, swarm has seen at
# least one peer (or bootstrap_peers is empty for a lone node).
curl -fsS http://127.0.0.1:5551/readyz | jq
```

The `dds health` CLI is the orchestrator-friendly wrapper — exits 0
when ready, 1 otherwise, and prints the structured `checks` object on
both branches:

```bash
dds health                # human-readable
dds health --format json  # machine-readable

# Kubernetes liveness/readiness probe equivalent
livenessProbe:
  httpGet: { path: /healthz, port: 5551 }
readinessProbe:
  httpGet: { path: /readyz,  port: 5551 }
```

### Prometheus Metrics (`/metrics`)

The node can serve a Prometheus textual exposition on a **separate
listener** from the API. The endpoint is **opt-in** — set
`network.metrics_addr` in `dds.toml` (default `None`). Recommended
value for an in-cluster scrape is `127.0.0.1:9495` plus a TLS sidecar
when scraping off-host:

```toml
[network]
api_addr     = "unix:/var/lib/dds/dds.sock"   # API listener (existing)
metrics_addr = "127.0.0.1:9495"      # Prometheus listener (new)
```

The metrics router answers only `GET /metrics`; every other path
returns 404 so the second listener cannot be confused with the API
surface. **No auth on `/metrics` by design** — same posture as every
Prometheus exporter ever shipped (kube-state-metrics, node_exporter).
If exposed off-host, operators put a TLS sidecar in front and ACL the
scrape network. Cardinality budget is ≤ 200 series per node so a small
Prometheus comfortably handles a fleet of thousands.

```bash
curl -s http://127.0.0.1:9495/metrics | head -40
```

Catalog (full list with semantics is in
[`docs/observability-plan.md`](observability-plan.md#phase-c--prometheus-exposition-metrics)):

| Family | Type | Labels | What it answers |
|---|---|---|---|
| `dds_build_info` | gauge | `version`, `git_sha`, `rust_version` | Build fingerprint; `version` is the DDS release version — alert on `count by(version)` skew across the fleet |
| `dds_uptime_seconds` | gauge | — | Has this node just restarted? |
| `dds_peers_admitted` / `dds_peers_connected` | gauge | — | Admitted peers vs. raw libp2p peers — the unadmitted share is `connected − admitted` |
| `dds_admission_handshakes_total` | counter | `result=ok\|fail\|revoked` | H-12 inbound-handshake outcomes |
| `dds_admission_handshake_last_failure_seconds` | gauge | — | Unix-seconds of the most recent non-`ok` handshake (sentinel `0` before any failure lands) |
| `dds_gossip_messages_total` | counter | `kind=op\|revocation\|burn\|audit` | Inbound gossip volume |
| `dds_gossip_messages_dropped_total` | counter | `reason=unadmitted\|unknown_topic\|decode_error\|topic_kind_mismatch\|enc_v3_no_key\|enc_v3_aead_fail\|enc_v3_plaintext_rejected` | Pre-decode drops: `unadmitted` = H-12 gate (rare: gossipsub itself already drops what an unadmitted peer publishes, uncounted); `unknown_topic` = topic-id drift; `decode_error` = wire-format regression; `topic_kind_mismatch` = misbehaving peer; `enc_v3_no_key` / `enc_v3_aead_fail` = PQC envelope key missing or AEAD fail (see also `dds_pq_envelope_decrypt_total`); `enc_v3_plaintext_rejected` = plaintext envelope on an enc-v3 domain |
| `dds_sync_pulls_total` | counter | `result=ok\|fail` | Anti-entropy pull outcomes (requester side) |
| `dds_sync_serves_total` | counter | `result=ok\|unadmitted\|channel_closed` | Anti-entropy serve outcomes (responder side) — `ok` = admitted peer answered; `unadmitted` = H-12 gate dropped the request; `channel_closed` = response channel closed before reply was queued |
| `dds_sync_payloads_rejected_total` | counter | `reason=legacy_v1\|unprintable_id\|publisher_capability\|publisher_identity\|replay_window\|signature\|duplicate_jti\|graph` | Pre/post-apply sync rejections: `legacy_v1` = pre-v2 wire format; `unprintable_id` = an ID contains control characters or characters that change the reading direction; `publisher_capability` = issuer cert lacks the software-publisher capability; `publisher_identity` = `SoftwareAssignment.publisher_identity` field is malformed or does not match any allowlisted publisher (SC-5 Phase B.1 gate); `replay_window` = JTI outside the anti-replay window; `signature` = Ed25519 signature verification failure; `duplicate_jti` = JTI already seen; `graph` = graph-apply conflict. |
| `dds_pq_envelope_decrypt_total` | counter | `result=ok\|no_key\|aead_fail` | Phase B enc-v3 gossip/sync envelope AEAD decrypt outcomes. `no_key` = epoch key not yet received (self-heals via EpochKeyRequest within ~30 s); `aead_fail` = ciphertext tampered or wrong epoch key. Sustained `no_key` or `aead_fail` activity triggers `DdsPqcDecryptFailureSpike`. |
| `dds_pq_rotation_total` | counter | `reason=time\|revocation\|manual` | Epoch-key rotation triggers. `time` = scheduled cadence (default 24 h); `revocation` = admission revocation triggered early rotation; `manual` = `POST /v1/pq/rotate` operator override. |
| `dds_pq_epoch_id` | gauge | — | Current epoch_id of the local node's AEAD epoch key. An advancing epoch_id confirms rotation is occurring; a static value on a peer indicates it has not received a new release (correlate with `dds_pq_releases_installed_total`). |
| `dds_pq_releases_installed_total` | counter | `result=ok\|schema\|recipient_mismatch\|replay_window\|bad_peer_id\|no_inline_pubkey\|bad_pubkey\|bad_sig\|kem_ct\|decap\|aead` | Inbound EpochKeyRelease install outcomes. `ok` = decap + AEAD unwrap succeeded; `decap` / `aead` = KEM or AEAD failure (key material mismatch or tampering); `bad_sig` = publisher Ed25519 signature rejected; `replay_window` = release older than 7 days. |
| `dds_pq_releases_emitted_total` | counter | `result=ok\|no_kem_pk\|malformed_kem_pk\|not_for_self\|clock_error\|mint_fail\|cbor_fail` | Outbound EpochKeyRelease mint-and-emit outcomes per recipient. `no_kem_pk` = peer cert lacks a KEM pubkey (pre-v3 cert); `ok` = release minted and sent. Elevated `no_kem_pk` means peers have not yet upgraded to v3 admission certs. |
| `dds_pq_release_requests_total` | counter | `result=sent\|cooldown\|not_admitted\|malformed_peer_id` | EpochKeyRequest outbound outcomes from the `no_key` late-join recovery path. `cooldown` = request suppressed by 30 s per-publisher cooldown; sustained `sent` rate > 0.1/s triggers `DdsPqcKeyRequestSpike`. |
| `dds_trust_graph_attestations` | gauge | `body_type` | Current attestation count, partitioned by `body_type` (the nine `dds_domain::body_types` constants — user-auth-attestation, device-join, windows-policy, macos-policy, macos-account-binding, sso-identity-link, software-assignment, service-principal, session — plus `unknown` for tokens with absent or out-of-catalog `body_type`). `sum(dds_trust_graph_attestations)` is the previous (unlabeled) total. |
| `dds_trust_graph_{vouches,revocations,burned}` | gauge | — | Current trust-graph state for vouches / revocations / burned identities |
| `dds_purpose_lookups_total` | counter | `result=ok\|denied` | Capability-gate outcomes |
| `dds_fido2_assertions_total` | counter | `result=ok\|signature\|rp_id\|up\|sign_count\|other` | FIDO2 assertion outcomes |
| `dds_fido2_attestation_verify_total` | counter | `result=ok\|fail`, `fmt=packed\|none\|unknown` | Enrollment-time attestation verify outcomes. `result=ok` carries the parsed format (`fmt=packed` or `fmt=none`); `result=fail` always uses `fmt=unknown` because the verifier may reject before the `fmt` field is extracted. `sum(rate(...{result="ok"}))` is the clean enrollment rate. |
| `dds_sessions_issued_total` | counter | `via=fido2\|legacy` | Session minting (legacy must be 0 in production) |
| `dds_challenges_outstanding` | gauge | — | Live FIDO2 challenges (B-5 cap reference) |
| `dds_audit_entries_total` | counter | `action` | Per-action audit emission rate |
| `dds_audit_chain_length` | gauge | — | Local chain entry count |
| `dds_audit_chain_head_age_seconds` | gauge | — | `now − last_entry.timestamp` (alert if too old) |
| `dds_store_bytes` | gauge | `table=tokens\|revoked\|burned\|operations\|challenges\|credential_state\|audit_log` | Per-redb-table stored bytes (`TableStats::stored_bytes`). The seven table names are a fixed vocabulary; the family emits `# HELP` / `# TYPE` headers even when the read fails so it remains discoverable in Prometheus. |
| `dds_store_writes_total` | counter | `result=ok\|conflict\|fail` | Per-result store write outcomes |
| `dds_http_requests_total` | counter | `route, method, status` | Route-level HTTP traffic |
| `dds_http_caller_identity_total` | counter | `kind=anonymous\|uds\|pipe\|admin` | Caller transport mix — H-7 cutover regression alarm. Each request bumps **two** buckets: its transport kind (`anonymous`/`uds`/`pipe`) **plus** `admin` when the caller passes admin policy — so `admin` is orthogonal and `sum(rate(...{kind=~"anonymous\|uds\|pipe"}))` equals the total request rate. |
| `dds_memory_resident_bytes` | gauge | — | Process RSS |
| `dds_thread_count` | gauge | — | OS thread count |
| `dds_sync_lag_seconds` | histogram | — | Token `iat` → local apply latency (buckets: 1 s, 5 s, 15 s, 60 s, 300 s, 900 s, 3600 s, 86400 s) |
| `dds_http_request_duration_seconds` | histogram | `route, method` | HTTP handler wall time (buckets: 5 ms, 10 ms, 25 ms, 50 ms, 100 ms, 250 ms, 500 ms, 1 s, 5 s) |

### Reference Dashboards & Alert Rules

Three reference assets ship with the repo so a fresh deployment can
load a working monitoring layer in minutes:

- [`docs/observability/alerts/dds.rules.yml`](observability/alerts/dds.rules.yml)
  — Alertmanager rule groups: `dds-audit` (chain-stalled, emissions-flat,
  rejection spike), `dds-process` (node down / flapping / build skew),
  `dds-storage` (write failures), `dds-http` (loopback-TCP H-7
  regression), `dds-network` (admission failure spike, sync rejects
  spike), `dds-fido2` (assertion failure spike), `dds-pqc` (decrypt
  failure spike, key-request spike), `dds-sync-lag` (p99 sync lag > 60 s).
  All eight groups are active — Phase C histograms shipped hand-rolled
  (follow-up #46, 2026-05-02), so `DdsSyncLagHigh` is no longer deferred.
- [`docs/observability/grafana/dds-overview.json`](observability/grafana/dds-overview.json)
  — Node count, build skew, audit chain head age, scrape health, audit
  emission rate by action, chain length / head age / uptime per
  instance.
- [`docs/observability/grafana/dds-trust-graph.json`](observability/grafana/dds-trust-graph.json)
  — Per-family ingest activity (attest / vouch / revoke / burn,
  success vs `*.rejected`), enrollment & admin actions, apply
  outcomes, aggregate rejection-ratio panel matching the
  `DdsAuditRejectionSpike` rule, plus three FIDO2-tier panels
  keyed off the Phase C catalog metrics: assertion outcomes
  (`dds_fido2_assertions_total{result}`, the five non-`ok` result
  buckets coloured red and tracked by
  `DdsFido2AssertionFailureSpike`), attestation verify
  (`dds_fido2_attestation_verify_total{result, fmt}`, partitioned
  by result × fmt for AAGUID allow-list / unsupported-format
  rejection waves), and session minting
  (`dds_sessions_issued_total{via}`, with `via="legacy"` coloured
  red as the regression signal — production traffic should be
  `fido2`-only after the security review removed the
  unauthenticated `POST /v1/session` route).

Load with `promtool check rules dds.rules.yml` (Alertmanager) and the
Grafana "Import dashboard" UI / `grafana-cli` (Grafana 10+).

### SIEM Forwarding

The audit chain ships with two reference forwarder configs that tail
`dds audit tail --format jsonl` into a SIEM. See
[Audit Log → Stream to a SIEM](#stream-to-a-siem) below.

### Logs

DDS uses the `tracing` framework. Control verbosity with `RUST_LOG`:

```bash
# Default (info level)
dds-node run dds.toml

# Debug logging for the node
RUST_LOG=dds_node=debug dds-node run dds.toml

# Debug all DDS crates
RUST_LOG=dds_core=debug,dds_node=debug,dds_net=debug dds-node run dds.toml

# Trace libp2p for networking issues
RUST_LOG=dds_net=trace,libp2p=debug dds-node run dds.toml
```

### Load Testing

Run the smoke test (60s, 3 nodes) to verify performance budgets:

```bash
cargo run -p dds-loadtest --release -- --smoke --output-dir /tmp/dds-smoke
```

Exits with status 2 if any KPI fails. See [dds-loadtest/README.md](../dds-loadtest/README.md) for the full soak harness.

### Key Performance Targets

| KPI | Budget |
|---|---|
| Local auth decision | ≤ 1 ms (p99) |
| Ed25519 verify throughput | ≥ 50,000 ops/s |
| CRDT merge | ≤ 0.05 ms (p99) |
| Peak heap per 1K entries | ≤ 5 MB |

---

## Audit Log

Every state-mutating action a node accepts — attestations, vouches,
revocations, burns, enrollment ceremonies, admin bootstrap / vouch,
and applier reports — is appended to a local audit log. The node always
writes this log. `audit_log_enabled` in `[domain]` only decides whether old
entries may be removed: with `false` (the default) nothing is ever removed, with
`true` the two limits under [Retention](#retention) apply.
Each entry carries the full CBOR of the original token, a node-signed
Ed25519 signature, and a `prev_hash` link to the previous entry's
`chain_hash` so the log is tamper-evident even if the redb file is
modified later. See
[`docs/observability/audit-event-schema.md`](observability/audit-event-schema.md)
for the full action vocabulary, rejection-reason vocabulary, and field
templates.

### Query the log

```bash
# Newest 50 entries, all actions, newest first
dds audit list

# Filter by action
dds audit list --action vouch
dds audit list --action revoke

# Show more
dds audit list --limit 200

# HTTP equivalent
curl "http://127.0.0.1:5551/v1/audit/entries?action=vouch&limit=100" | jq
```

The list shows the date, the action and whom it is about, and says how many
entries are not shown.

Without `limit` and `after` the HTTP endpoint returns the whole log, oldest
first. To read a long log in pages, start with `after=` (empty) and continue
with `after=<chain_hash_hex of the last entry>` until a page is empty; a page has
1000 entries unless `limit` says otherwise, 5000 at most. With only `limit` the
newest come first. `chain_length` is the length of the whole log.
`audit_log_enabled` shows the setting; `false` means that old entries are never
removed. The response also carries `chain_hash_hex`, `prev_hash_hex`, `reason`,
and the full `entry_cbor_b64` so a SIEM consumer can chain-link or
replay the on-wire signed bytes without re-deriving them.

### Verify the chain

```bash
# Walk the chain end-to-end. For each entry: re-derive chain_hash,
# verify the Ed25519 signature against the embedded node_public_key,
# and confirm prev_hash matches the previous entry's chain_hash.
# Reports the first break with the offending index + action and exits 1.
dds audit verify
```

Entries removed by the retention settings are not an error; the command says
that older entries are gone. `--action` only counts matching entries, the
whole chain is always checked. An answer that could not be read completely is
reported as such, not as tampering.

This is the on-host integrity check; SIEM forwarders also re-run the
signature verify locally before emission so a tampered line surfaces
as `sig_ok=false` rather than being silently trusted.

### Stream to a SIEM

```bash
# Tail the chain, JSONL one-line-per-entry, polling /v1/audit/entries
# every 5 s. Output keys: ts, action, reason, node_urn, chain_hash,
# prev_hash, sig_ok, token_cbor_b64. sig_ok is computed locally so a
# tampered entry surfaces as false. For `*.rejected` and
# `peer.identity-flood` entries token_cbor_b64 holds the SHA-256 of the
# refused bytes (the reason ends in "[token sha256 only, N bytes]"),
# and at most 20 such entries are written per minute (since v1.8.3).
# With --state-file the command continues after the last printed event
# when it starts again.
dds audit tail --format jsonl --follow-interval 5 --state-file /var/lib/dds-audit.state

# Same shape in CEF (ArcSight / Splunk) or RFC 5424 syslog
dds audit tail --format cef
dds audit tail --format syslog

# One-shot range dump for incident response — --since / --until /
# --action filters, --out writes to a file, otherwise stdout. The
# --out file is created with mode 0o600 on Unix (L-5 parity with
# `dds export`) so the audit chain — node URNs, action labels,
# base64-encoded signed token CBOR, chain hashes — is owner-only.
dds audit export --since 1714000000 --until 1714086400 \
                 --action attest.rejected --out /tmp/audit-incident.jsonl
```

Two reference forwarder configs ship with the repo so a Vector or
fluent-bit pipeline drops in without writing it from scratch:

- [`docs/observability/vector.toml`](observability/vector.toml) —
  Vector source `exec` running `dds audit tail`, with a `remap`
  transform that promotes `ts` to the canonical Vector timestamp and
  stamps a default severity per the schema doc. Loki, Splunk HEC,
  Elasticsearch, and S3 sinks documented.
- [`docs/observability/fluent-bit.conf`](observability/fluent-bit.conf)
  + [`docs/observability/parsers.conf`](observability/parsers.conf) —
  same shape on fluent-bit 2.2+. Loki / Splunk / Elasticsearch /
  rsyslog outputs documented.

The forwarder handles backpressure, batching and retry; `dds` keeps the
position in the log in the state file and waits while the node restarts.
Severity defaults are fixed by
[`docs/observability/audit-event-schema.md`](observability/audit-event-schema.md)
§5; any `sig_ok=false` line is escalated to `alert` so a tampering
signal is never silently downgraded.

### Retention

Audit entries are pruned on the same tick as expired sessions. Control
retention in `dds.toml`:

```toml
[domain]
audit_log_enabled            = true
audit_log_max_entries        = 100_000   # 0 = unlimited
audit_log_retention_days     = 90        # 0 = no age limit
```

Both caps are applied every sweep; the older one wins when both are set. With
`audit_log_enabled = false` they have no effect and the log grows without limit.

---

## Debugging

### Reachability check

Confirm the CLI can talk to the node:

```bash
dds debug ping
# OK — node unix:/var/lib/dds/dds.sock reachable (peer_id=12D3Koo..., uptime=1234s)
```

### Full node statistics

`dds debug stats` prints the same as `dds status`.

```bash
dds debug stats
```

### Validate a config file

Parses a `dds-node` `config.toml` without starting the node and prints a
structured summary of every meaningful field:

```bash
dds debug config ./dds.toml
```

When the node can start with the file it ends with `Result: OK` (exit 0). The output includes:

- Top-level: `org_hash`, `data_dir`, `expiry_scan_interval_secs`
- `[domain]`: `name`, `id`, pubkey preview, hybrid/legacy status
  (`pq_pubkey`), `max_delegation_depth`, `audit_log_enabled`,
  `audit_log_max_entries` and `audit_log_retention_days` (when non-zero),
  `enforce_device_scope_vouch`, `allow_unattested_credentials`,
  AAGUID allowlist size, attestation-root table size
- `[network]`: `listen_addr`, `api_addr`, `mdns_enabled`, bootstrap-peer
  count, `metrics_addr` (when set)
- Trusted-roots count

Misspelled settings are listed with the right name; the node ignores them, so
this is a warning. A wrong domain key, a wrong address or a missing admission
file is a problem (exit 1): "The node will not start with this file". Run it on
the machine that uses the file, because it also checks that the files named in
it exist and that the admission certificate is right: made for this machine and
this domain, signed by the domain, and not over.

Look at the line `pq_pubkey`. If it says "absent" and `domain.toml` has a
`pq_pubkey`, copy it into `[domain]`. The node warns about it at start and in
`dds status`.

### Node identity and agent-pinning info

`dds debug node-info` calls `GET /v1/node/info` and prints the node's
URN, Ed25519 signing public key (base64), libp2p peer ID, and whether
the one-time admin-setup gate is currently open:

```bash
dds debug node-info
# DDS Node Identity
#   node_urn:            urn:vouchsafe:node.<hash>
#   peer_id:             12D3KooW...
#   node_pubkey_b64:     <base64>
#   admin_setup_open:    no
```

Policy Agents use this endpoint to pin the node's signing key at first
contact (H-2 / H-3). The `admin_setup_open: yes` state indicates that
`POST /v1/admin/setup` would be accepted — tray agents use this to gate
the "Admin Setup" FIDO2 flow before beginning a ceremony that would
otherwise fail.

**Trust caveat:** the response is served over unauthenticated loopback
HTTP. For install-time agent pinning, embed the expected `node_pubkey_b64`
value directly in the agent config (written by the MSI provisioning step)
and compare it to the live value on startup rather than relying on TOFU.

### Node-side logs

`dds-node` does not expose logs over HTTP. Logs go to stdout via the
`tracing` framework (see the [Logs](#logs) section above) — tail them
with standard OS tooling:

| System | Log |
|---|---|
| Linux (systemd) | `journalctl -u dds-node` |
| Linux (OpenRC) | `/var/log/dds/` |
| macOS | `/var/log/dds/dds-node.err` |
| Windows | `%ProgramData%\DDS\logs\dds-node.log`; the previous one is `dds-node.log.1` |

---

## Air-Gapped Sync (USB Stick / Courier)

Some deployments run DDS nodes on networks that can never route packets
to each other: classified enclaves, shipboard networks, off-grid sites.
The `dds export` / `dds import` commands package a node's state into a
single file so two peers can stay in sync through a courier or USB
stick.

Export on the machine that holds the domain key. Both commands need the node
stopped. They use the data folder of the installed node (`/var/lib/dds/node`
on Linux, `/Library/Application Support/DDS/node-data` on macOS,
`C:\ProgramData\DDS\node-data` on Windows). On Linux:

```bash
sudo systemctl stop dds-node
sudo dds export --out /mnt/usb/acme.ddsdump      # or: sudo dds import --in ...
sudo systemctl start dds-node
```

In a terminal `dds export` asks for the passphrase or the security key of the
domain key. Scripts use `DDS_DOMAIN_PASSPHRASE`:
`sudo --preserve-env=DDS_DOMAIN_PASSPHRASE dds export --out ...`. After an
import the node uses the new data once it is started.

### How it works

- **Export** reads the local `directory.redb` and `domain.toml`, and
  writes a single CBOR file (`.ddsdump`) containing:
  - every signed token (attestations, vouches, revocations)
  - every CRDT causal-DAG operation
  - the revoked-JTI and burned-URN sets
  - the source domain ID (to prevent cross-domain pollution)
- **Import** decodes the file, checks the domain ID against the
  destination's `domain.toml`, and replays the records. All writes are
  *idempotent*: re-importing the same dump changes nothing because the
  CRDT merge is deterministic and `put_token` / `put_operation` are
  keyed by JTI / operation ID.

Because the format is a plain CBOR document, a `.ddsdump` is exactly the
same size as the on-disk store contents — no extra framing overhead.

### Confidentiality posture (Z-5)

A `.ddsdump` contains every signed token (credential IDs, device tags,
attestations), every CRDT operation, and the revoked / burned sets — a
complete snapshot of directory state. The file is **signed for integrity
(M-16) but optionally encrypted for confidentiality.**

#### Encrypted export (recommended)

Use `--encrypt-to <hex-pubkey>` to wrap the dump in a hybrid
X25519 + ML-KEM-768 KEM envelope (ChaCha20-Poly1305 AEAD). Only the
holder of the matching KEM secret key can import it.

```bash
# Step 1: obtain node B's hybrid KEM public key.
sudo dds pq status
#   …
#   KEM pubkey (hex):  04ab3c…  (2432 hex chars = 1216 bytes)

# Step 2: on node A, export encrypted for node B.
sudo dds export \
    --out /mnt/usb/acme-2026-05.ddsdump \
    --encrypt-to 04ab3c…
# Dump is hybrid-KEM encrypted (X25519 + ML-KEM-768 + ChaCha20-Poly1305).
# Only the holder of the matching KEM secret key can import it.

# Step 3: on node B, import as usual — decryption is automatic.
sudo dds import --in /mnt/usb/acme-2026-05.ddsdump
# Decrypted hybrid-KEM-encrypted dump (…B).
# Imported:
#   Tokens:     140 new, 2 already present
```

Node B's KEM secret key lives in `<data-dir>/epoch_keys.cbor` and is
created automatically when `dds-node` first starts. The `dds import`
command loads it automatically — no extra flags are needed.

#### Plaintext export (fallback)

When `--encrypt-to` is omitted the dump is written as plain signed CBOR.
The CLI warns on every such export:

```
WARNING: The file is signed, so changes are noticed, but it is NOT encrypted.
```

If the destination node has not yet initialized its epoch key store (no
`epoch_keys.cbor`), add your own confidentiality layer before transit:

- **GPG / age:** `gpg --encrypt --recipient <pubkey> sync.ddsdump`
  (decrypt at the destination before `dds import`).
- **Encrypted volume:** ship through a LUKS / VeraCrypt / FileVault
  USB stick rather than a bare filesystem.
- **Wrapped channel:** `scp` / `sftp` / a corp-pipeline already
  layered on TLS.

The integrity signature (M-16) means a tampered dump fails import even
when shipped in the clear, so the integrity-vs-confidentiality split is
deliberate; the warning above is about confidentiality only.

### Commands

```bash
# On node A: package the current state (plaintext).
sudo dds export --out /mnt/usb/acme-2026-05.ddsdump
# Exported to /mnt/usb/acme-2026-05.ddsdump
#   Domain:     dds-dom:acme-7x4q…
#   Tokens:     142
#   Operations: 318
#   Revoked:    3
#   Burned:     0
#   Size:       412803 bytes
# WARNING: The file is signed, so changes are noticed, but it is NOT encrypted.

# On node A: package encrypted for node B's KEM pubkey.
sudo dds export \
    --out /mnt/usb/acme-2026-05-enc.ddsdump \
    --encrypt-to 04ab3c…   # from: dds pq status on node B
# Dump is hybrid-KEM encrypted (X25519 + ML-KEM-768 + ChaCha20-Poly1305).

# On node B (different site, no network path): replay it.
sudo dds import --in /mnt/usb/acme-2026-05.ddsdump
# Imported:
#   Tokens:     140 new, 2 already present
#   Operations: 316 new, 2 already present
#   Revoked:    3 applied
#   Burned:     0 applied

# Preview-only (no writes). Useful when verifying a dump before applying.
sudo dds import --in /mnt/usb/acme-2026-05.ddsdump --dry-run

# Legacy migration: import a pre-v2 (unsigned) dump (M-16 escape hatch).
# Only use when migrating from a host that predates the M-16 signature
# requirement; requires out-of-band chain of custody verification.
sudo dds import --in /mnt/usb/legacy.ddsdump --allow-unsigned
# WARNING: loading legacy vN dump with --allow-unsigned — no cryptographic
#          integrity check is possible. Verify the dump was transferred
#          through a trusted channel.
```

### Domain-id enforcement

If the dump's `domain_id` does not match the destination's
`domain.toml`, import aborts with a clear error before touching the
store. This is a safety check, not an access-control boundary: the
records themselves are cryptographically signed, so even forcing a
cross-domain merge would produce tokens that fail signature
verification at the destination.

### When to use this vs. network sync

Prefer live libp2p sync (mDNS / bootstrap peers / DHT) whenever the
nodes can reach each other. Anti-entropy catches up in under a minute
even after long disconnections. Air-gapped sync is a fallback for
deployments where that is impossible — it is not a performance
optimisation.

---

## Verifying a DDS Release

Every DDS release artifact ships with two independent verification paths
so operators can confirm the bits they received are the bits that were
built by CI.

### Sigstore / cosign (all platforms — available now)

Each released binary is signed via Sigstore keyless signing using the
GitHub Actions OIDC identity. The signature is stored in a
`<name>.bundle` file alongside the binary in the GitHub Release.

**Verify a Linux CLI binary:**
```bash
cosign verify-blob \
  --bundle dds-linux-x86_64.bundle \
  --certificate-identity-regexp \
    "https://github.com/.*/\.github/workflows/cli\.yml@.*" \
  --certificate-oidc-issuer \
    "https://token.actions.githubusercontent.com" \
  dds-linux-x86_64
```

For the Windows MSI and macOS pkg, substitute the workflow path:
- Windows MSI: `\.github/workflows/msi\.yml@.*`
- macOS pkg: `\.github/workflows/pkg\.yml@.*`

### SLSA Level 3 provenance (all platforms — available now)

Each release also ships an in-toto provenance attestation
(`<name>.intoto.jsonl`). Verify it with `slsa-verifier`:

```bash
slsa-verifier verify-artifact dds-linux-x86_64 \
  --provenance-path dds-linux-x86_64.intoto.jsonl \
  --source-uri github.com/<org>/<repo>
```

The attestation links the binary back to the specific commit and GitHub
Actions workflow run that produced it. A passing `slsa-verifier` check
proves the binary was built in CI from the tagged commit — not assembled
on a developer workstation or by an attacker with repository access.

### Authenticode (Windows — once Phase A cert provisioning ships)

Once an EV / OV code-signing certificate has been provisioned (supply-chain
Phase A), the Windows MSI and every bundled `.exe` / `.dll` will carry an
Authenticode signature. Verify with:

```powershell
signtool verify /pa /v dds-installer.msi
```

A valid Authenticode signature chains to a Microsoft-accepted CA root and
includes a trusted timestamp so it remains valid after the signing
certificate expires.

### Developer ID (macOS — once Phase A cert provisioning ships)

Once an Apple Developer ID certificate has been provisioned and the package
has been notarized (supply-chain Phase A), verify the `.pkg` with:

```bash
# Check Developer ID signature and notarization staple
pkgutil --check-signature dds-installer.pkg

# Gatekeeper assessment (requires Apple notarization)
spctl --assess --verbose=4 --type install dds-installer.pkg
```

---

## Security Reference

### Cryptography

DDS is **quantum-resistant by default** for application-layer signatures. All non-FIDO2 identities use hybrid Ed25519 + ML-DSA-65 (FIPS 204) signatures, and both the classical and post-quantum component must verify for a token to be valid.

Domain trust roots use the same hybrid scheme **by default** (Z-1 Phase A): `init-domain` without flags produces a hybrid domain that mints `AdmissionCert` and `AdmissionRevocation` records carrying a PQ signature alongside the Ed25519 one. Sibling nodes reject any cert or revocation lacking the PQ component once the domain advertises a `pq_pubkey`. A legacy (`--legacy`) domain keeps verifying with Ed25519 only. The libp2p Noise XX handshake and QUIC TLS keyshare remain classical pending Phase B (per-message hybrid-KEM envelope on gossip + sync) and Phase C (upstream hybrid Noise via `rust-libp2p` `rs/9595`).

FIDO2 leaf identities use classical Ed25519 or ECDSA-P256 due to hardware limitations. Quantum resistance flows through the vouch chain from hybrid trust roots.

### Domain Isolation

Nodes from different domains cannot communicate at all. The domain ID is embedded in libp2p protocol strings, causing handshakes to fail at protocol negotiation — before any application data is exchanged.

### Admission Control

A node cannot join a domain without an `AdmissionCert` signed by the domain key. The certificate binds the node's `PeerId` to the domain and is verified at startup. A compromised node key alone is not sufficient to impersonate a different node.

### Remove-Wins Semantics

When concurrent operations conflict (e.g. one admin adds a user to a group while another removes them), the **removal wins**. This is a deliberate security choice: it is safer to deny access that should have been granted than to grant access that should have been denied.

### At-Rest Encryption

- **Domain key**: Argon2id + ChaCha20-Poly1305, keyed with `DDS_DOMAIN_PASSPHRASE` (or FIDO2 hardware binding). Five on-disk formats: v1 plain Ed25519, v2 encrypted Ed25519, v3 FIDO2-encrypted Ed25519, v4 plain hybrid (Ed25519 + ML-DSA-65), v5 encrypted hybrid (one nonce + one ciphertext over the whole `{ed, pq_sk, pq_pk}` CBOR struct, so the encrypt path can never accidentally reuse a nonce against the same passphrase-derived key).
- **Secret files of the node** (identity, libp2p, admission and epoch keys): Argon2id + ChaCha20-Poly1305, keyed with `DDS_NODE_PASSPHRASE`
- **Database**: redb (ACID), not encrypted at rest (rely on OS-level full-disk encryption)

### Localhost-Only API

The API of an installed node is a Unix socket (Linux, macOS) or a named pipe (Windows). The operating system tells the node which account is calling, and only administrators may use admin commands. A node set up by hand without `api_addr` listens on `127.0.0.1:5551`; there the caller is unknown, so admin commands are refused. Cross-host access should use mTLS or a tunnel.

---

## Troubleshooting

The messages people see most often, with the next step for each, are in
[DDS Start Here, "When something fails"](DDS-Start-Here.md#when-something-fails).

### Node won't start: "This node's admission certificate expired on ..."

The 365 days of this machine are over. Run on it `sudo dds-node provision --renew /path/to/provision.dds`, see [DDS Start Here, job 9](DDS-Start-Here.md#job-9-renew-before-the-365-days-end).

### Node won't start: "... was made for another machine", "... is for another domain" or "... is not signed by the domain ..."

The admission certificate (`admission.cbor`) does not match this node's peer ID or its domain.

1. Check that `domain.toml` on this machine matches the one used during `admit`
2. Check that the certificate was issued for this node's peer ID: `dds-node gen-node-key --data-dir <data folder>` prints it and changes nothing when the key exists
3. Otherwise ask the admin for a new `admission.cbor`

### No peers connecting

1. Check both nodes are in the same domain (same `domain.id` in their configs)
2. If on the same LAN: ensure `mdns_enabled = true` and UDP multicast is not blocked
3. In different networks, or when mDNS does not work, a new machine connects to the addresses in `bootstrap_peers`, which the bundle brought. If there is none, or the address has changed, tell it where a running one is. In its `dds.toml` (Windows: `C:\Program Files\DDS\config\node.toml`) set under `[network]`

   ```toml
   bootstrap_peers = ["/ip4/192.0.2.10/tcp/4001/p2p/12D3KooW..."]
   ```

   with the address and the peer ID of the running machine (`sudo dds-status` or `dds status` shows the peer ID there). Then restart DDS: `sudo systemctl restart dds-node`, on Alpine `sudo rc-service dds-node restart`, on macOS `sudo launchctl kickstart -k system/com.dds.node`, on Windows `Restart-Service DdsNode -Force`
4. TCP port 4001 must be open on the machine that is named there. On Windows add the firewall rules, see [Installation](#installation)
5. Verify with `dds status`: "Connected peers" should be 1 or more and equal to "Admitted peers"

### Users not syncing between nodes

After enrollment on one node, `UserAuthAttestation` tokens propagate via gossip. Allow up to 60 seconds for anti-entropy sync.

1. Check both nodes see each other: `connected_peers ≥ 1` on both
2. Check the enrollment succeeded: `dds cp enrolled-users` on the enrolling node
3. Wait 60 seconds, then check the other node

To check that a node is in sync: `sudo dds-verify-replication` on macOS and Linux, or DDS Console → View status → **Check replication** on Windows. All three end with *Replication: OK* (exit code 0) or *Replication: PROBLEM (see above)* (exit code 1). *Replication: OK, but no other machine is connected right now* means that nothing could be compared.

**Mesh + admission succeed but nothing replicates (encrypted-gossip / `enc-v3`).** The most common cause once `enc-v3` is on (the default) is a missing admission-cert KEM pubkey: the nodes connect and admit each other, but every encrypted payload is silently dropped because peers can't deliver epoch keys to a cert that has no `pq_kem_pubkey`. Symptoms: `connected_peers ≥ 1`, admission handshake OK in the logs, but `trust_graph_tokens` never grows on the receiving node; `/v1/replication/confirm` returns empty `confirmed_jtis`; the log may repeat `no cached epoch key for sync responder` or an `err_count=1` sync line.

Diagnose and fix (current builds):

1. Run `Verify-DdsReplication.ps1` on each node (installed under `C:\Program Files\DDS\bin`, or from `platform/windows/installer/scripts/`). It reports whether `admission.cbor` carries a `pq_kem_pubkey` and flags any `err_count` loop. Add `-EnrollTest` on one node for an end-to-end replication proof.
2. If a cert lacks the KEM pubkey, **restart that node once** — on a fixed build the node attaches its own KEM pubkey to its cert at startup whenever `enc-v3` is active, and peers pick it up at the next handshake.
3. Because the self-repair only runs on the fixed build, **every node must be upgraded**: a node whose cert still lacks a KEM pubkey cannot be sent its peers' epoch keys, so it stays dark in that direction even if the other side is fixed.
4. This affects **non-hybrid (legacy) domains too** — `enc-v3` is on by default regardless of whether the domain key is hybrid. To opt out and run plaintext gossip instead, set `capabilities = []` under `[domain]` in each node's config and restart. See [Confirming replication](#confirming-replication) for the full explanation.

### FIDO2 assertion fails

1. Verify that the person is enrolled and approved: `dds cp enrolled-users`
2. Check the authenticator data and signature are correctly base64-encoded
3. For P-256 credentials: ensure the public key COSE encoding matches what was sent during attestation

### Damaged records in the store

`dds status` warns, and the node refuses the policy and software lists with 503
`records_unreadable`, when it cannot read a stored record. The record is damaged,
or a newer version of DDS wrote it. The policy agents keep everything that is
applied; their log says "dds-node cannot say yet which policies apply, so nothing
was changed."

1. Connect the machine to another machine of the domain. The next sync sends the
   record again and repairs it.
2. If a newer version wrote it, update DDS on this machine.
3. Only when there is no other machine: stop DDS and list the records.

   ```bash
   sudo systemctl stop dds-node
   sudo dds-node drop-unreadable-records --data-dir /var/lib/dds/node
   ```

   Without `--yes` nothing is changed. With `--yes` the records are removed for
   good. If one of them was a policy or a permission to publish, the policies that
   depend on it are undone on this machine. Then start DDS again.

`nothing_known_yet` means that the node has no data of the domain yet, for example
right after a join. It goes away when another machine is connected.

If the store itself cannot be opened, the node does not start and says so in its
log.

### Policy agent not applying policy

1. Look at the reason: `sudo dds-status` on macOS and Linux, DDS Console → Service status → **Policies and software on this PC** on Windows
2. Confirm the node is running: `dds status`
3. Check which policies this device receives: `dds platform linux policies --device-urn <urn>` (or `macos`, `windows`); `dds platform devices` lists the URNs
4. On Linux: `AuditOnly` in `/etc/dds/policy-agent.json` must be `false`
5. Verify the agent's device URN matches what policies target
6. Check agent logs for errors (permissions, missing paths, etc.)
7. On macOS: agent must run as `root` for most operations
8. On Windows: Policy Agent service must run as `LocalSystem`

### Windows: the policy agent does not start

Look in the Application event log, source DdsPolicyAgent. One entry names the setting that is missing or wrong and the command that fixes it (exit code 78). `DeviceUrn is empty` means this PC has not joined a DDS domain yet: run `C:\Program Files\DDS\bin\Enroll-DdsDevice.ps1` as administrator after the join.

**With an MSI from before 2026-05-25:** these installers started the service with `--contentRoot` pointing at the install root
(`C:\Program Files\DDS\`) instead of the config subdirectory
(`C:\Program Files\DDS\config\`). The `CA_StampAgentPubkey` custom action
wrote `appsettings.json` into the `config\` subdirectory, but the service
never found it.

**Remediation:**

1. Re-install from a release dated 2026-05-25 or later (the WiX installer
   sets `--contentRoot` to the correct `config\` directory automatically).

2. If re-installing is not immediately possible, run the stamp command manually:

   ```powershell
   & "C:\Program Files\DDS\bin\dds-node.exe" stamp-agent-pubkey `
       --data-dir   "C:\ProgramData\DDS\node-data" `
       --config-dir "C:\Program Files\DDS\config"
   ```

   Then restart the service:

   ```powershell
   Restart-Service DdsPolicyAgent
   ```

3. Verify the service started: `Get-Service DdsPolicyAgent` should show
   `Running`, and `appsettings.json` should contain a non-empty
   `PinnedNodePubkeyB64` value.
