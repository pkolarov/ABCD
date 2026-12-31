# DDS — Decentralized Directory Service

A peer-to-peer identity and access management system built in Rust. DDS provides offline-capable authentication and authorization using cryptographically signed tokens, CRDTs for conflict-free replication, and libp2p for peer-to-peer networking.

**Quantum-resistant token signatures** — hybrid Ed25519 + ML-DSA-65 (FIPS 204) on every token.

> ⚠ **Scope of the PQ claim.** The hybrid signature applies to the
> token / attestation layer plus `AdmissionCert` / `AdmissionRevocation`
> (Z-1 Phase A, 2026-04-28). **Z-1 Phase B (complete 2026-05-01)**
> closed the application-layer Harvest-Now-Decrypt-Later gap: gossipsub
> messages and sync payloads are AEAD-encrypted under ML-KEM-768 epoch
> keys on `enc-v3` domains. The libp2p **transport handshake**
> (Noise XX / QUIC) is still classical and remains the scope
> boundary — see Z-1 in [Claude_sec_review.md](Claude_sec_review.md)
> and [docs/threat-model-review.md](docs/threat-model-review.md) §4.
> Do not market DDS as fully post-quantum until Phase C (hybrid-Noise
> upstream) closes.

**9 crates · 22,000 lines of Rust · 5 platform bindings**

## Quick Start

```bash
# Build everything
cargo build --workspace

# Run all Rust tests
cargo test --workspace

# Build the shared library for platform bindings
cargo build -p dds-ffi --release

# Run Python binding tests (requires shared lib)
python3 -m pytest bindings/python/test_dds.py -v
```

### Windows MSI Installer

```powershell
# Build the all-in-one MSI (installs node, credential provider, auth bridge, policy agent)
cd platform\windows\installer
.\Build-Msi.ps1 -Platform x64   # or arm64
```

See [DDS Admin Guide — Windows Deployment](docs/DDS-Admin-Guide.md#windows-deployment) for details.

Packages for Windows (`.msi`), macOS (`.pkg`) and Debian/Ubuntu (`.deb`, after version 1.8.4) are attached to each GitHub release. To set up a domain with them, read [Start Here](docs/DDS-Start-Here.md).

## Documentation

| Document | Audience | Description |
|---|---|---|
| **[Start Here](docs/DDS-Start-Here.md)** | **New operators — read first** | Every administrator job step by step on Linux, macOS and Windows: start a domain, add machines, people and admins, publish and check policies, health, backup, renewal, upgrade; table of messages and what to do |
| **[DDS Admin Guide](docs/DDS-Admin-Guide.md)** | Administrators | Reference (look things up, don't read front-to-back): domain setup, node deployment, user enrollment, policy, monitoring |
| **[DDS Developer Guide](docs/DDS-Developer-Guide.md)** | Developers | End-to-end walkthrough of how DDS works under the hood |
| **[Design Document](docs/DDS-Design-Document.md)** | Architects | Formal specification (§1–§14): identity, CRDTs, P2P, tokens, policy, trust |
| **[Implementation Whitepaper](docs/DDS-Implementation-Whitepaper.md)** | Engineers | Technical deep-dive on implementation choices and performance budgets |
| **[AD Drop-in Replacement Roadmap](docs/AD-drop-in-replacement-roadmap.md)** | Architects / Product | Gap map and claim-gated roadmap for DDS to become a credible AD DS replacement |
| **[Observability Plan](docs/observability-plan.md)** | Operators / Engineers | Audit emission, Prometheus `/metrics`, Alertmanager rules, SIEM export, CLI ops surface — closes Z-3 and the AD-roadmap §4.9 Monitoring/SIEM row |
| **[Supply-Chain Integrity & Self-Update Plan](docs/supply-chain-plan.md)** | Operators / Architects | Code-signing of DDS releases, two-signature gate on managed software, SLSA provenance / SBOM / `cargo-vet`, multi-sig fleet self-update — closes Z-6 / Z-7 / Z-8 |
| **[Hardware-Bound Admission Plan](docs/hardware-bound-admission-plan.md)** | Architects | Phased plan to bind libp2p admission identity to TPM / Secure Enclave — closes Z-2 |
| **[STATUS.md](STATUS.md)** | Contributors | Module-by-module implementation tracker with test counts |
| **[Claude_sec_review.md](Claude_sec_review.md)** | Security reviewers | Source-validated security review with per-finding remediation status (latest pass 2026-04-21 — all Critical + High findings closed; 2026-04-26 zero-trust audit added Z-1..Z-5 open items) |
| **[Threat Model Review](docs/threat-model-review.md)** | Architects | Narrative threat model with resolved / open items per subsystem |
| **[Single-Node Compromise Review](docs/security-review-2026-10-13-single-node.md)** | Security reviewers | What one hostile *admitted* node can do to the whole mesh: ten findings fixed in-tree (forged-vouch root demotion, op/token binding, sync-cache starvation, decoy-chain veto, …) and the residual design items (unbounded self-signed token volume, O(N) sync requests) |

### Platform-Specific

| Document | Description |
|---|---|
| [Windows Credential Provider](docs/crayonic-cp-integration-plan.md) | C++ CP integration plan (Crayonic fork) |
| [Windows E2E](platform/windows/e2e/README.md) | Windows smoke test: node + CP + policy agent |
| [macOS Platform](platform/macos/README.md) | macOS policy agent and installer |
| [macOS E2E](platform/macos/e2e/README.md) | Two-machine macOS mesh validation |
| [Linux Platform](platform/linux/README.md) | Linux policy agent implementation plan |
| [Second Node](platform/macos/packaging/SECOND-NODE.md) | Adding nodes to an existing domain |
| [Load Test](dds-loadtest/README.md) | Soak/smoke harness and KPI verdicts |

## Architecture

```
┌─────────────────────────────────────────────────┐
│               dds-node  /  dds-cli              │
│          (binaries — node daemon + CLI)          │
├─────────────┬──────────────┬────────────────────┤
│  dds-domain │   dds-net    │     dds-ffi        │
│ (typed docs)│  (libp2p)    │  (C ABI cdylib)    │
├─────────────┼──────────────┼────────────────────┤
│             │  dds-store   │                    │
│             │ (redb/memory)│                    │
├─────────────┴──────────────┴────────────────────┤
│                   dds-core                      │
│  crypto · identity · token · crdt · trust · policy │
│              (no_std compatible)                │
└─────────────────────────────────────────────────┘
```

## Crates

| Crate | Type | Purpose |
|---|---|---|
| `dds-core` | lib (`no_std`) | Crypto, identity, tokens (extensible body), CRDTs, trust graph, policy engine |
| `dds-domain` | lib | Typed domain documents: auth, device, policy, software, macos-account-binding, sso-identity-link, service, session |
| `dds-store` | lib | Storage traits + MemoryBackend + RedbBackend (ACID) |
| `dds-net` | lib | libp2p transport, gossipsub, Kademlia, mDNS, delta-sync |
| `dds-node` | lib + bin | P2P daemon + local authority HTTP API |
| `dds-ffi` | cdylib | C ABI for Python/C#/Swift/Kotlin bindings |
| `dds-cli` | bin | CLI: identity, group, policy, status, enroll, admin, audit (list/tail/verify/export), platform, cp, debug, stats, health, export/import |
| `dds-loadtest` | bin | Multi-node load/soak test harness |
| `dds-fido2-test` | bin | WebAuthn testing utility |

## Interfaces

### Node Daemon (`dds-node`)

```bash
# Genesis ceremony — create a new DDS domain
# Hybrid (Ed25519 + ML-DSA-65) is the default — no flag needed for
# production deployments. `--fido2` protects the domain key with a
# hardware authenticator (Ed25519-only today; v6 hybrid+FIDO2 is a
# future Phase A-3 follow-up). `--legacy` opts back into Ed25519-only
# v1/v2 and is for benchmarks/tests only; never use in production.
# `--fido2` and `--legacy` are mutually exclusive.
dds-node init-domain --name acme.com --dir ./acme [--fido2 | --legacy]

# Generate node identity and print PeerId
dds-node gen-node-key --data-dir ~/.dds

# Rotate the node's libp2p identity in place (threat-model §2 rec #3 /
# §8 open item #9). Backs up the old key, generates a fresh keypair,
# and prints the admin / operator follow-up commands needed to issue
# a new admission cert + revoke the old peer id before restart.
dds-node rotate-identity --data-dir ~/.dds [--no-backup]

# Issue admission cert for a sibling node
dds-node admit --domain-key ./acme/domain_key.bin --domain ./acme/domain.toml \
    --peer-id 12D3KooW… [--kem-pubkey <HEX> | --kem-pubkey-path <FILE>] \
    [--admission-pubkey <HEX>] [--out admission.cbor] [--ttl-days 365]

# Revoke / inspect / import an admission revocation
# (import it on one node and restart that node; connected nodes pass it on)
dds-node revoke-admission --domain-key ./acme/domain_key.bin --domain ./acme/domain.toml \
    --peer-id 12D3KooW… [--reason "key compromise"] [--out admission_revocation.cbor]
dds-node import-revocation --data-dir ~/.dds --in admission_revocation.cbor [--config <PATH>]
dds-node list-revocations --data-dir ~/.dds [--json] [--config <PATH>]

# Tighten the data-directory DACL (Windows MSI custom action target;
# no-op on macOS/Linux where Unix file modes are authoritative)
dds-node restrict-data-dir-acl --data-dir 'C:\ProgramData\DDS'

# Create a single-file provisioning bundle
# (--config: dds.toml of this node, so that the bundle carries the first admin)
dds-node create-provision-bundle --dir ./acme --org acme [--out provision.dds] [--config dds.toml]

# Provision a new node from bundle
dds-node provision bundle.dds [--data-dir ~/.dds] [--fingerprint <HEX>] [--yes] [--no-start]
# finish an interrupted setup, or renew the registration in its last 60 days
dds-node provision --resume [--yes]
# new certificate for a joined node (365 days, or the old end if that is later)
dds-node provision --renew bundle.dds [--ttl-days N]

# Start the node
dds-node run [config.toml]

# Admit this node as its own domain authority (single-node / dev deployments)
dds-node self-admit --data-dir ~/.dds [--domain-key ./acme/domain_key.bin] \
    [--domain ./acme/domain.toml] [--ttl-days 365] [--force]

# Re-encrypt all secret files of a node under a new passphrase
dds-node rewrap-identity --data-dir ~/.dds [--no-backup]

# Generate HMAC secret for HTTP response-integrity verification
dds-node gen-hmac-secret --out ~/.dds/node-hmac.key [--force] [--keep-existing]

# Provision the admission signing key (secure-enclave: macOS only)
dds-node provision-admission-key --data-dir ~/.dds [--backend software|secure-enclave]

# Rotate the admission signing key in place (backs up old key by default)
dds-node rotate-admission-key --data-dir ~/.dds [--no-backup]

# Stamp the Policy Agent's pinned pubkey into its appsettings.json (Windows)
dds-node stamp-agent-pubkey --data-dir 'C:\ProgramData\DDS\node-data' --config-dir 'C:\Program Files\DDS\config'

# (Windows only) Seal a random node passphrase with DPAPI
dds-node seal-passphrase [--force] [--out 'C:\ProgramData\DDS\node-passphrase.dpapi']
```

### CLI (`dds-cli`)

The `dds` CLI talks to the DDS node on this machine and can also read its
files. It finds an installed node by itself; another address is given with
`--node-url` or `$DDS_NODE_URL` (`unix:<socket>`, `pipe:<name>` or
`http(s)://...`). On macOS and Linux run it with `sudo`. Exit codes: 0 done,
1 failed, 2 wrong usage.

```bash
# ---- Offline / local store ----
dds identity create alice                # Ed25519
dds identity create quantum-bob --hybrid # Ed25519 + ML-DSA-65
dds identity show urn:vouchsafe:alice.<hash>

dds status --local                       # counters from the files, node stopped
dds debug config ./dds.toml              # check a configuration file

# ---- Remote (requires a running dds-node) ----
dds status                               # the running node: machines, admins, what needs attention
dds admin list                           # trusted admins
dds policy check --user ... --resource ... --action ... --remote
                                         # DENY unless the node has access rules; to see who can sign in: dds cp enrolled-users

# Policies
dds policy publish-linux --from-file policy.json [--auto-version]   # also publish-macos, publish-windows
dds policy publish-software --from-file app.json
dds policy current --platform linux --policy-id ID                  # what is published now
dds policy publisher-status --platform linux                        # may this node publish?
dds policy publisher-init   --platform linux

# Enrollment (FIDO2 ceremony: fetch challenge, sign offline, then submit)
dds enroll challenge                     # GET /v1/enroll/challenge — returns challenge_id + challenge_b64url + expires_at
dds enroll user   --label alice --credential-id <b64url> \
    --attestation-object <b64> --client-data-hash <b64> \
    --rp-id example.com --display-name "Alice" [--authenticator-type platform|cross-platform] \
    [--challenge-id <id>] [--client-data-json <b64>]   # A-1 challenge-bound enrollment (optional; omit both for legacy path)
dds enroll device --label laptop --device-id <uuid> --hostname lap01 \
    --os windows --os-version 11 \
    [--tpm-ek-hash <hex>] [--org-unit <unit>] [--tag <tag>...]

# Admin bootstrap (first admin / subsequent vouches), for tools that already
# have the raw security-key data. People use `dds-fido2` or the menus.
dds admin challenge                      # GET /v1/admin/challenge — returns challenge_id + challenge_b64url + expires_at
dds admin setup --label root-admin --credential-id <b64url> \
    --attestation-object <b64> --client-data-hash <b64> \
    --rp-id example.com --display-name "Root" [--authenticator-type platform|cross-platform] \
    [--challenge-id <id>] [--client-data-json <b64>]   # A-1 challenge-bound enrollment (optional)
dds admin vouch --subject-urn urn:vouchsafe:bob.<hash> \
    --credential-id <b64url> --challenge-id <id> --authenticator-data <b64> \
    --client-data-hash <b64> --signature <b64> [--client-data-json <b64>] [--purpose group:admins]

# Audit log
dds audit list                           # newest first, 50 entries
dds audit list --action vouch --limit 50
dds audit tail [--since <TS>] [--format jsonl|cef|syslog] [--follow-interval 5] [--action <ACT>] [--state-file FILE]
                                         # --state-file: continues where it stopped after a restart
dds audit verify                         # walk + verify the chain
dds audit export --since 0 --out audit.jsonl \
    [--until <TS>] [--format jsonl|cef|syslog] [--action <ACT>]  # one-shot range dump

# Platform applier queries (agent-facing, but useful for debugging)
dds platform windows policies  --device-urn urn:vouchsafe:laptop.<hash>
dds platform windows software  --device-urn urn:vouchsafe:laptop.<hash>
dds platform windows applied   --from-file report.json
dds platform windows claim-account --device-urn ... --session-token-b64 <b64>
dds platform macos   policies  --device-urn ...
dds platform macos   software  --device-urn ...
dds platform macos   applied   --from-file report.json
dds platform linux   policies  --device-urn ...
dds platform linux   software  --device-urn ...
dds platform linux   applied   --from-file report.json
dds platform devices                     # registered devices
dds platform bind-device --device-urn URN --uid 998    # Windows: --sid S-1-5-...

# Credential Provider helpers
dds cp enrolled-users [--all]            # people and whether they may sign in
dds cp session-challenge                 # GET /v1/session/challenge — returns challenge_id + challenge_b64url + expires_at
dds cp session-assert --credential-id ... --challenge-id ... --authenticator-data ... \
    --client-data-hash ... --signature ... [--client-data-json ...] \
    [--subject-urn urn:vouchsafe:...] [--duration-secs 3600]

# Debugging
dds debug ping                           # reachability check
dds debug confirm-replication --jti ID   # does another machine have this change?
dds debug node-info                      # GET /v1/node/info — URN, Ed25519 pubkey, peer ID, admin-setup gate

# Operational snapshots (observability-plan.md Phase F)
dds stats                                # peers + trust-graph + audit head age
dds stats --format json                  # same, scriptable
dds health                               # /healthz (liveness) + /readyz (readiness); exit 0 when ready
dds health --format json                 # checks body for orchestrator parsing

# Post-quantum (Z-1 Phase B — enc-v3 domains)
dds pq status                            # hybrid KEM pubkey, epoch_id, peer coverage
dds pq list-pubkeys                      # per-peer KEM pubkey hashes (100% = enc-v3 ready)
dds pq rotate                            # manual epoch-key rotation (admin-gated)

# Air-gapped sync (USB stick / courier). The node must be stopped; export
# needs the domain key.
dds --data-dir ./node-a export --out sync.ddsdump   # package tokens + CRDT ops + revocations
dds --data-dir ./node-b import --in  sync.ddsdump   # idempotent merge into sibling node
dds --data-dir ./node-b import --in  sync.ddsdump --dry-run   # preview only
dds --data-dir ./node-b import --in  sync.ddsdump --allow-unsigned  # M-16: migrate pre-v2 (unsigned) dump
dds --data-dir ./node-a export --out sync.ddsdump \
    --encrypt-to <hex-kem-pubkey>        # Z-5: encrypt for a specific recipient
```

### Security keys (`dds-fido2`)

```bash
dds-fido2 new-user --label alice --display-name "Alice Smith"          # register a person
dds-fido2 vouch --subject-urn URN --purpose dds:session                # approve
dds-fido2 revoke-vouch --subject-urn URN [--purpose dds:session]       # take approvals back
dds-fido2 list-admins                                                  # admin keys saved on this machine
```

The packages for macOS and Linux also install menus: `dds-domain`,
`dds-user`, `dds-account` and `dds-status`. Windows has the DDS Console.

### HTTP API (`dds-node`)

`api_addr` is scheme-dispatched — production deployments should pick
**UDS or named pipe** so peer credentials gate the admin endpoints
and the device-binding helper pins callers to `device_urn` on
reads:

| `api_addr` | Transport | Peer auth |
|---|---|---|
| `127.0.0.1:5551` | loopback TCP (when `api_addr` is not set) | none; admin endpoints are refused unless `trust_loopback_tcp_admin = true` |
| `unix:/var/lib/dds/dds.sock` | Unix domain socket (Linux package; macOS: `unix:/Library/Application Support/DDS/dds.sock`) | `SO_PEERCRED` / `getpeereid` |
| `pipe:dds-api` | Windows named pipe (`\\.\pipe\dds-api`); **Windows MSI default since A-2 (2026-04-25)** | primary user SID |

When `network.api_auth.node_hmac_secret_path` is set, every response
body also carries `X-DDS-Body-MAC` (HMAC-SHA256) so Windows Auth
Bridge clients can verify response integrity. The MSI provisions
this secret; locally, run
`dds-node gen-hmac-secret --out <FILE>`.

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/v1/enroll/challenge` | Fresh FIDO2 challenge for enrollment ceremony (admin-gated) |
| `POST` | `/v1/enroll/user` | FIDO2/passkey user enrollment (admin-gated) |
| `POST` | `/v1/enroll/device` | Device enrollment + hardware attestation (admin-gated) |
| `GET` | `/v1/enrolled-users` | List enrolled users (admin-gated); optional query param: `device_urn=<URN>` |
| `GET` | `/v1/admin/challenge` | Fresh FIDO2 challenge for admin ceremony (admin-gated) |
| `POST` | `/v1/admin/setup` | One-time bootstrap: create first trusted root (admin-gated) |
| `POST` | `/v1/admin/request` | Register another administrator on this machine; no rights until an admin approves it (admin-gated) |
| `POST` | `/v1/admin/renew` | An administrator renews their own registration for a year, with their security key (admin-gated) |
| `POST` | `/v1/admin/vouch` | Issue vouch token for a subject (admin-gated) |
| `POST` | `/v1/admin/revoke-vouch` | Take back this admin's approvals of a subject (admin-gated) |
| `GET` | `/v1/admin/roots` | List the trusted admins (admin-gated) |
| `POST` | `/v1/admin/device-binding` | Bind a device to a local account (admin-gated) |
| `GET` | `/v1/session/challenge` | Fresh single-use session challenge |
| `POST` | `/v1/session/assert` | Issue session from FIDO2 assertion |
| `POST` | `/v1/policy/evaluate` | Offline policy evaluation (admin-gated) |
| `POST` | `/v1/policy/publish` | Check, sign and publish a policy or software assignment (admin-gated) |
| `GET` | `/v1/policy/current` | Live revision of a policy; query params: `platform`, `policy_id` (admin-gated) |
| `GET` | `/v1/policy/publisher-status` | May this node publish; query param: `platform` (admin-gated) |
| `POST` | `/v1/policy/publisher-init` | Make this node known, so that an admin can allow it to publish (admin-gated) |
| `GET` | `/v1/status` | Node diagnostics (peers, DAG, trust) |
| `GET` | `/v1/node/info` | Node pubkey + peer id (for agent pinning) |
| `GET` | `/v1/audit/entries` | Signed audit-log slice (admin-gated); query params: `since=<unix-ts>`, `action=<act>`, `limit=<n>` (max 5000; without `limit` and `after` the whole log), `after=<chain_hash_hex>` |
| `POST` | `/v1/pq/rotate` | Rotate PQ epoch key (admin-gated) |
| `GET` | `/v1/windows/policies` | Windows policy documents for this device; query param: `device_urn=<URN>` |
| `GET` | `/v1/windows/software` | Windows software assignments for this device; query param: `device_urn=<URN>` |
| `POST` | `/v1/windows/applied` | Record Windows applied-policy report from agent |
| `POST` | `/v1/windows/claim-account` | Bind a Windows logon session to a DDS identity |
| `GET` | `/v1/macos/policies` | macOS policy documents for this device; query param: `device_urn=<URN>` |
| `GET` | `/v1/macos/software` | macOS software assignments for this device; query param: `device_urn=<URN>` |
| `POST` | `/v1/macos/applied` | Record macOS applied-policy report from agent |
| `GET` | `/v1/linux/policies` | Linux policy documents for this device; query param: `device_urn=<URN>` |
| `GET` | `/v1/linux/software` | Linux software assignments for this device; query param: `device_urn=<URN>` |
| `POST` | `/v1/linux/applied` | Record Linux applied-policy report from agent |
| `GET` | `/healthz`, `/readyz` | Orchestrator probes (Phase D) |

Set `network.metrics_addr = "127.0.0.1:9495"` to expose Prometheus
`/metrics` on a separate listener (observability-plan.md Phase C).
Default is `None` so the second port is opt-in. The full catalog
(37 `dds_*` families across network, trust-graph, FIDO2, sessions,
audit, storage, HTTP, and process tiers — all histograms including
`dds_sync_lag_seconds` and `dds_http_request_duration_seconds` shipped
hand-rolled in follow-up #46, 2026-05-02) is documented in the
admin guide's [Monitoring and Diagnostics](docs/DDS-Admin-Guide.md#monitoring-and-diagnostics)
section. Reference Alertmanager rules (eight active groups —
`dds-audit`, `dds-process`, `dds-storage`, `dds-http`,
`dds-network`, `dds-fido2`, `dds-pqc`, `dds-sync-lag`) and two Grafana dashboards
(`dds-overview`, `dds-trust-graph`) ship under
[`docs/observability/`](docs/observability/) (Phase E). The
`dds-http` group's `DdsLoopbackTcpAdminUsed` alert fires when
`kind="anonymous"` traffic continues post-cutover — the H-7
regression tripwire.

### Rust API (`dds-core` + `dds-domain`)

```rust
use dds_core::identity::Identity;
use dds_core::token::{Token, TokenPayload, TokenKind};
use dds_core::policy::{PolicyEngine, PolicyRule, Effect};
use dds_domain::{SessionDocument, DomainDocument};

// Generate a quantum-safe identity
let identity = Identity::generate_hybrid("alice", &mut rng);

// Create a token with a domain document body
let mut payload = TokenPayload { /* ... */ body_type: None, body_cbor: None };
let session = SessionDocument { session_id: "sess-1".into(), /* ... */ };
session.embed(&mut payload)?;
let token = Token::sign(payload, &identity.signing_key)?;

// Evaluate policy locally (offline, < 1ms target)
let decision = engine.evaluate(&user_urn, "repo:main", "read", &trust_graph, &roots);
```

### FFI — C ABI for all platforms (`dds-ffi`)

```c
#include "dds.h"
char *out;
int rc = dds_identity_create("alice", &out);     // JSON result
rc = dds_token_create_attest("{\"label\":\"alice\"}", &out);
rc = dds_token_validate(cbor_hex, &out);
rc = dds_policy_evaluate(config_json, &out);
dds_free_string(out);
```

| Platform | Language | Wrapper | Tests |
|---|---|---|---|
| Any | C | `bindings/c/dds.h` | — |
| Linux/macOS | Python (ctypes) | `bindings/python/dds.py` | 13 |
| Windows | C# (P/Invoke) | `bindings/csharp/DDS.cs` | 11 |
| Android | Kotlin (JNA) | `bindings/kotlin/.../DDS.kt` | 10 |
| iOS/macOS | Swift (C module) | `bindings/swift/.../DDS.swift` | 10 |

## Cryptography

| Scheme | Algorithm | Standard | Key Size | Sig Size |
|---|---|---|---|---|
| Classical | Ed25519 | RFC 8032 | 32 B | 64 B |
| Classical | ECDSA-P256 | FIPS 186-4 | 65 B | 64 B |
| Post-Quantum | ML-DSA-65 | FIPS 204 | 1,952 B | 3,309 B |
| **Hybrid (default)** | Ed25519 + ML-DSA-65 | IETF composite | **1,984 B** | **3,373 B** |
| **Triple-Hybrid** | Ed25519 + ECDSA-P256 + ML-DSA-65 | Max compat | **2,049 B** | **3,437 B** |

Both signatures are always produced and both must verify. Feature-flagged (`pq`, on by default). Disable for embedded: `cargo build --no-default-features --features std`

FIDO2 leaf identities use classical Ed25519 or ECDSA-P256 (hardware limitation). Trust roots use hybrid. Quantum resistance flows from the vouch chain.

## `no_std`

`dds-core` compiles without the Rust standard library (`#![no_std]` + `alloc`), enabling deployment on bare-metal embedded targets (Cortex-M), UEFI firmware, WebAssembly, and TPM co-processors. Higher-level crates (`dds-store`, `dds-net`, `dds-node`) use `std`.

## License

MIT OR Apache-2.0
