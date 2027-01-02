# DDS Android app: design

The app is a member of a DDS domain that runs its own `dds-node` inside the app
process. It offers what the Windows DDS Console and tray icon offer, as far as
a phone can. Nodes can talk over HTTPS (WebSocket on TLS) instead of TCP 4001.

## 1. Transport over HTTPS

New settings in `[network]` of `dds.toml`, all optional:

| Setting | Meaning |
|---|---|
| `listen_addr` | As before; may also be `/ip4/127.0.0.1/tcp/8443/ws` or a `/wss` address |
| `extra_listen_addrs` | More listeners, e.g. TCP 4001 and a WebSocket side by side |
| `advertise_addrs` | How others reach this node, e.g. `/dns4/dds.example.com/tcp/443/wss`. Used in provisioning bundles and phone join files |
| `tls_cert_path`, `tls_key_path` | Only when the node ends TLS itself (PEM) |
| `tls_extra_ca_path` | An extra certificate authority to trust when dialing (PEM) |

- Behind a tunnel or reverse proxy the node listens with plain `ws` on
  127.0.0.1 and the proxy serves `wss` on 443. Noise still runs inside the
  WebSocket, so the proxy cannot read or change what nodes say.
- Names are resolved with the operating system's resolver, below the WebSocket
  layer, so SNI and `Host` carry the name. libp2p's own DNS transport is not
  used: it panics on Android.
- Dialing trusts the public certificate authorities built into the program
  (`webpki-roots`) plus `tls_extra_ca_path`.
- A provisioning bundle may name `/dns4/.../wss` peers (bundle version 7).
- Nothing changes for a node that sets none of this.

## 2. Before a node is reachable from the internet

Findings of the review of what a stranger who can connect can do. Fixed as
part of this work:

1. A revoked or expired node got fresh epoch keys in an admission answer.
2. The node sent its list of operation IDs (which contain names) to peers that
   had not passed admission.
3. Peers that had not passed admission received published gossip.
4. Large allocations were possible before admission (no stream limit, large
   message caps).
5. Strangers filling the connection slots locked members out. Fixed in part:
   members met before get past the limits on established connections. The limit
   on connections still being set up counts everyone, so a proxy or tunnel has
   to limit connections per client.
6. Gossip scoring by IP address breaks when all peers arrive from one proxy.
7. The identify protocol told strangers the node's local addresses. A node
   whose settings name a WebSocket address no longer sends its listen addresses.

Open, needs a protocol change: the admission challenge signs whatever bytes the
other side sends.

## 3. Joining a phone

A phone never gets `provision.dds`, which holds the encrypted domain key.

1. Phone: makes its keys and shares `<name>.ddsreq`:
   `{"dds_join_request":1,"peer_id":"","kem_pubkey_hex":"","admission_pubkey_hex":"","device_name":"","os":"android"}`
2. Computer with the domain key:
   `dds-node admit-device <name>.ddsreq --config <dds.toml> --out <name>.ddsjoin [--peer-id <ID>] [--peer-address <multiaddr>]... [--ttl-days N]`
3. The computer prints the SHA-256 of `<name>.ddsjoin`.
4. Phone: opens the file, shows the same code, and the person confirms that it
   matches before anything is written.

The request is not signed and travels by whatever way the person chooses. The
phone shows its peer ID below the request file. Before signing, `admit-device`
shows the `peer_id` in the file and asks the person at the computer whether the
phone shows the same one; with no terminal to ask at, `--peer-id` has to give it.
Otherwise nothing is signed.

`.ddsjoin` is JSON:
`{"dds_join":1,"domain_toml":"","admission_cbor_b64":"","org_hash":"","trusted_roots":[],"bootstrap_admin_urn":"","bootstrap_peers":[]}`,
with an optional `"tls_extra_ca_pem"` for a tunnel whose certificate comes from
a private authority (taken from the computer's `tls_extra_ca_path`). It holds no
secrets. The phone refuses it when the certificate is not for its
own peer ID, is not signed by the domain in the file, or has expired.

## 4. Library and app boundary

- `dds-node/src/embed.rs`: start and stop a node in a process and call its HTTP
  API in memory (no socket, no port). The caller counts as administrator, as
  the local root user does.
- `dds-node/src/join.rs`: the two files above.
- `platform/android/rust` (`libdds_android.so`): a thin JNI layer.

Kotlin object `com.dds.android.node.NativeNode`. Every function returns JSON,
`{"ok":true,...}` or `{"ok":false,"error":"sentence"}`, and never throws.

| Function | Success fields |
|---|---|
| `nativeStart(dataDir: String, passphrase: ByteArray)` | `peer_id` |
| `nativeStop()` | |
| `nativeState()` | `running`, `exit_reason` (string or null) |
| `nativeRequest(method: String, path: String, body: String?)` | `status`, `body` (response text) |
| `nativeCreateJoinRequest(dataDir: String, passphrase: ByteArray, deviceName: String)` | `peer_id`, `request` (file text), `file_name` |
| `nativeInspectJoinFile(dataDir: String, passphrase: ByteArray, joinFile: ByteArray)` | `domain_name`, `domain_id`, `fingerprint` (64 hex), `peer_addresses`, `expires_at` (number or null) |
| `nativeApplyJoinFile(dataDir: String, passphrase: ByteArray, joinFile: ByteArray)` | |
| `nativeLogTail(dataDir: String, maxLines: Int)` | `lines` (array) |

`passphrase` is the UTF-8 text that encrypts the node's key files. The app makes
it at random and keeps it wrapped by an Android Keystore key. The phone has
joined when `<dataDir>/dds.toml` exists.

## 5. The app

Package `com.dds.android`, Kotlin and Jetpack Compose, Android 8 (API 26) up,
target API 36, `arm64-v8a`. Gradle project in `platform/android/`. `versionName`
is the release in `VERSION`, and `versionCode` follows it (1.9.0 is 10900).

Screens, following the Windows wording, order and colours (header `#003366`):

| Screen | Windows counterpart |
|---|---|
| Home: five cards with a hint that follows the state | Console welcome page |
| Join (3 steps) | Console "Join an existing DDS domain" |
| Register a security key, then wait for approval | Tray "Enroll FIDO2 Key", console steps 3 and 4 |
| Approve enrollments | Tray "Approve Enrollments" |
| Manage people & admins | Console page of the same name |
| Users & Policy | Console page of the same name |
| Status, replication check, node log | Console "Service status", tray "Status" |
| Leave domain | Console "Leave domain" |
| About, Settings | Tray "About DDS" |

Not on a phone, because Android has no counterpart: the logon tile, the stored
Windows password (refresh and change prompt), applying policies and software,
and starting a new domain (the domain key would live on the phone, and a phone
cannot be an always-reachable first machine).

Shared behaviour copied from the console: for administrator actions, a journal
file written before the key is touched; confirmation that another node holds a
change; and the same sentences for errors.

### Security keys

Security keys are used over NFC or USB with CTAP2, through Yubico's
`yubikit-android` (`core`, `fido`) with our own USB HID connection so any
vendor's key works. The app builds `clientDataJSON` itself with origin
`https://<rp id>` (`dds.local` by default), the same as on Windows, so that a key
registered there is the same credential here (not tried with a real key).
Android's passkey service is not used: it cannot use that origin. Debug builds
also have a virtual key for tests; release builds do not contain it.

### Permissions

| Permission | Why | When asked |
|---|---|---|
| `INTERNET`, `ACCESS_NETWORK_STATE` | node traffic | install |
| `NFC` (feature not required) | security keys | install |
| USB host (feature not required) | security keys | per device, on first use |
| `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_SPECIAL_USE` | "Stay connected" | install |
| `POST_NOTIFICATIONS` | the "Stay connected" notification | when it is turned on |
| `RECEIVE_BOOT_COMPLETED` | "Stay connected" after a restart | install |
| `USE_BIOMETRIC` | app lock before administrator steps | install |

No camera, storage, location or local-network permission: files are chosen with
the system file picker and shared with the share sheet. Libraries add more, all
granted at install: `WAKE_LOCK` (the background job), `USE_FINGERPRINT` (the
app lock on Android 8) and a private permission of the app's own that programs
signed by others cannot hold.

The node runs while the app is open. "Stay connected" runs it in a foreground
service. When that is off, a background job syncs about every 15 minutes, as
Android allows. While the phone is not connected, the app shows how old its
information is.

App backup is off and the node's files are in the no-backup folder, so a
restored phone cannot reuse another's identity.

## 6. Tests

- Rust: nodes over `ws` and over `wss` with a test authority, the new settings,
  join files, repeated start and stop in one process, and one test per fix of
  section 2.
- Kotlin: unit tests for the journal, error texts, security-key code with the
  virtual key.
- Emulator: the app joins a domain on this computer through a local TLS proxy
  that stands in for the tunnel, then registers, approves and offboards with
  virtual keys (`platform/android/e2e/app-test.sh`).
