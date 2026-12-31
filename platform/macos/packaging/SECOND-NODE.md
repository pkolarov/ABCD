# Adding a Second Node to a DDS Domain

## Option A: One-File Provisioning (Recommended)

On the first Mac run `sudo dds-domain` and choose **Add another machine
to this domain**. It checks that the join file `provision.dds` is current
and shows its path, the fingerprint and the steps for the new machine.

The file is made when the first admin is created (`sudo dds-enroll-admin`),
not when the domain is started: a machine that joins without an admin
would trust nobody. Files made by older versions have no admin in them;
`sudo dds-enroll-admin --update-bundle` makes a new one.

Copy the file to a USB stick. On the new machine, plug in the USB stick and
the admin's FIDO2 key, then:

**macOS:**

```bash
sudo dds-node provision /Volumes/USB/provision.dds
# Compare the fingerprint, touch the security key or type the domain passphrase
```

**Linux:** the same with the path of the file, for example
`sudo dds-node provision /media/usb/provision.dds`.

**Windows (terminal opened as administrator):**

```cmd
dds-node.exe provision --no-start E:\provision.dds
powershell -ExecutionPolicy Bypass -File "C:\Program Files\DDS\bin\Enroll-DdsDevice.ps1"
```

Or double-click the .dds file.

If setup is interrupted on macOS or Linux, finish it with
`sudo dds-node provision --resume`.

Machines in the same network usually find each other within a minute. If
`sudo dds-status` on the new machine shows no connected machine after that,
or the machines are in different networks, set `bootstrap_peers` in the
`dds.toml` of the new machine (see Option B) and restart its node. TCP port
4001 of the other machine must be open.

Delete the copies of `provision.dds` afterwards: it contains the locked
domain key.

---

## Option B: Manual Provisioning

For a machine that must not receive `provision.dds`, because that file
carries the locked domain key.

### 1. Generate a node key on the second machine

**macOS:**
```bash
sudo dds-node gen-node-key --data-dir "/Library/Application Support/DDS/node-data" > join-request.txt
```

**Windows (in admin cmd):**
```cmd
dds-node.exe gen-node-key --data-dir "C:\ProgramData\DDS\node-data" > join-request.txt
```

Copy `join-request.txt` to the first Mac. It holds the `peer_id` and the
`kem_pubkey_hex` of the new machine, and nothing secret.

### 2. Admit the second node (on the first Mac)

```bash
sudo dds-admit-node
# Give it the path to join-request.txt, or type the peer_id and kem_pubkey_hex
# Touch the security key, or enter the domain passphrase
```

This writes three files to
`/Library/Application Support/DDS/join-<last 8 characters of the peer ID>/`:
`admission.cbor`, `domain.toml` and a `dds.toml` for a Mac with the first
admin already in `trusted_roots`.

### 3. Copy the three files to the second machine

## On the second node

### macOS

```bash
# In the folder with the three files
sudo install -m 600 admission.cbor domain.toml "/Library/Application Support/DDS/node-data/"
sudo install -m 600 dds.toml "/Library/Application Support/DDS/dds.toml"

# Only if the two machines do not find each other: set bootstrap_peers to the
# address and the peer ID (sudo dds-status shows it) of the first machine
sudo nano "/Library/Application Support/DDS/dds.toml"
# bootstrap_peers = ["/ip4/192.168.1.10/tcp/4001/p2p/12D3KooWXXXXXX"]

# Start node
sudo launchctl enable system/com.dds.node
sudo launchctl bootstrap system /Library/LaunchDaemons/com.dds.node.plist
```

The Mac is now a member of the domain. It is not registered as a device,
so no policy reaches it. To register it and start the policy agent, run
`sudo dds-node provision --resume`. The one-file way (Option A) does all of
this at once.

### Windows

1. **Place files:**
   ```
   C:\ProgramData\DDS\node-data\domain.toml
   C:\ProgramData\DDS\node-data\admission.cbor
   ```

2. **Write `C:\ProgramData\DDS\dds.toml`.** Copy `org_hash`, `trusted_roots`
   and `bootstrap_admin_urn` from the first node, and put no comment behind
   them. Without the last two this machine trusts no admin, because they do not
   arrive over the network.

   ```toml
   org_hash = "acme"
   data_dir = "C:\\ProgramData\\DDS\\node-data"
   trusted_roots = ["urn:vouchsafe:..."]
   bootstrap_admin_urn = "urn:vouchsafe:..."

   [network]
   api_addr = "pipe:dds-api"

   [domain]
   name = "acme.corp"       # these four from domain.toml
   id = "dds-dom:XXXX"
   pubkey = "XXXX"
   # Leave this out and the node checks only the Ed25519 half of the
   # admission certificates.
   pq_pubkey = "XXXX"        # if domain.toml has one
   admission_path = "C:\\ProgramData\\DDS\\node-data\\admission.cbor"
   ```

3. **Register this PC and start the services** (terminal opened as
   administrator). The script copies these settings into
   `C:\Program Files\DDS\config\node.toml`, which the service reads:

   ```cmd
   powershell -ExecutionPolicy Bypass -File "C:\Program Files\DDS\bin\Enroll-DdsDevice.ps1"
   ```

   If the machines are not in the same LAN, set `bootstrap_peers` in
   `node.toml` and restart the `DdsNode` service.

## Verify

### Check gossip sync (both nodes)

A packaged node serves its API over a peer-cred **Unix socket** (macOS/Linux)
or a **named pipe** (Windows), *not* loopback TCP — so `curl http://127.0.0.1:5551`
will not connect on an installed node. Use the platform tools instead:

**macOS / Linux:**

```bash
sudo dds-status
# services, api socket, peers (connected/admitted), readiness, state files
```

`connected_peers` should be `>= 1` once the second node is up. `dds-status --watch`
refreshes it live; `dds-verify-replication --enroll-test` proves a token actually
replicates to a peer.

**Windows:** DDS Console → **View status / open Tray Agent** → **Check
replication**, or `dds status` in a terminal opened as administrator.

On any platform this may take up to 60 seconds (anti-entropy sync interval).

### Windows logon screen

After the admin user's `UserAuthAttestation` syncs via gossip to the
Windows node, the DDS Credential Provider will enumerate them on the
logon screen. The admin can then authenticate with their FIDO2 key.

The flow:
1. User clicks DDS tile → CP sends DDS_START_AUTH via IPC
2. Auth Bridge calls Windows WebAuthn API → user touches FIDO2 key
3. Auth Bridge POSTs assertion to dds-node `/v1/session/assert`
4. dds-node verifies against trust graph → returns session token
5. Auth Bridge decrypts Windows password from vault → LSA logon
