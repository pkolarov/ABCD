# DDS on Android

The app `com.dds.android` is a member of a DDS domain and runs its own `dds-node` inside the app.
It offers what the Windows console and tray icon offer, as far as a phone can. [DESIGN.md](DESIGN.md)
says how it is built.

It was tried on an emulator only, with test security keys that debug builds have.

## Build

Needs a JDK 17 or newer, the Android SDK (platform 37), the NDK 28.2.13676358 (r28c, this version
exactly), the Rust target and `cargo-ndk`:

```bash
sdkmanager --install "platforms;android-37.0" "ndk;28.2.13676358"
rustup target add aarch64-linux-android
cargo install cargo-ndk --locked
```

```bash
export ANDROID_HOME="$HOME/Library/Android/sdk"
cd platform/android
./gradlew assembleDebug testDebugUnitTest lintDebug
```

Gradle builds the Rust library too. The APK is `app/build/outputs/apk/debug/app-debug.apk`, for
64-bit ARM phones with Android 8 or newer. A release APK is not signed: there is no signing key yet.

Use a debug APK for tests only, not on a real domain: its security key dialog also offers two
software "Test key" buttons, whose secrets are files in the app.

## How a phone joins

Not with a `provision.dds` file. That file contains the domain's signing key, encrypted, and the new
machine unlocks it. The phone makes its keys itself.

First update DDS on the computer that has the domain key to a version newer than 1.9.0: older ones
have no `admit-device`.

1. Phone: **Join an existing DDS domain**, then send the request file (`.ddsreq`) to that computer.
2. Computer, in the folder with the file:

   ```powershell
   # Windows, PowerShell as administrator
   dds-node admit-device .\<name>.ddsreq --config "C:\Program Files\DDS\config\node.toml" --out .\<name>.ddsjoin --peer-address /ip4/<computer IP>/tcp/4001/p2p/<peer ID>
   ```

   ```bash
   # Linux
   sudo dds-node admit-device ./<name>.ddsreq --config /var/lib/dds/dds.toml --out ./<name>.ddsjoin --peer-address /ip4/<computer IP>/tcp/4001/p2p/<peer ID>
   # macOS
   sudo dds-node admit-device ./<name>.ddsreq --config "/Library/Application Support/DDS/dds.toml" --out ./<name>.ddsjoin --peer-address /ip4/<computer IP>/tcp/4001/p2p/<peer ID>
   ```

   `--peer-address` says where the phone finds the computer, on the same network too. Leave it out
   only when `advertise_addrs` is set in `[network]` of the file named by `--config`; no installer
   sets it. `<peer ID>` is what `dds status` shows on that computer (`sudo dds status` on Linux and
   macOS).

   The command shows the `peer_id` in the request file and asks before it signs. Type `yes` only if
   it is the one the phone shows below its request file. Another one means the file was changed on
   the way. In a script, give the phone's ID with `--peer-id` instead. The command then prints a code.
3. Phone: open the `.ddsjoin` file, check that the code is the same, and join.

## A computer behind a firewall

The computer does not need port 4001 open to the internet. A tunnel or reverse proxy on it serves
HTTPS, and the node takes its connections with a WebSocket on 127.0.0.1. Add to `[network]` in
`dds.toml` (`node.toml` on Windows), and restart DDS:

```toml
listen_addr = "/ip4/0.0.0.0/tcp/4001"                   # computers that use TCP stay connected
extra_listen_addrs = ["/ip4/127.0.0.1/tcp/8443/ws"]     # the proxy connects here
advertise_addrs = ["/dns4/dds.example.com/tcp/443/wss"] # what others dial
```

Join files made after that carry the HTTPS address. A phone that joined before takes it only by
leaving the domain and joining again.

In a domain that has computers already, move them in this order:

1. Update all of them. Older versions cannot connect over HTTPS.
2. On each that is to connect over HTTPS, set
   `bootstrap_peers = ["/dns4/dds.example.com/tcp/443/wss/p2p/<peer ID>"]` and restart DDS.
3. Only then, if TCP 4001 is to go: set `listen_addr` to the WebSocket address on 127.0.0.1 and
   remove `extra_listen_addrs`.

The [Admin Guide](../../docs/DDS-Admin-Guide.md#connecting-over-https) says what the proxy has to
do, with examples. [DESIGN.md](DESIGN.md) section 1 has all the settings.

## Test

With an arm64 emulator running:

```bash
cargo build -p dds-node -p dds-cli
(cd platform/android && ./gradlew assembleDebug assembleDebugAndroidTest)
platform/android/e2e/app-test.sh    # the app, from joining to leaving
platform/android/e2e/join-test.sh   # the node alone, without the app
```

`app-test.sh` starts a domain on this computer that the phone can reach over HTTPS only, drives the
app's screens and checks on the computer what arrived. A Python program next to it stands in for the
tunnel. It takes a few minutes and needs no root. It erases the data of `com.dds.android` on the
emulator and touches no other app. `SHOTS=<folder>` keeps a picture of each main screen.

`join-test.sh` runs `dds-node` on the emulator as a program, without the app. To build that program:

```bash
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/28.2.13676358"
cargo ndk -t arm64-v8a -P 26 build --release -p dds-node -p dds-cli
```

## Open

- **Not tried at all:** a real phone, a security key over NFC or USB, a phone with a screen lock, a
  real tunnel, mobile data, a restart of the phone, the background limits of Android over hours.
- **Old knowledge.** Without a connection the phone goes on saying "approved" about a person who was
  removed. Nothing limits for how long. The app shows how old its information is.
- **Keys.** The node's key files are encrypted with a random passphrase that a key in the Android
  Keystore wraps. The admission key itself is not held by the Keystore.
- **Release.** No signing key.
