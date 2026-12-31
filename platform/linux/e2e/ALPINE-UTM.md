# Alpine (OpenRC) Smoke

Runs DDS on an Alpine VM, for example in UTM, with OpenRC instead of systemd.
The operator commands work the same way as on Debian and Ubuntu.

There is no Alpine package. `install-files.sh` puts the files in place.

## VM Setup

```sh
apk update
apk add bash curl python3 ca-certificates tar
```

To build inside the VM, add:

```sh
apk add build-base rust cargo git pkgconf openssl-dev eudev-dev linux-headers
```

Rust has to be 1.85 or newer (`rustc --version`).

## Build

On Alpine, from the repository root:

```sh
cargo build --release -p dds-node -p dds-cli -p dds-fido2-cli \
  --features dds-node/fido2
target/release/dds-node --version     # must say: security keys: yes
```

The policy agent, on a machine with the .NET 9 SDK. Use `linux-musl-x64` when
`uname -m` in the VM says `x86_64`:

```sh
dotnet publish platform/linux/DdsPolicyAgent/DdsPolicyAgent.Linux.csproj \
  -c Release \
  -r linux-musl-arm64 \
  --self-contained true \
  /p:UseAppHost=true \
  -o artifacts/linux-musl-arm64/DdsPolicyAgent.Linux
```

The self-contained agent needs `apk add libstdc++ libgcc` in the VM.

## Install

As root in the VM:

```sh
sh platform/linux/packaging/install-files.sh \
  --node target/release/dds-node \
  --cli target/release/dds \
  --fido2 target/release/dds-fido2 \
  --agent-dir artifacts/linux-musl-arm64/DdsPolicyAgent.Linux
```

Run the same command again to update. Settings in `/etc/conf.d` are kept. After
an update restart the services:

```sh
rc-service dds-node restart
rc-service dds-policy-agent restart
```

## Set up

Start a new domain, or join one. As root:

```sh
dds-bootstrap-domain
# or
dds-node provision /path/to/provision.dds
```

`dds-bootstrap-domain` adds both services to the `default` runlevel and the
watchdog to root's crontab.

## Checks

```sh
dds-status                      # node=active, policy-agent=active, READY
dds-verify-replication          # Replication: OK
rc-service dds-node status
tail -n 20 /var/log/dds/dds-node.log /var/log/dds/dds-node.err
crontab -l | grep dds-watchdog
```

A node that ends by an error comes back within a few seconds. Kill it, look at
once and again after ten seconds:

```sh
kill -9 "$(pgrep -f 'dds-node run' | tail -n 1)"
dds-status                      # node=restarting
sleep 10; dds-status            # node=active
```

The policy agent does not start for ever when its settings are wrong: put a
wrong value for `PinnedNodePubkeyB64` into `/etc/dds/policy-agent.json`, run
`rc-service dds-policy-agent restart`, and after a minute
`rc-service dds-policy-agent status` says that it stopped. Put the old value back
and restart it.

After an update from DDS 1.8.4 or older, `rc-service dds-node restart` stops the
old program and starts it under supervision.

Restart the node and compare the peer id in `dds-status`. It stays the same as
long as `/var/lib/dds/node/node_key.bin` exists. Do not delete that file during
repair; without it the machine is a different one for the domain.
