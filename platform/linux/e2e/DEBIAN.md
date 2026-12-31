# Debian Package Smoke

Builds the `dds-linux` package on Debian or Ubuntu, installs it, and starts a
domain with it. For a fresh Ubuntu build machine start with
[UBUNTU.md](UBUNTU.md). Released packages are attached to each GitHub release;
with one of those start at [Install](#install).

## Build

You need Rust 1.85 or newer, the .NET 9 SDK and `libudev-dev`.

```sh
cargo build --release -p dds-node -p dds-cli -p dds-fido2-cli \
  --features dds-node/fido2
target/release/dds-node --version     # must say: security keys: yes

dotnet publish platform/linux/DdsPolicyAgent/DdsPolicyAgent.Linux.csproj \
  -c Release \
  -r linux-arm64 \
  --self-contained true \
  /p:UseAppHost=true \
  -o artifacts/debian-arm64/DdsPolicyAgent.Linux

platform/linux/packaging/debian/build-deb.sh \
  --version 0.1.0 \
  --arch arm64 \
  --node target/release/dds-node \
  --cli target/release/dds \
  --fido2 target/release/dds-fido2 \
  --agent-dir artifacts/debian-arm64/DdsPolicyAgent.Linux
```

Use `linux-x64` and `--arch amd64` on x86_64. The package lands in
`platform/linux/packaging/debian/dist/`.

## Install

```sh
sudo apt install ./platform/linux/packaging/debian/dist/dds-linux_0.1.0_arm64.deb
```

Nothing is started yet. The output names the next command.

## First machine

```sh
sudo dds-bootstrap-domain
```

It creates the domain, starts `dds-node` and the policy agent, and offers to
create the first admin. Then:

```sh
sudo dds-status                 # node=active, policy-agent=active, READY
sudo dds-verify-replication     # Replication: OK
```

## Second machine

Copy `/var/lib/dds/provision.dds` from the first machine and run on the second:

```sh
sudo dds-node provision ./provision.dds
sudo dds-verify-replication     # 1 connected, 1 admitted; Replication: OK
```

## Checks

- `sudo systemctl restart dds-node`, then `sudo dds-status`: the peer id is the
  same as before.
- `sudo dds-user`: enrol a person and approve them in the same run.
- `sudo dds-account`: create an account. Within two minutes `sudo dds-status`
  lists the policy as applied and `id <name>` finds the account.
- Install a package with a higher version: it prints
  `DDS updated to <version> and restarted.`
- `sudo apt remove dds-linux` keeps `/var/lib/dds/node`.
