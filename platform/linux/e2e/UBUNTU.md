# Ubuntu Build Machine

Prepares an Ubuntu 24.04 LTS machine or VM to build the `dds-linux` package.
Installing and checking the package is the same as on Debian, see
[DEBIAN.md](DEBIAN.md).

## Build tools

From the repository root:

```sh
sudo platform/linux/packaging/debian/install-build-deps-ubuntu.sh
```

Rust comes from <https://rustup.rs> (1.85 or newer). The version that Ubuntu
24.04 packages is too old for this repository. The .NET 9 SDK is needed as well:

```sh
sudo apt-get install -y dotnet-sdk-9.0
```

If apt does not find it, follow Microsoft's instructions for Ubuntu. The machines
that run DDS need no .NET, because the package brings its own.

## Build

```sh
export DDS_DEB_ARCH="$(dpkg --print-architecture)"
case "$DDS_DEB_ARCH" in
  arm64) export DDS_DOTNET_RID=linux-arm64 ;;
  amd64) export DDS_DOTNET_RID=linux-x64 ;;
  *) echo "unsupported arch: $DDS_DEB_ARCH" >&2 ;;
esac

cargo build --release -p dds-node -p dds-cli -p dds-fido2-cli \
  --features dds-node/fido2

dotnet publish platform/linux/DdsPolicyAgent/DdsPolicyAgent.Linux.csproj \
  -c Release \
  -r "$DDS_DOTNET_RID" \
  --self-contained true \
  /p:UseAppHost=true \
  -o "artifacts/ubuntu-$DDS_DEB_ARCH/DdsPolicyAgent.Linux"

platform/linux/packaging/debian/build-deb.sh \
  --version 0.1.0 \
  --arch "$DDS_DEB_ARCH" \
  --node target/release/dds-node \
  --cli target/release/dds \
  --fido2 target/release/dds-fido2 \
  --agent-dir "artifacts/ubuntu-$DDS_DEB_ARCH/DdsPolicyAgent.Linux"
```

Install it:

```sh
sudo apt install "./platform/linux/packaging/debian/dist/dds-linux_0.1.0_${DDS_DEB_ARCH}.deb"
```

Then continue with [First machine](DEBIAN.md#first-machine).

The package needs at least the C library version of the machine that built it.
A package built on Ubuntu 24.04 does not install on Debian 12; build it there
for that system.
