#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "run as root, e.g. sudo $0" >&2
  exit 1
fi

apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  build-essential \
  ca-certificates \
  curl \
  dpkg-dev \
  git \
  jq \
  libssl-dev \
  libudev-dev \
  pkg-config

cat <<'NOTE'
Build prerequisites installed.

You still need Rust 1.85 or newer. The version in Ubuntu 24.04 is too old:
install Rust from https://rustup.rs, then open a new terminal.

You also need the .NET SDK on the build machine to publish
DdsPolicyAgent.Linux. The resulting package uses a self-contained agent by
default, so target machines do not need the .NET runtime unless you build with
--framework-dependent.
NOTE
