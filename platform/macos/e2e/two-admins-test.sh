#!/bin/zsh
# DDS macOS test of a second admin, with real nodes on one Mac
#
# "Make THIS machine able to approve things" on a second Mac, then the
# promotion, the demotion, and a Mac on which version 1.8.4 made the admin.
# After a demotion the second Mac must not accept this admin any more. Then
# the domain goes on with the backup of the first Mac. The test itself is
# shared with Linux.
#
# Usage:
#   cargo build --release -p dds-node -p dds-cli
#   platform/macos/e2e/two-admins-test.sh
#   DDS_BIN=<folder with dds and dds-node> platform/macos/e2e/two-admins-test.sh
#
# Needs no sudo, no security key and no network. Takes about 5 minutes.
exec bash "${0:A:h}/../../linux/e2e/two-admins-test.sh" macos
