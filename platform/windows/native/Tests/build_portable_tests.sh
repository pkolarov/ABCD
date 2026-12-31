#!/bin/sh
# Builds and runs the native tests that need no Windows: the sentences, the
# error mapping and the decisions in DdsCommon/. Works on macOS and Linux.
#
#   sh platform/windows/native/Tests/build_portable_tests.sh
set -eu
cd "$(dirname "$0")"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
# The two macros make libc++ and libstdc++ check every index.
"${CXX:-c++}" -std=c++17 -Wall -Wextra -fsanitize=address,undefined \
    -D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_EXTENSIVE -D_GLIBCXX_ASSERTIONS \
    -o "$out/test_portable" test_portable.cpp
"$out/test_portable"
