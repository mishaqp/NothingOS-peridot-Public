#!/usr/bin/env bash
# Build the Android 26Q2 compiler with its own static libsepol.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
out=$1
mkdir -p "$out"
cd "$out"
rev=a8c5e74f85f869bf236a01ba24181b78f5e39a52
curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 \
    "https://codeload.github.com/LineageOS/android_external_selinux/tar.gz/$rev" -o source.tar.gz
echo 'd9c841ff091ea3a3462c9d05a6b1add6535367405075ff5a854483dff6b02f16  source.tar.gz' | sha256sum -c -
mkdir src
tar -xzf source.tar.gz --strip-components=1 -C src
cd src
make -C libsepol/src -j4 libsepol.a CFLAGS=-O2
cc -DANDROID -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -Ilibsepol/include -Ilibsepol/cil/include secilc/secilc.c libsepol/src/libsepol.a -o ../secilc
cc -O2 -Wall -Ilibsepol/include "$root/tools/policy_check.c" libsepol/src/libsepol.a -o ../peridot-policy-check
python3 "$root/tests/camera_compiler_smoke.py" ../secilc
echo "Android 26Q2 external/selinux $rev"
