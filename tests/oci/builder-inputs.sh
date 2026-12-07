#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Obtain only local builder inputs; never install packages or change system APT sources.
set -euo pipefail
if (($#!=2));then echo 'usage: builder-inputs.sh NEW_LINUX_CACHE CHRIX_BUNDLE' >&2;exit 2;fi
cache=$(realpath -m "$1");bundle=$(realpath "$2");[[ ! -e "$cache" ]] || { echo 'choose a fresh, dedicated cache' >&2;exit 2; }
mkdir -p "$cache";dest="$cache/work/devkit-20261124";lists="$dest/lists";mkdir -p "$lists/partial" "$dest/archives/partial" "$dest/empty" "$dest/apt.d" "$cache/rootfs/opt/g01"
release=https://snapshot.ubuntu.com/ubuntu/20261124T000000Z
key=/usr/share/keyrings/ubuntu-archive-keyring.gpg
for suite in resolute resolute-updates resolute-security; do printf 'deb [arch=arm64 signed-by=%s] %s %s main universe\n' "$key" "$release" "$suite"; done >"$dest/sources.list"
cat >"$dest/apt.conf" <<EOF
APT::Architecture "arm64"; APT::Architectures { "arm64"; };
Dir::Etc::sourcelist "$dest/sources.list"; Dir::Etc::sourceparts "$dest/empty";
Dir::Etc::main "/dev/null"; Dir::Etc::parts "$dest/apt.d"; Dir::State::lists "$lists";
Dir::State::status "$dest/status"; Dir::State::extended_states "$dest/extended_states";
Dir::Cache::archives "$dest/archives"; Dir::Cache::pkgcache ""; Dir::Cache::srcpkgcache "";
Dir::Log "$dest"; Acquire::Languages "none"; Acquire::Check-Valid-Until "false";
Acquire::AllowInsecureRepositories "false"; APT::Get::AllowUnauthenticated "false";
EOF
root=$(python3 - "$bundle" <<'PY'
from pathlib import Path
import hashlib,json,sys
b=Path(sys.argv[1]);a=json.loads((b/'assets/manifest.json').read_bytes());p=(b/'assets'/a['Root']).resolve()
if not p.is_relative_to(b/'assets'):raise SystemExit('root outside bundle assets')
with p.open('rb') as f:h=hashlib.file_digest(f,'sha256').hexdigest()
if h!=a['RootSha']:raise SystemExit('root image mismatch')
print(p)
PY
)
unsquashfs -cat "$root" var/lib/dpkg/status >"$dest/status";grep -q '^Package: libc6$' "$dest/status"
APT_CONFIG="$dest/apt.conf" apt-get -qq -o APT::Update::Error-Mode=any update
z=zig-x86_64-linux-0.16.0;curl --fail --location --retry 2 --max-time 240 "https://ziglang.org/download/0.16.0/$z.tar.xz" -o "$cache/$z.tar.xz"
echo "70e49664a74374b48b51e6f3fdfbf437f6395d42509050588bd49abe52ba3d00  $cache/$z.tar.xz"|sha256sum -c
tar -xJf "$cache/$z.tar.xz" -C "$cache/rootfs/opt/g01";"$cache/rootfs/opt/g01/$z/zig" version
echo "Use G01_WORK=$cache for tests/oci/prepare.sh. No system package database was modified."
