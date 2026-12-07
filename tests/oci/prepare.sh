#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Preparation only: a new scratch guest overlay. Never execute foreign runc/witness in the builder.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd);out=$(realpath -m "${1:?new-output-dir}");bundle=$(realpath "${2:?matching-prepared-Windows-package}");kit=${G01_WORK:-"$HOME/.local/share/chrix/g0.1-a406e9d"};apt="$kit/work/devkit-20261124";test ! -e "$out";mkdir "$out";tmp=$(mktemp -d);trap 'r=$?; if ((r==0));then rm -rf -- "$tmp";else echo "Preparation failed; builder scratch retained: $tmp" >&2;fi' EXIT
release="$apt/lists/snapshot.ubuntu.com_ubuntu_20261124T000000Z_dists_resolute_InRelease";index="${release%InRelease}main_binary-arm64_Packages"
gpgv --keyring /usr/share/keyrings/ubuntu-archive-keyring.gpg "$release" >"$out/signature.log" 2>&1
pin=5a89a8b31dbc92ab0c977ac3348ee9fe7a7c884d0ec5b81912d9901d8d898661
python3 -I - "$release" "$index" "$pin" <<'PY'
import hashlib,re,sys
from pathlib import Path
r,i=map(Path,sys.argv[1:3]);signed=r.read_text().split('\nSHA256:\n',1)[1].split('\nSHA512:',1)[0]
m=re.search(r'^ ([0-9a-f]{64}) +([0-9]+) main/binary-arm64/Packages$',signed,re.M)
b=i.read_bytes()
if not m or len(b)!=int(m[2]) or hashlib.sha256(b).hexdigest()!=m[1]:raise SystemExit('invalid signed package index')
stanzas=[s for s in b.decode().split('\n\n') if s.startswith('Package: runc\n') and '\nVersion: 1.4.0-0ubuntu1\n' in s]
if len(stanzas)!=1 or ('SHA256: '+sys.argv[3]) not in stanzas[0].splitlines() or 'Architecture: arm64' not in stanzas[0].splitlines():raise SystemExit('runc is not the pinned signed-index entry')
PY
f=runc_1.4.0-0ubuntu1_arm64.deb;curl -fsSL --max-time 180 --retry 2 "https://snapshot.ubuntu.com/ubuntu/20261124T000000Z/pool/main/r/runc-app/$f" -o "$tmp/$f";echo "$pin  $tmp/$f"|sha256sum -c
dpkg-deb -x "$tmp/$f" "$tmp/payload";tree="$tmp/tree";prefix="$tree/upper/usr/local/lib/chrix-oci";mkdir -p "$prefix" "$tree/upper/usr/bin" "$tree/work"
install -m755 "$tmp/payload/usr/sbin/runc" "$tree/upper/usr/bin/runc" 2>/dev/null || install -m755 "$tmp/payload/usr/bin/runc" "$tree/upper/usr/bin/runc"
z=${ZIG:-"$kit/rootfs/opt/g01/zig-x86_64-linux-0.16.0/zig"};"$z" cc -target aarch64-linux-musl -mcpu=generic -static -O2 -s -Wall -Wextra -Werror "$here/witness.c" -o "$prefix/witness";install -m644 "$here/guest.py" "$prefix/guest.py"
for elf in "$prefix/witness" "$tree/upper/usr/bin/runc";do readelf -h "$elf"|grep -E 'Machine:.*AArch64';done
size=256M
if [[ ${3:-runc} == engine ]];then
    python3 "$here/engine-inputs.py" "$kit" "$tree" "$out" "$tmp"
    "$z" cc -target aarch64-linux-musl -mcpu=generic -static -O2 -s -Wall -Wextra -Werror "$here/engine-probe.c" -o "$prefix/engine-probe"
    for test in engine-probe net-probe;do "$z" cc -target aarch64-linux-musl -mcpu=generic -static -Os -s -Wall -Wextra -Werror "$here/$test.c" -o "$out/$test.elf";done
    install -m644 "$here/engine.py" "$prefix/engine.py";size=1G
elif [[ ${3:-runc} != runc ]];then echo 'unknown OCI profile' >&2;exit 2;fi
label=$(e2label "$bundle/assets/blank-overlay.ext4");test "$label" = 'chrix-g1-rw'
truncate -s "$size" "$out/blank-oci.ext4";fakeroot bash -euc 'chown -R 0:0 -- "$1";mke2fs -q -t ext4 -L "$3" -E lazy_itable_init=0,nodiscard -d "$1" "$2"' bash "$tree" "$out/blank-oci.ext4" "$label"
python3 -I - "$bundle" "$out" "$tree/upper/usr/bin/runc" "$prefix/witness" "$pin" <<'PY'
from pathlib import Path
import hashlib,os,json,sys
b,o,exe,wit=map(Path,sys.argv[1:5]);a=json.loads((b/'assets/manifest.json').read_bytes())
def h(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def checked_asset(k):
 p=(b/'assets'/a[k]).resolve(strict=True)
 if not p.is_relative_to(b/'assets') or h(p)!=a[k+'Sha']:raise SystemExit('bundle asset mismatch: '+k)
 return p
checked_asset('Blank')
for k in ['Initrd','Root']:
 a[k]=os.path.relpath(checked_asset(k),o)
a.update(Blank='blank-oci.ext4',BlankSha=h(o/'blank-oci.ext4'));(o/'manifest.json').write_text(json.dumps(a,indent=2)+'\n');(o/'provenance.json').write_text(json.dumps(dict(architecture='arm64',version='1.4.0-0ubuntu1',packageSha256=sys.argv[5],runcSha256=h(exe),witnessSha256=h(wit),signedIndex='resolute/main/20261124T000000Z'),indent=2)+'\n')
PY
echo 'OCI fixture manifest SHA-256 (record separately for run.py):';sha256sum "$out/manifest.json"
