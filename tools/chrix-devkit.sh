#!/usr/bin/env bash
# Optional offline compiler payload root, distinct from the signed minimal base and product gates.
# APT download-only in a private directory as ordinary user; never edit the builder's dpkg database,
# execute foreign maintainer scripts, or use the tools' host binaries as Chrix test results.
set -euo pipefail
r=$(cd "$(dirname "$0")/.." && pwd);b=${G01_WORK:-"$HOME/.local/share/chrix/g0.1-a406e9d"};w="$b/work/devkit-20261124";out=$(realpath -m "${1:-$r/.work/product/devkit}");mkdir -p "$w" "$out";cd "$w";mkdir -p lists/partial archives/partial sources.d apt.d empty
src=https://snapshot.ubuntu.com/ubuntu/20261124T000000Z;key=/usr/share/keyrings/ubuntu-archive-keyring.gpg
printf 'deb [arch=arm64 signed-by=%s] %s resolute main universe\ndeb [arch=arm64 signed-by=%s] %s resolute-updates main universe\ndeb [arch=arm64 signed-by=%s] %s resolute-security main universe\n' "$key" "$src" "$key" "$src" "$key" "$src" >sources.list
cp "$b/work/g1/ubuntu-01/root/var/lib/dpkg/status" status
cat >apt.conf <<EOF
APT::Architecture "arm64"; APT::Architectures { "arm64"; };
Dir::Etc::sourcelist "$w/sources.list"; Dir::Etc::sourceparts "$w/sources.d";
Dir::Etc::main "/dev/null"; Dir::Etc::parts "$w/apt.d"; Dir::State::lists "$w/lists";
Dir::State::status "$w/status"; Dir::State::extended_states "$w/extended_states";
Dir::Cache::archives "$w/archives"; Dir::Cache::pkgcache ""; Dir::Cache::srcpkgcache "";
Dir::Log "$w"; Acquire::Languages "none"; Acquire::Check-Valid-Until "false";
Acquire::AllowInsecureRepositories "false"; APT::Get::AllowUnauthenticated "false";
EOF
export APT_CONFIG="$w/apt.conf";apt-get -qq -o APT::Update::Error-Mode=any update
# Ubuntu dependencies resolved against the G1 package status, not the WSL installation.
packages=(nodejs npm golang-go rustc cargo openjdk-21-jdk-headless gcc g++ libc6-dev binutils make)
apt-get -y --download-only --no-install-recommends install "${packages[@]}" >"$w/download.log" || { tail -20 "$w/download.log";exit 1; }
sha256sum lists/*InRelease >"$out/release-hashes.txt";: >"$out/packages.tsv";for deb in archives/*.deb;do printf '%s\t%s\t%s\t%s\n' "$(dpkg-deb -f "$deb" Package)" "$(dpkg-deb -f "$deb" Version)" "$(dpkg-deb -f "$deb" Architecture)" "$(sha256sum "$deb"|cut -d' ' -f1)" >>"$out/packages.tsv";done
# Extra files in the builder cache must never silently become part of the payload root.
cmp "$out/release-hashes.txt" "$r/docs/evidence/product-dev/devkit/release-hashes.txt"
cmp "$out/packages.tsv" "$r/docs/evidence/product-dev/devkit/packages.tsv"
root=$(mktemp -d "$w/root.XXXXXXXX");root=$(realpath "$root");base="$r/.work/g1/images/ubuntu.squashfs";echo "c649b1f7e7ccc3fe9e50c492ae967f8583e0a786e8ea75a30f448e2c0f183d99  $base" | sha256sum -c
[[ ! -e "$out/toolchains.squashfs" && ! -e "$out/blank.ext4" ]] || { echo 'Choose a new devkit directory' >&2;exit 2; }
fakeroot bash -eu -o pipefail -c '
 root=$1;out=$2;unsquashfs -no-progress -processors 4 -d "$root" "$3" >/dev/null
 for d in archives/*.deb;do dpkg-deb -x "$d" "$root";done
 cd "$root";mkdir -p usr/local/bin;ln -s /usr/bin/gcc usr/local/bin/cc;ln -s /usr/bin/g++ usr/local/bin/c++;j=usr/lib/jvm/java-21-openjdk-arm64/bin
 for tool in java javac;do test -e "$j/$tool";ln -s "/$j/$tool" "usr/local/bin/$tool";done
 test -e usr/bin/node && test -e usr/bin/npm && test -e usr/bin/go && test -e usr/bin/cargo && test -e usr/bin/rustc
 mksquashfs . "$out/toolchains.squashfs" -noappend -comp gzip -processors 6 -no-progress -mkfs-time 0 >/dev/null' bash "$root" "$out" "$base"
truncate -s 1G "$out/blank.ext4";mke2fs -q -t ext4 -L chrix-g1-rw -E lazy_itable_init=0,nodiscard "$out/blank.ext4"
python3 - "$out" "$r" <<'PY'
from pathlib import Path
import hashlib,json,sys
o,r=map(Path,sys.argv[1:]);a={'Version':1}
for n,f in [('Initrd',r/'.work/product/virtio.cpio'),('Root',o/'toolchains.squashfs'),('Blank',o/'blank.ext4')]:
    import os
    a[n]=os.path.relpath(f,o)
    with f.open('rb') as h:a[n+'Sha']=hashlib.file_digest(h,'sha256').hexdigest()
(o/'manifest.json').write_text(json.dumps(a,indent=2)+'\n')
PY
echo "Development fixture only: $out/manifest.json; $(wc -l <"$out/packages.tsv") signed-index packages, payloads extracted, no foreign postinst executed."
