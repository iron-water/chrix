#!/usr/bin/env bash
# Optional development data: prebuild only the Go STANDARD LIBRARY (never an application/test).
# Usage: chrix-go-stdlib.sh [NEW_OUTPUT [READ_ONLY_DEVKIT_ASSETS]]
# ARM64 archives go into a per-environment writable cache. No foreign executable is run in WSL.
set -euo pipefail
r=$(cd "$(dirname "$0")/.." && pwd);kit=$(realpath "${2:-$r/.work/product/devkit}");out=$(realpath -m "${1:-$r/.work/product/go-seeded}")
[[ ! -e "$out" ]] || { echo 'need a new output directory';exit 2;};mkdir -p "$(dirname "$out")";mkdir "$out"
lock="$kit/packages.tsv";[[ -f "$lock" ]] || lock="$kit/../notices/devkit/packages.tsv"
g=/usr/lib/go-1.26/bin/go
for row in 'golang-1.26-go arm64' 'golang-1.26-src all'; do
    read -r pkg arch <<<"$row";version=$(dpkg-query -W -f='${Version}' "$pkg")
    awk -F '\t' -v p="$pkg" -v v="$version" -v a="$arch" '$1==p && $2==v && $3==a {ok=1} END{exit !ok}' "$lock"
done
# Do not use the shared builder workspace or the user's Go cache. Retain the private scratch
# path in the build log; export ONLY the cache subtree (never GOPATH, a binary or a workdir).
w=$(mktemp -d "${TMPDIR:-/tmp}/chrix-go-stdlib.XXXXXXXX");echo "private build scratch: $w"
tree="$w/tree";cache="$tree/upper/root/.cache/go-build";mkdir -p "$cache" "$tree/work" "$w/home" "$w/modules" "$w/empty";chmod 700 "$tree/upper/root";cd "$w/empty"
# modindex.dirHash formats each source mtime in local time. Match the devkit's UTC, not WSL's TZ.
export TZ=UTC GOROOT=/usr/lib/go-1.26 GOFLAGS= GOWORK=off GOEXPERIMENT= GODEBUG=
export HOME="$w/home" GOCACHE="$cache" GOMODCACHE="$w/modules" GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOARM64=v8.0
"$g" version >"$out/toolchain.txt";"$g" env GOOS GOARCH GOARM64 CGO_ENABLED >>"$out/toolchain.txt";"$g" list std >"$out/stdlib.txt";"$g" build -p 4 std
# Prime Go's normal test-mode vet facts on STANDARD libraries only. These two packages import
# testing and its runner dependencies, but contain NO test files. Refuse a changed toolchain
# that would create a test main. -exec=false also forbids running a target binary on the host.
libs=(internal/testhash testing/internal/testdeps)
for p in "${libs[@]}"; do
    [[ $("$g" list -f '{{.Standard}} {{.Name}} {{len .TestGoFiles}} {{len .XTestGoFiles}}' "$p") == "true ${p##*/} 0 0" ]]
done
"$g" test -p 4 -exec=/bin/false "${libs[@]}" >"$out/stdlib-vet.txt"
for p in "${libs[@]}"; do grep -Fx $'?   \t'"$p"$'\t[no test files]' "$out/stdlib-vet.txt" >/dev/null; done
test -z "$(find "$w/modules" -name '*.mod' -print -quit)";echo 'input=Go std only; UTC import indices + std archives + testless std vet facts; no project, test file or executable was built for the smoke' >>"$out/toolchain.txt";du -sh "$cache";truncate -s 1G "$out/blank-seeded.ext4"
label=$(e2label "$kit/blank.ext4");test "$label" = 'chrix-g1-rw'
# mke2fs -d preserves the builder's uid/gid. Do not make the guest /root (or overlay root)
# belong to the WSL user. fakeroot affects the image metadata only; no mount or sudo.
fakeroot -- bash -euc 'chown -R 0:0 -- "$1"; mke2fs -q -t ext4 -L "$2" -E lazy_itable_init=0,nodiscard -d "$1" "$3"' bash "$tree" "$label" "$out/blank-seeded.ext4"
for dir in /upper /work /upper/root /upper/root/.cache/go-build; do
    meta=$(LC_ALL=C debugfs -R "stat $dir" "$out/blank-seeded.ext4" 2>/dev/null)
    grep -Eq '^User: +0 +Group: +0 ' <<<"$meta"
    [[ $dir != /upper/root ]] || grep -q 'Mode:  0700 ' <<<"$meta"
done
python3 - "$kit" "$out" <<'PY'
import hashlib,json,os,sys
from pathlib import Path
k,o=map(Path,sys.argv[1:]);a=json.loads((k/'manifest.json').read_text());
for field in ['Root','Initrd']:a[field]=os.path.relpath((k/a[field]).resolve(),o)
a['Blank']='blank-seeded.ext4'
with (o/a['Blank']).open('rb') as f:a['BlankSha']=hashlib.file_digest(f,'sha256').hexdigest()
(o/'manifest.json').write_text(json.dumps(a,indent=2)+'\n')
PY
echo "Go ARM64 stdlib seed (separate profile): $out/manifest.json"
