#!/usr/bin/env bash
# Optional development data: prebuild only the Go STANDARD LIBRARY (never an application/test).
# ARM64 archives go into a per-environment writable cache. No foreign executable is run in WSL.
set -euo pipefail
r=$(cd "$(dirname "$0")/.." && pwd);kit="$r/.work/product/devkit";out=${1:-"$r/.work/product/go-seeded"};out=$(realpath -m "$out");[[ ! -e "$out" ]] || { echo 'need a new output directory';exit 2;};mkdir -p "$out"
b=${G01_WORK:-"$HOME/.local/share/chrix/g0.1-a406e9d"};w=$(mktemp -d "$b/work/go-stdlib.XXXXXXXX");tree="$w/tree";cache="$tree/upper/root/.cache/go-build";mkdir -p "$cache" "$tree/work" "$w/home" "$w/modules" "$w/empty";chmod 700 "$tree/upper/root";cd "$w/empty"
g=/usr/lib/go-1.26/bin/go;version=$(dpkg-query -W -f='${Version}' golang-1.26-go);awk -F '\t' -v v="$version" '$1=="golang-1.26-go" && $2==v && $3=="arm64" {ok=1} END{exit !ok}' "$kit/packages.tsv"
export HOME="$w/home" GOCACHE="$cache" GOMODCACHE="$w/modules" GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOARM64=v8.0
"$g" version >"$out/toolchain.txt";"$g" env GOOS GOARCH GOARM64 CGO_ENABLED >>"$out/toolchain.txt";"$g" list std >"$out/stdlib.txt";"$g" build -p 4 std
test -z "$(find "$w/modules" -name '*.mod' -print -quit)";echo "input=Go std only; no module or project was compiled" >>"$out/toolchain.txt";du -sh "$cache";truncate -s 1G "$out/blank-seeded.ext4"
label=$(e2label "$kit/blank.ext4");test "$label" = 'chrix-g1-rw';mke2fs -q -t ext4 -L "$label" -E lazy_itable_init=0,nodiscard -d "$tree" "$out/blank-seeded.ext4"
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
