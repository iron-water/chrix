#!/usr/bin/env bash
# Fetch only the immutable, already signed Canonical input (builder only). Do not run target code here.
set -euo pipefail
r=$(cd "$(dirname "$0")/.." && pwd);b=${G01_WORK:-"$HOME/.local/share/chrix/g0.1-a406e9d"};out="$r/.work/product/x64/ubuntu";in="$b/work/g5/ubuntu-input";mkdir -p "$out" "$in"
f=ubuntu-26.04-minimal-cloudimg-amd64-root.tar.xz;pin=79af8c272dada800338396bfda6d3a4d8217dcd970735859c0507146aa8486f6
gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg --status-fd 1 "$b/work/g1/dist-input/SHA256SUMS.gpg" "$b/work/g1/dist-input/SHA256SUMS" >"$out/signature.txt" 2>&1
grep -Fqx "$pin *$f" "$b/work/g1/dist-input/SHA256SUMS"
if [[ ! -f "$in/$f" ]];then t=$(mktemp "$in/download.XXXXXXXX");curl -fLSs --retry 2 --max-time 240 "https://cloud-images.ubuntu.com/minimal/releases/resolute/release-20261124/$f" -o "$t";printf '%s  %s\n' "$pin" "$t" | sha256sum -c;mv -n "$t" "$in/$f";fi
printf '%s  %s\n' "$pin" "$in/$f" | sha256sum -c
python3 - "$r" "$in/$f" "$out" <<'PY'
from pathlib import Path
import hashlib,tarfile,json,runpy,sys,struct
r,image,out=map(Path,sys.argv[1:]);files={};append=runpy.run_path(str(r/'tools/chrix-initramfs.py'))['append'];wanted={'usr/lib/systemd/systemd','usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2'}
with tarfile.open(image,'r|xz') as tar:
    for m in tar:
        name=m.name.removeprefix('./')
        if name in wanted and m.isfile():files[name]=tar.extractfile(m).read()
assert set(files)==wanted
for b in files.values():assert b[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<H',b,18)[0]==62
loader=files['usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2'];systemd=files['usr/lib/systemd/systemd'];assert b'/lib64/ld-linux-x86-64.so.2\0' in systemd
items=[('dev',0o40755,b''),('lib64',0o40755,b''),('lib64/ld-linux-x86-64.so.2',0o100755,loader),('signed-systemd',0o100755,systemd)];archive=append(b'',items);(out/'loader.cpio').write_bytes(archive)
digest=lambda b:hashlib.sha256(b).hexdigest();(out/'inputs.json').write_text(json.dumps({'release':'20261124','rootTarSha256':'79af8c272dada800338396bfda6d3a4d8217dcd970735859c0507146aa8486f6','elf':{n:digest(b) for n,b in files.items()},'cpio':digest(archive)},indent=2)+'\n');print('Verified genuine AMD64 systemd + ELF interpreter; loader fixture only, not a complete root.')
PY
