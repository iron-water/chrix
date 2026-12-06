#!/usr/bin/env bash
# No user-space emulator. The oracle is the local amd64 Linux machine; its argv prevents reboot.
set -euo pipefail
r=$(cd "$(dirname "$0")/.." && pwd); out="$r/.work/product/x64";mkdir -p "$out"
test "$(uname -m)" = x86_64
cc -nostdlib -static -Wl,--build-id=none -o "$out/probe.elf" "$r/native/x64/probe.S"
readelf -h "$out/probe.elf" | grep -E 'Machine:.*X86-64'
"$out/probe.elf" oracle | tee "$out/oracle.log";grep -q '^G5-X64 PASS' "$out/oracle.log"
python3 - "$r" "$out" <<'PY'
from pathlib import Path
import sys,runpy
r,o=map(Path,sys.argv[1:]); append=runpy.run_path(str(r/'tools/chrix-initramfs.py'))['append']
(o/'x64.cpio').write_bytes(append(b'',[('dev',0o40755,b''),('x64-probe',0o100755,(o/'probe.elf').read_bytes())]))
PY
