#!/usr/bin/env bash
set -euo pipefail
r=$(cd "$(dirname "$0")/../.." && pwd);b=${G01_WORK:-"$HOME/.local/share/chrix/g0.1-a406e9d"};w="$b/work/g2/steps";d="$r/.work/g2/steps";mkdir -p "$w" "$d";cd "$w"
z=${ZIG:-"$b/rootfs/opt/g01/zig-x86_64-linux-0.16.0/zig"};q=${QEMU_AARCH64:-"$b/work/g2/oracle/usr/bin/qemu-aarch64"}
python3 "$r/probes/g2-steps/generate.py" asm steps.S
"$z" cc -target aarch64-linux-musl -nostdlib -static -Wl,-e,_start -Wl,--build-id=none steps.S -o steps.elf
"$q" ./steps.elf >"$d/qemu.hex"; "$b/src/zig-out/bin/kwemu-harness" --ref --mem 32 ./steps.elf >"$d/kwemu.hex";cmp "$d/qemu.hex" "$d/kwemu.hex"
cp steps.elf "$d/";python3 "$r/probes/g2-steps/generate.py" cpio steps.elf "$d/steps.cpio" "$r/.work/g1/g1.cpio"
wc -l -c "$d/qemu.hex";sha256sum steps.elf "$d/qemu.hex"
