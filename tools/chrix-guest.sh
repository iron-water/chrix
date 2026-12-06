#!/usr/bin/env bash
set -euo pipefail
r=$(cd "$(dirname "$0")/.." && pwd);b=${G01_WORK:-"$HOME/.local/share/chrix/g0.1-a406e9d"};w="$b/work/g3/fixtures";out="$r/.work/product";mkdir -p "$w" "$out";z=${ZIG:-"$b/rootfs/opt/g01/zig-x86_64-linux-0.16.0/zig"}
for tool in agent probe netprobe;do "$z" cc -target aarch64-linux-musl -mcpu=generic -static -O2 -s -Wall -Wextra -Werror "$r/native/g3/guest/$tool.c" -o "$w/$tool";done
python3 "$r/tools/chrix-initramfs.py" "$w/probe" "$w/agent" "$w/netprobe" "$out/virtio.cpio"
