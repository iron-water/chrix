#!/usr/bin/env bash
set -euo pipefail
r=$(cd "$(dirname "$0")/.." && pwd);b=${G01_WORK:-"$HOME/.local/share/chrix/g0.1-a406e9d"};w="$b/work/g3/fixtures";out="$r/.work/product";base="$r/.work/g1/g1.cpio"
if (($#));then [[ $# == 2 ]] || { echo 'usage: chrix-guest.sh [NEW_OUTPUT_DIR PINNED_G1_CPIO]' >&2;exit 2; };out=$(realpath -m "$1");base=$(realpath "$2");[[ ! -e "$out" ]];mkdir -p "$out";w="$out/compiled";fi
mkdir -p "$w" "$out";z=${ZIG:-"$b/rootfs/opt/g01/zig-x86_64-linux-0.16.0/zig"}
for tool in agent probe netprobe distro-init service;do "$z" cc -target aarch64-linux-musl -mcpu=generic -static -O2 -s -Wall -Wextra -Werror "$r/native/g3/guest/$tool.c" -o "$w/$tool";done
python3 "$r/tools/chrix-initramfs.py" "$w/probe" "$w/agent" "$w/netprobe" "$out/virtio.cpio" --base "$base" --distro-init "$w/distro-init" --manager "$w/service"
