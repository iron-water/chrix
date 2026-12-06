#!/usr/bin/env bash
# Build only in the dedicated Linux tree using the pinned G0.1 sources/toolchain.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); w=${G1_WORK:-/work/g1}; upstream=${UNKERNEL_SRC:-/src}; src="$w/kenv"; out="$w/kout"
mkdir -p "$w" "$out"
if [[ ! -f "$w/.chrix-g1-owned" ]]; then
    [[ ! -e "$src" ]] || { echo 'refusing to overlay an existing unmarked checkout' >&2; exit 2; }
    git clone --shared "$upstream/vendor/src/linux-wasm-kernel" "$src"; touch "$w/.chrix-g1-owned"
fi
test "$(git -C "$src" rev-parse 'HEAD^{tree}')" = d358427bea2270855259bd68ee02fd40c11fd702
test "$(git -C "$upstream" rev-parse HEAD)" = a406e9d3a6c491bafad70b48596d3ee6f66aee0e
test "$(realpath "$src")" != "$(realpath "$upstream/vendor/src/linux-wasm-kernel")"
python3 "$here/prepare.py" "$src"
kw="$upstream/zig-out/lib/native/libkwemu.a"; test -s "$kw"
export KBUILD_BUILD_USER=chrix KBUILD_BUILD_HOST=chrix KBUILD_BUILD_TIMESTAMP='Tue Dec 1 05:18:16 UTC 2026'
export KBUILD_BUILD_VERSION="$( ( cd "$here"; sha256sum Makefile host.h platform.c prepare.py build.sh; sha256sum "$kw" |cut -d' ' -f1 ) | sha256sum | cut -c1-12)"
m=(make -C "$src" O="$out" ARCH=wasm LLVM=1 HOSTCC=gcc KWEMU="$kw" LOCALVERSION=-chrix-g1)
"${m[@]}" kw_defconfig
# Minimal UP headless devices; no host directories, networking or graphics adapters.
args=(); for c in KWNET KWVSOCK KWSHM INPUT_KWINPUT SERIAL_KWSERIAL VIDEO_KWCAM FB_KWFB SND_KWSND USB_KWUSB_HCD BT_KWBT KWVIRTIO DRM FB SOUND BT USB; do args+=(-d "$c"); done
"$src/scripts/config" --file "$out/.config" "${args[@]}" -e BLK_DEV_KWBLK -e UNIX -e HVC_WASM -e DEVTMPFS -e BINFMT_ELF -e BLK_DEV_INITRD -e MEDIA_CAMERA_SUPPORT -e VIDEO_DEV -e MEDIA_SUPPORT -e MEDIA_SUPPORT_FILTER -e BPF_CGDEV_ONLY -e CGROUP_DEVICE
"${m[@]}" olddefconfig
"${m[@]}" -j"${JOBS:-12}" vmlinux
llvm-readelf -h "$out/vmlinux" | grep -E 'Type:|Machine:'
python3 "$here/pe.py" "$out/vmlinux" "$w/chrix-kernel.dll"
{
    printf 'upstream=%s\nlinux_base=%s\nlinux_patched_tree=%s\n' "$(git -C "$upstream" rev-parse HEAD)" 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d "$(git -C "$src" rev-parse 'HEAD^{tree}')"
    printf 'build_id=%s\nkwemu_jit=off\nvcpus=1\n' "$KBUILD_BUILD_VERSION"
    clang --version | head -1; ld.lld --version; zig version
    sha256sum "$kw" "$out/vmlinux" "$out/.config" "$w/chrix-kernel.dll"
} > "$w/native-inputs.txt"
