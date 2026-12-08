#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Linux builder only: read-only upstream source/toolchain in a private, networkless
# mount namespace; the build writes only to an explicitly NEW Linux filesystem slot.
set -euo pipefail
[[ $# == 3 ]] || { echo 'usage: chrix-web-linux-smp.sh PINNED_SRC TOOLCHAIN_ROOTFS NEW_LINUX_BUILD_DIR' >&2;exit 2; }
s=$(realpath "$1");root=$(realpath "$2");out=$(realpath -m "$3");[[ $(id -u) != 0 && "$out" != /mnt/* && ! -e "$out" && -d "$root/src" && -d "$root/work" && -x "$root/usr/lib/llvm-22/bin/clang" ]]
test "$(git -C "$s" rev-parse HEAD)" = a406e9d3a6c491bafad70b48596d3ee6f66aee0e;test "$(git -C "$s/vendor/src/linux-wasm-kernel" rev-parse HEAD^{tree})" = d358427bea2270855259bd68ee02fd40c11fd702
repo=$(cd "$(dirname "$0")/.." && pwd);tmp=$(mktemp -d);trap 'rm -rf -- "$tmp"' EXIT;mkdir -p "$tmp/emu" "$out/objects" "$out/mount";jobs=${JOBS:-6};[[ $jobs =~ ^[1-9][0-9]?$ ]]
z=${ZIG:-zig};test "$("$z" version)" = 0.16.0;git -C "$s" archive HEAD src/a64 src/cpu |tar -xf - -C "$tmp" --strip-components=1
cp "$repo/native/web/cpu.zig" "$repo/native/web/dispatch.zig" "$tmp/";cp "$repo/native/web/kwemu.zig" "$tmp/emu/kwemu.zig";cp "$repo/native/web/tier.zig" "$tmp/a64/tier.zig";printf '// No build-time oracle.\n' >"$tmp/a64/machine.zig"
"$z" build-obj "$tmp/cpu.zig" -target wasm64-freestanding -mcpu=mvp+atomics+bulk_memory -O ReleaseSmall -fcompiler-rt -femit-bin="$out/objects/chrix-cpu.o"
sudo -n unshare --mount --net --propagation private bash -euc '
 t=$1/mount;mount --bind "$2" "$t";mount -o remount,bind,ro "$t";mount --bind "$3" "$t/src";mount -o remount,bind,ro "$t/src";mount --bind "$1/objects" "$t/work";mount --rbind /dev "$t/dev";mount -t proc proc "$t/proc";mount -t tmpfs -o mode=1777 tmpfs "$t/tmp";
 exec nice -n 8 chroot --userspec="$4:$5" "$t" /usr/bin/env -i HOME=/work PATH=/usr/lib/llvm-22/bin:/src/vendor/toolchain/host-bin:/usr/bin:/bin LC_ALL=C KBUILD_BUILD_USER=chrix KBUILD_BUILD_HOST=chrix KBUILD_BUILD_TIMESTAMP="Tue Dec 1 05:18:16 UTC 2026" KBUILD_BUILD_VERSION=1 bash -euc '\''llvm-ar rcs /work/libchrix-cpu.a /work/chrix-cpu.o;m=(make -C /src/vendor/src/linux-wasm-kernel O=/work ARCH=wasm LLVM=/src/kernel/tools/fake-llvm/ REAL_LLVM=/src/vendor/toolchain/bin/ CROSS_COMPILE=wasm64-unknown-unknown- HOSTCC=gcc KWEMU=/work/libchrix-cpu.a);"${m[@]}" kw_defconfig kw_smp.config;grep -qx CONFIG_SMP=y /work/.config;"${m[@]}" -j"$1" vmlinux'\'' bash "$6"
' bash "$out" "$root" "$s" "$(id -u)" "$(id -g)" "$jobs" >"$out/build.log" 2>&1 || { tail -50 "$out/build.log";exit 1; }
printf 'Pinned SMP Kbuild objects: %s/objects\n' "$out"
