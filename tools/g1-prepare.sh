#!/usr/bin/env bash
# G1 build-side only. Use the G0.1 isolated WSL builder; no software is installed on the Windows worker.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd); b=${G01_WORK:-"$HOME/.local/share/chrix/g0.1-a406e9d"}; w="$b/work/g1"; out="$root/.work/g1"; src="$root/native/g1"
r="$b/rootfs"; test -d "$r/src" && test -f "$b/src/zig-out/lib/native/libkwemu.a"
mkdir -p "$w/recipe/kernel" "$out/worker" "$out/images"; cp "$src/kernel/"* "$w/recipe/kernel/"
# The host mounts exist only inside the short-lived namespace. Compile as the caller, with a private HOME.
sudo -n unshare --mount --propagation private bash -c '
    set -eu; r=$1; b=$2; mount --rbind /dev "$r/dev"; mount -t proc proc "$r/proc"; mount --bind "$b/src" "$r/src"; mount --bind "$b/work" "$r/work"
    exec chroot --userspec="$3:$4" "$r" /usr/bin/env -i HOME=/work/home USER=builder LC_ALL=C JOBS=12 PATH=/opt/g01/node-v26.14.0-linux-x64/bin:/opt/g01/zig-x86_64-linux-0.16.0:/usr/lib/llvm-22/bin:/usr/sbin:/usr/bin:/sbin:/bin bash /work/g1/recipe/kernel/build.sh
' bash "$r" "$b" "$(id -u)" "$(id -g)"
cp "$w/chrix-kernel.dll" "$w/native-inputs.txt" "$w/kout/.config" "$out/worker/"
z="$r/opt/g01/zig-x86_64-linux-0.16.0/zig"; "$z" cc -target aarch64-linux-musl -mcpu=generic -static -O2 -s -Wall -Wextra -Werror "$src/guest/init.c" -o "$w/g1-init"
python3 "$src/guest/cpio.py" "$out/g1.cpio" "$w/g1-init" "$b/src/vendor/build/initramfs/base-root/bin/busybox"
cp "$b/src/vendor/build/initramfs/base.cpio" "$out/base.cpio"
if [[ ${1:-} == --ubuntu ]]; then
    input="$w/dist-input"; mkdir -p "$input"; url=https://cloud-images.ubuntu.com/minimal/releases/resolute/release-20261124
    for f in SHA256SUMS SHA256SUMS.gpg ubuntu-26.04-minimal-cloudimg-arm64-root.tar.xz; do
        if [[ ! -e "$input/$f" ]]; then curl -fsSL --retry 2 "$url/$f" -o "$input/$f.part"; mv -T "$input/$f.part" "$input/$f"; fi
    done
    img=$(mktemp -d "$w/image-build-XXXXXX"); bash "$src/guest/ubuntu-image.sh" "$input" "$img/product"
    cp "$img/product/"{ubuntu.squashfs,blank-overlay.ext4,SHA256SUMS,signature.txt} "$out/images/"
fi
