#!/usr/bin/env bash
set -euo pipefail
r=$(cd "$(dirname "$0")/.." && pwd);b=${G01_WORK:-"$HOME/.local/share/chrix/g0.1-a406e9d"};case ${CHRIX_ISA:-arm64} in arm64) stage=g3;sub=worker;; amd64) stage=g5;sub=x64;; *) exit 2;; esac
w="$b/work/$stage";out=${1:-"$r/.work/product/$sub"};mkdir -p "$w/g1" "$w/g2" "$w/g3" "$out"
cp "$r/native/g1/kernel/"{Makefile,platform.c,host.h,prepare.py,pe.py} "$w/g1/";cp "$r/native/g2/bridge/"{adapter.c,pack.py} "$w/g2/";cp "$r/native/g3/"{build-linux.sh,mmio.c,mmio-access.h,relocations.py} "$w/g3/"
if [[ $stage == g5 ]];then cp "$r/native/x64/"{abi.py,signal.inc} "$w/g3/";fi
sudo -n unshare --mount --propagation private bash -c '
set -eu;b=$1;r=$b/rootfs;mount --rbind /dev "$r/dev";mount -t proc proc "$r/proc";mount --bind "$b/src" "$r/src";mount --bind "$b/work" "$r/work";cd /
exec chroot --userspec="$2:$3" "$r" /usr/bin/env -i HOME=/work/home LC_ALL=C STAGE="$4" PATH=/usr/lib/llvm-22/bin:/usr/sbin:/usr/bin:/sbin:/bin bash "/work/$4/g3/build-linux.sh"' bash "$b" "$(id -u)" "$(id -g)" "$stage" >"$w/build.log" 2>&1 || { tail -60 "$w/build.log";exit 1; }
cp "$w/chrix-kernel.dll" "$w/build-inputs.txt" "$out/";cp "$w/kout/.config" "$out/kernel.config";tail -4 "$w/build.log"
