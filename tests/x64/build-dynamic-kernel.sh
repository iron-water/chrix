#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Incremental amd64 build on the local G5 cache. No writes to its source, build tree or rootfs:
# mount the original /work as a lower layer in a private namespace, and run Kbuild unprivileged.
set -euo pipefail
r=$(cd "$(dirname "$0")/../.." && pwd)
b=$(realpath "${G01_WORK:-$HOME/.local/share/chrix/g0.1-a406e9d}")
out=$(realpath -m "${1:?new output directory under this worktree .work/}")
[[ $out == "$r/.work/"* && ! -e $out ]]; mkdir -p "$out"
grep -Fqx 'afa2d5f85e675aee93aa3b4e9f6043375557b13a28aff14c2e4f57ccbc5660b0  chrix-kernel.dll' "$b/work/g5/build-inputs.txt"
(cd "$b/work/g5"; sha256sum -c --quiet <<'PINS'
afa2d5f85e675aee93aa3b4e9f6043375557b13a28aff14c2e4f57ccbc5660b0  chrix-kernel.dll
4d8189864f80b6d5fd5307735e8f55ff4b97aa4158d01ab9723ef2ad089c6931  g3-linked.elf
19cfe1fdc962bff2a1913f1841f3dfdbeab06cf39449e39d6cc9acbd850afdc1  adapter.o
PINS
)
scratch=$(mktemp -d "$HOME/.cache/chrix-amd64-build.XXXXXXXX"); mkdir "$scratch"/{root,upper,ovwork};printf '%s\n' "$scratch" >"$out/scratch-path.txt"
sudo -n unshare --mount --propagation private bash -eu -c '
 b=$1; r=$2; s=$3; uid=$4; gid=$5; root=$s/root
 mount --bind "$b/rootfs" "$root"; mount -o remount,bind,ro "$root"
 mount --bind "$b/src" "$root/src"; mount -o remount,bind,ro "$root/src"
 mount -t overlay overlay -o "lowerdir=$b/work,upperdir=$s/upper,workdir=$s/ovwork" "$root/work"
 mount --rbind /dev "$root/dev"; mount -t proc proc "$root/proc"
 # Reuse only the matching, already-prepared G5 kernel and object/config baseline.
 for f in g1/kernel/{Makefile,platform.c,host.h,prepare.py,pe.py} g2/bridge/{adapter.c,pack.py} g3/{build-linux.sh,mmio.c,mmio-access.h,relocations.py} x64/{abi.py,signal.inc}; do
   dst=${f%%/*}; [[ $dst != x64 ]] || dst=g3; to=$root/work/g5/$dst/${f##*/}
   if [[ $f == x64/* ]]; then install -o "$uid" -g "$gid" -m 644 "$r/native/$f" "$to"; else cmp "$r/native/$f" "$to"; fi
 done
 install -o "$uid" -g "$gid" -m 644 "$r/tests/x64/relink-dynamic-kernel.py" "$root/work/g5/relink.py"
 exec chroot --userspec="$uid:$gid" "$root" /usr/bin/env -i HOME=/work/home LC_ALL=C STAGE=g5 JOBS=2 PATH=/usr/lib/llvm-22/bin:/usr/sbin:/usr/bin:/sbin:/bin python3 /work/g5/relink.py
' bash "$b" "$r" "$scratch" "$(id -u)" "$(id -g)" >"$out/build.log" 2>&1 || { tail -50 "$out/build.log" >&2; exit 1; }
cp "$scratch/upper/g5/"{chrix-kernel.dll,build-inputs.txt} "$out/"; cp "$b/work/g5/kout/.config" "$out/kernel.config"
(cd "$out"; sha256sum chrix-kernel.dll kernel.config)
