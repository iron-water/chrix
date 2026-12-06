#!/usr/bin/env bash
# Relink *identical* frozen G1 kernel and device objects; replace just the CPU library, statically.
set -euo pipefail
r=$(cd "$(dirname "$0")/.." && pwd); b=${G01_WORK:-"$HOME/.local/share/chrix/g0.1-a406e9d"}; w="$b/work/g2/link"; out=${1:-"$r/.work/g2/worker"};mkdir -p "$w" "$out"
cp "$r/native/g2/bridge/adapter.c" "$r/native/g2/bridge/pack.py" "$r/native/g2/bridge/relink.sh" "$r/native/g1/kernel/pe.py" "$w/"
# Use the isolated Linux toolchain; never write in the G1 source or object directories.
sudo -n unshare --mount --propagation private bash -c '
set -eu; b=$1;rt=$b/rootfs;mount --rbind /dev "$rt/dev";mount -t proc proc "$rt/proc";mount --bind "$b/src" "$rt/src";mount --bind "$b/work" "$rt/work";
exec chroot --userspec="$2:$3" "$rt" /usr/bin/env -i LC_ALL=C PATH=/usr/lib/llvm-22/bin:/usr/bin:/bin /bin/bash /work/g2/link/relink.sh' bash "$b" "$(id -u)" "$(id -g)"
cp "$w/chrix-kernel.dll" "$w/link-inputs.txt" "$out/"
