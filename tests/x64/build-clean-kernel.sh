#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Clean G5 rebuild when the archived G5 object cache is absent. No downloads, no
# writes to the toolchain root, reference checkout, published runtime or other jobs.
# Run only outside a performance window. OUT must be a NEW worktree .work directory.
set -euo pipefail
[[ $# == 4 || $# == 5 ]] || { echo 'usage: build-clean-kernel.sh OUT TOOLCHAIN_ROOTFS PINNED_UNKERNEL_SRC G5_CONFIG [PREVIOUS_CLEAN_OUT]' >&2; exit 2; }
r=$(cd "$(dirname "$0")/../.." && pwd); out=$(realpath -m "$1"); rootfs=$(realpath -e "$2"); src=$(realpath -e "$3"); cfg=$(realpath -e "$4")
[[ $out == "$r/.work/"* && ! -e $out && $(id -u) != 0 && -x $rootfs/usr/lib/llvm-22/bin/clang ]]
[[ $(git -C "$src/vendor/src/linux-wasm-kernel" rev-parse HEAD^{tree}) == d358427bea2270855259bd68ee02fd40c11fd702 ]]
pin=77f2a17700780355a1d67ca93da4bcbe5415153fda542da834f60d75a2b4caa2
[[ $(sha256sum "$cfg" | cut -d' ' -f1) == "$pin" ]]
mkdir -p "$out"; s=$(mktemp -d "$HOME/.cache/chrix-01-g5.XXXXXXXX"); printf '%s\n' "$s" >"$out/scratch-path.txt"
lower=; mkdir "$s/root"
if [[ $# == 4 ]]; then
 w=$s/work/g5; mkdir -p "$s/work/home" "$s/work/g1/kout" "$w"/{g1,g2,g3}
 cp "$cfg" "$s/work/g1/kout/.config"
 cp "$r/native/g1/kernel/"{Makefile,platform.c,host.h,prepare.py,pe.py} "$w/g1/"
 cp "$r/native/g2/bridge/"{adapter.c,pack.py} "$w/g2/"
 cp "$r/native/g3/"{build-linux.sh,mmio.c,mmio-access.h,relocations.py} "$w/g3/"
else
 # Only reuse a *completed private clean build*, not another developer's active tree.
 prev=$(realpath -e "$5"); [[ $prev == "$r/.work/"* ]]; base=$(realpath -e "$(cat "$prev/scratch-path.txt")")
 [[ $base == "$HOME/.cache/chrix-01-g5."* && -O $base && -f $prev/build-inputs.txt ]]; lower=$base/work
 cmp "$lower/g5/kout/.config" "$cfg"; cmp "$prev/chrix-kernel.dll" "$lower/g5/chrix-kernel.dll"; cmp "$prev/build-inputs.txt" "$lower/g5/build-inputs.txt"
 for f in g1/kernel/{Makefile,platform.c,host.h,prepare.py,pe.py} g2/bridge/{adapter.c,pack.py} g3/{build-linux.sh,mmio.c,mmio-access.h,relocations.py};do cmp "$r/native/$f" "$lower/g5/${f%%/*}/${f##*/}";done
 w=$s/upper/g5; mkdir -p "$w/g3" "$s/ovwork";cp "$r/tests/x64/relink-dynamic-kernel.py" "$w/relink.py"
fi
cp "$r/native/x64/"{abi.py,signal.inc} "$w/g3/"
sudo -n unshare --mount --net --propagation private bash -eu -c '
 root=$1/root; mount --bind "$2" "$root"; mount -o remount,bind,ro "$root"
 mount --bind "$3" "$root/src"; mount -o remount,bind,ro "$root/src"
 if [[ -n $6 ]]; then mount -t overlay overlay -o "lowerdir=$6,upperdir=$1/upper,workdir=$1/ovwork" "$root/work"; cmd=(python3 /work/g5/relink.py);
 else mount --bind "$1/work" "$root/work"; cmd=(bash /work/g5/g3/build-linux.sh);fi
 mount --rbind /dev "$root/dev"; mount -t proc proc "$root/proc"; mount -t tmpfs -o mode=1777 tmpfs "$root/tmp"
 exec nice -n 10 chroot --userspec="$4:$5" "$root" /usr/bin/env -i HOME=/work/home LC_ALL=C STAGE=g5 JOBS=2 PATH=/usr/lib/llvm-22/bin:/usr/sbin:/usr/bin:/sbin:/bin "${cmd[@]}"
' bash "$s" "$rootfs" "$src" "$(id -u)" "$(id -g)" "$lower" >"$out/build.log" 2>&1 || { tail -35 "$out/build.log" >&2; exit 1; }
outcfg=$w/kout/.config; if [[ -n $lower && ! -f $outcfg ]];then outcfg=$lower/g5/kout/.config;fi
[[ $(sha256sum "$outcfg" | cut -d' ' -f1) == "$pin" ]]
cp "$w/chrix-kernel.dll" "$w/build-inputs.txt" "$out/";cp "$outcfg" "$out/kernel.config";cat "$out/build-inputs.txt"
