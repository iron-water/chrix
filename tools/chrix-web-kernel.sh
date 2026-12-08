#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Reuse pinned Linux objects and ARM64 instruction semantics, never the reference
# CPU archive. kw_run, MMU, CPU state and retirement counters come from Chrix.
set -euo pipefail
[[ $# == 2 ]] || { echo 'usage: chrix-web-kernel.sh PINNED_SRC_WITH_BUILT_UP_LINUX NEW_OUTPUT_DIR' >&2;exit 2; }
r=$(cd "$(dirname "$0")/.." && pwd);s=$(realpath "$1");out=$(realpath -m "$2");[[ ! -e "$out" ]]
test "$(git -C "$s" rev-parse HEAD)" = a406e9d3a6c491bafad70b48596d3ee6f66aee0e
test "$(git -C "$s/vendor/src/linux-wasm-kernel" rev-parse HEAD^{tree})" = d358427bea2270855259bd68ee02fd40c11fd702
z=${ZIG:-zig};test "$("$z" version)" = 0.16.0;k=${CHRIX_WEB_LINUX_OBJECTS:-"$s/vendor/build/kernel"};test -s "$k/vmlinux.a";k=$(realpath "$k");cpu=mvp;link=();kind=up
if grep -qx 'CONFIG_SMP=y' "$k/.config";then cpu='mvp+atomics+bulk_memory';kind=smp;link=(--shared-memory --export=kw_secondary_entry --export=kw_secondary_resume --export=__wasm_init_memory_flag);else grep -qx '# CONFIG_SMP is not set' "$k/.config";fi
mkdir -p "$out";w=$(mktemp -d);mkdir -p "$w/emu";trap 'r=$?;if ((r==0));then rm -rf -- "$w";else echo "Retained private build $w" >&2;fi' EXIT
git -C "$s" archive HEAD src/a64 src/cpu |tar -xf - -C "$w" --strip-components=1
cp "$r/native/web/cpu.zig" "$r/native/web/dispatch.zig" "$w/";cp "$r/native/web/kwemu.zig" "$w/emu/kwemu.zig";cp "$r/native/web/tier.zig" "$w/a64/tier.zig";printf '// Build-time test helpers are not linked.\n' >"$w/a64/machine.zig"
"$z" build-obj "$w/cpu.zig" -target wasm64-freestanding -mcpu="$cpu" -O ReleaseFast -fcompiler-rt -femit-bin="$w/cpu.o"
ld="$s/vendor/build/lld22/bin/wasm-ld";opt="$s/vendor/toolchain/binaryen/bin/wasm-opt";test -x "$ld";test -x "$opt"
symbols=();for sym in _start ret_from_fork kw_resume wasm_host_irqs linux_banner _end kw_prof kw_abi_version chrix_web_abi chrix_web_retired chrix_web_smp;do symbols+=("--export=$sym");done
(cd "$k"; "$ld" -mwasm64 --export-table "${symbols[@]}" "${link[@]}" --no-entry --import-memory --max-memory=17179869184 --import-undefined --no-merge-data-segments --no-gc-sections --script=arch/wasm/kernel/vmlinux.lds --strip-debug -o "$w/browser64.wasm" --whole-archive vmlinux.a .vmlinux.export.o init/version-timestamp.o --no-whole-archive "$w/cpu.o")
"$opt" "$w/browser64.wasm" --memory64-lowering --table64-lowering -O2 -o "$out/chrix-web.wasm"
{ echo 'upstreamSource=a406e9d3a6c491bafad70b48596d3ee6f66aee0e';echo "execution=chrix-web-$kind-interpreter";echo 'cpuOptimization=ReleaseFast';sha256sum "$r/native/web/"*.zig "$k/.config" "$k/vmlinux.a" "$w/cpu.o" "$out/chrix-web.wasm"; } >"$out/build-inputs.txt"
sha256sum "$out/chrix-web.wasm"
