#!/usr/bin/env bash
# G0.1: build the pinned UP baseline in a dedicated Linux checkout; no release assets.
set -euo pipefail
if [[ $# != 2 ]]; then echo 'usage: bash tools/g01-build.sh UNKERNEL_CHECKOUT NEW_EVIDENCE_DIR' >&2; exit 2; fi
here=$(cd "$(dirname "$0")" && pwd)
lock="$here/../docs/evidence/baseline.json"
src=$(realpath "$1")
out=$(realpath -m "$2")
mkdir "$out"                      # never overwrite evidence of an earlier attempt
mkdir "$out/logs" "$out/artifacts"
cd "$src"
read -r pin linux abi < <(python3 -c 'import json,sys; u=json.load(open(sys.argv[1]))["upstream"]; print(u["commit"],u["linuxBase"],u["kwAbi"])' "$lock")
test "$(git rev-parse HEAD)" = "$pin"
git diff --quiet HEAD --
grep -Fxq "LINUX_BASE=$linux" kernel/build.sh
grep -Fxq "#define KW_ABI_VERSION $abi" include/kw_emu.h

# Run with the upstream defaults for locations, and from a clean build tree on first use.
unset KW_BUILD KSRC KOUT KOUT_SMP KW_BASE_OUT KW_DISTRO_OUT KWEMU KWEMU_SMP WASM_OPT
export KW_SMP=0 KW_RELEASE=1 KWEMU_JIT=1 LC_ALL=C
export JOBS="${JOBS:-$(nproc)}"
step() {
    local name=$1 rc=0; shift
    printf '%s\t' "$name" >>"$out/commands.tsv"; printf '%q ' "$@" >>"$out/commands.tsv"; printf '\n' >>"$out/commands.tsv"
    printf '== %s\n' "$name"
    "$@" >"$out/logs/$name.log" 2>&1 || rc=$?
    printf '%s\t%d\n' "$name" "$rc" >>"$out/exits.tsv"
    if (( rc != 0 )); then tail -40 "$out/logs/$name.log" >&2; return "$rc"; fi
}
{
    printf 'unkernel=%s\nlinux_base=%s\nkwemu_abi=%s\nKW_SMP=%s\nKW_RELEASE=%s\nKWEMU_JIT=%s\nJOBS=%s\n' "$pin" "$linux" "$abi" "$KW_SMP" "$KW_RELEASE" "$KWEMU_JIT" "$JOBS"
    uname -smr; cat /etc/os-release; git --version; node --version; zig version
    clang --version; ld.lld --version; cmake --version; ninja --version; make --version; python3 --version
} >"$out/environment.txt"
step preflight ./setup.sh --check
step toolchain kernel/build.sh toolchain
step kernel kernel/build.sh kernel
step datadisk kernel/build.sh datadisk
step base kernel/build.sh base

k=vendor/build/bundle/unkernel.wasm
i=vendor/build/initramfs/base-test.cpio
config=vendor/build/kernel/.config
test -s "$k" && test -s "$i" && test -s "$config" && test -s vendor/build/disk/kwdata.kwsparse.gz
if grep -q '^CONFIG_SMP=y$' "$config"; then echo 'not a UP kernel' >&2; exit 1; fi
ksrc=vendor/src/linux-wasm-kernel
git -C "$ksrc" merge-base --is-ancestor "$linux" HEAD
test "$(git -C "$ksrc" rev-list --count "$linux..HEAD")" -eq "$(wc -l <kernel/patches/linux/series)"
cmp include/kw_emu.h "$ksrc/arch/wasm/include/asm/kw_emu.h"
{
    printf 'linux_patched=%s\n' "$(git -C "$ksrc" rev-parse HEAD)"
    printf 'linux_tree=%s\n' "$(git -C "$ksrc" rev-parse 'HEAD^{tree}')"
    git -C vendor/src/llvm22 log -1 --format='llvm_patched=%H%nllvm_tree=%T'
    vendor/toolchain/bin/wasm-ld --version
    vendor/toolchain/binaryen/bin/wasm-opt --version
} >>"$out/environment.txt"
cp "$k" "$i" "$out/artifacts/"
cp "$config" "$out/kernel.config"
(cd "$out/artifacts" && sha256sum unkernel.wasm base-test.cpio) >"$out/SHA256SUMS"
for t in kwtest abitest; do
    step "$t" node js/cli.ts --cpus 1 --timeout 600 --kernel "$out/artifacts/unkernel.wasm" --initrd "$out/artifacts/base-test.cpio" --append "console=hvc0 rdinit=/usr/bin/$t" </dev/null
    if ! grep -Fq "$t: 0 failure(s)" "$out/logs/$t.log"; then echo "$t: missing zero-failure line" >&2; exit 1; fi
    grep -F "$t: 0 failure(s)" "$out/logs/$t.log"
done
(cd "$out/artifacts" && sha256sum -c ../SHA256SUMS)
printf 'PASS G0.1\n'
