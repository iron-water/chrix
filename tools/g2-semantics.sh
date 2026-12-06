#!/usr/bin/env bash
# Lower only the fixed ISA semantics to C# at build time. No Wasm module/VM in the product.
set -euo pipefail
r=$(cd "$(dirname "$0")/.." && pwd); g="$r/native/g2/gen"; b=${G01_WORK:-"$HOME/.local/share/chrix/g0.1-a406e9d"}; src=${UNKERNEL_SRC:-"$b/src"}; z=${ZIG:-"$b/rootfs/opt/g01/zig-x86_64-linux-0.16.0/zig"}
w="$b/work/g2/semantics"; out="$r/.work/g2/generated";mkdir -p "$w/a64" "$w/cpu" "$w/emu" "$out"
test "$(git -C "$src" rev-parse HEAD)" = a406e9d3a6c491bafad70b48596d3ee6f66aee0e;test "$("$z" version)" = 0.16.0
git -C "$src" archive HEAD src/a64 src/cpu | tar -xf - -C "$w" --strip-components=1
cp "$g/leaf.zig" "$w/";cp "$g/kwemu.zig" "$w/emu/kwemu.zig";cp "$g/tier.zig" "$w/a64/tier.zig"; printf '// Test-only helpers are not part of the instruction semantics.\n' > "$w/a64/machine.zig"
cd "$w"; "$z" build-exe leaf.zig -target wasm32-freestanding -mcpu=mvp -O ReleaseSmall -fno-entry --export=Semantic -fstrip -femit-bin="$w/semantic.ir"
python3 "$g/lower.py" "$w/semantic.ir" "$out/Semantics.g.cs"
canonical="$r/native/g2/generated/Semantics.g.cs"
if [[ ${1:-} == --refresh ]];then mkdir -p "$(dirname "$canonical")";cp "$out/Semantics.g.cs" "$canonical";fi
cmp "$out/Semantics.g.cs" "$canonical" && echo 'PASS reproducible C# source'
