#!/usr/bin/env bash
# Build the two compiler fixtures and use the G0.1 native reference CPU (not a new kernel build).
set -euo pipefail
r=$(cd "$(dirname "$0")/.." && pwd); out=$(realpath "$1"); mkdir -p "$out"
w=${G01_WORK:-"$HOME/.local/share/chrix/g0.1-a406e9d"}; src=${UNKERNEL_SRC:-"$w/src"}; z=${ZIG:-"$w/rootfs/opt/g01/zig-x86_64-linux-0.16.0/zig"}
pin=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["upstream"]["commit"])' "$r/docs/evidence/baseline.json")
test "$(git -C "$src" rev-parse HEAD)" = "$pin"; git -C "$src" diff --quiet HEAD -- src include build.zig
test "$("$z" version)" = 0.16.0
e="$r/probes/g0/entry"; flags=(-O2 -g0 -ffreestanding -fomit-frame-pointer -mno-red-zone -fno-ident -fstack-protector-strong)
# Leaf uses no memory buffer or stack local; the two compilers must emit identical text.
"$z" cc -target x86_64-linux-gnu "${flags[@]}" -c "$e/leaf.c" -o "$out/leaf.elf.o"
"$z" cc -target x86_64-windows-msvc "${flags[@]}" -c "$e/leaf.c" -o "$out/leaf.obj"
"$z" cc -target x86_64-linux-gnu "${flags[@]}" -c "$e/rejected.c" -o "$out/rejected.elf.o"
"$z" cc -target x86_64-windows-msvc -O2 -g -ffreestanding -funwind-tables -c "$e/bridge.c" -o "$out/bridge.obj"
lib="$src/zig-out/lib/native/libkwemu.a"; test -s "$lib"
# G0.1 produced a non-PIC static archive. Link a conventional non-PIE test executable, not a DSO.
cc -std=gnu11 -O2 -no-pie -Wall -Wextra -Werror -DG0_SOURCE=\""$pin"\" -I"$src/include" "$r/probes/g0/trace/trace.c" "$lib" -o "$out/trace-cpu"
python3 "$r/probes/g0/trace/check.py" "$out/trace-cpu" "$out" "$pin"
