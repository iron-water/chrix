#!/usr/bin/env bash
set -euo pipefail
cd /work/g1/kout; w=/work/g2/link
link(){ ld.lld -z noexecstack --build-id=sha1 -T arch/wasm/kernel/vmlinux.lds -o "$1.unstripped" --whole-archive vmlinux.a .vmlinux.export.o init/version-timestamp.o --no-whole-archive --start-group "$2" --end-group
    llvm-objcopy --set-section-flags .modinfo=noload "$1.unstripped" "$1"; llvm-objcopy --remove-section=.modinfo -w --strip-unneeded-symbol='__mod_device_table__*' "$1"; }
link "$w/control-g1" /src/zig-out/lib/native/libkwemu.a
echo "534f0d17e40a6bd0818bd4111b3150236e15784659145c268b5c3597ad8a8eb9  $w/control-g1" | sha256sum -c
clang --target=x86_64-linux-gnu -mno-red-zone -fno-pie -mcmodel=small -O2 -ffreestanding -fno-builtin -I/src/include -c "$w/adapter.c" -o "$w/adapter.o"
link "$w/vmlinux" "$w/adapter.o"
python3 "$w/pe.py" "$w/vmlinux" "$w/chrix-kernel.dll";python3 "$w/pack.py" "$w/chrix-kernel.dll" "$w/vmlinux"
{ echo 'G1 Linux/device objects: reference relink byte-identical; CPU library replaced only by adapter.o';sha256sum "$w/control-g1" vmlinux.a "$w/adapter.o" "$w/vmlinux" "$w/chrix-kernel.dll"; } > "$w/link-inputs.txt"
