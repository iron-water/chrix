#!/usr/bin/env bash
set -euo pipefail
r=$(cd "$(dirname "$0")/.." && pwd); b=${G01_WORK:-"$HOME/.local/share/chrix/g0.1-a406e9d"}; out="$r/.work/g2/oracles"; w="$b/work/g2/oracle"; mkdir -p "$out" "$w";cd "$w"
q=${QEMU_AARCH64:-"$w/usr/bin/qemu-aarch64"}
if [[ ! -x "$q" ]]; then
    apt-get download qemu-user=1:10.2.1+ds-1ubuntu3
    p=$(find . -maxdepth 1 -name 'qemu-user_*.deb' -print -quit); echo "e6bdaac070232a44b8657cad84ac0853d84b7167b55af82370af040291f55bd8  $p" | sha256sum -c
    dpkg-deb --fsys-tarfile "$p" | tar -xf - ./usr/bin/qemu-aarch64
fi
if [[ ! ${QEMU_AARCH64:-} ]];then echo "ba827c706051f3b0b71cda531c4e9e019d866f6c6be006ca77316ef4df531280  $q" | sha256sum -c;fi
{ "$q" --version | head -1;printf 'binary_sha256=';sha256sum "$q" | cut -d' ' -f1; } > "$out/qemu-version.txt"
src="$b/src"; test "$(git -C "$src" rev-parse HEAD)" = a406e9d3a6c491bafad70b48596d3ee6f66aee0e
sum=$(awk '/lib\/native\/libkwemu.a$/ {print $1}' "$r/docs/evidence/g1/native-inputs.txt");echo "$sum  $src/zig-out/lib/native/libkwemu.a" | sha256sum -c
cc -O2 -std=gnu11 -no-pie -I"$src/include" "$r/native/g2/test/oracle.c" "$src/zig-out/lib/native/libkwemu.a" -o "$w/corpus"
"$w/corpus" > "$out/corpus.bin";cd "$src/zig-out/guest/a64"
for n in inttest cryptotest simdmovetest simdtest lsetest fptest simdfptest atomictest; do
    "$q" "./$n.elf" > "$out/$n.qemu"; "$src/zig-out/bin/kwemu-harness" --ref --mem 32 "./$n.elf" > "$out/$n.ref";cmp "$out/$n.qemu" "$out/$n.ref";done
python3 "$r/native/g2/test/diff-images.py" "$PWD" "$out/diff.cpio" "$r/.work/g1/g1.cpio"; echo 'PASS QEMU/kwemu fixture fingerprints'
