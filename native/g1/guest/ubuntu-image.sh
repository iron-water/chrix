#!/usr/bin/env bash
# Private offline test image from Canonical's signed Ubuntu minimal cloud root.
# No packages/scripts from the target are executed on the build machine.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
name=ubuntu-26.04-minimal-cloudimg-arm64-root.tar.xz
sum=3fba6d99ba51726b3b52853ecf634eb8f9a4f8fe0221a9910d360ec046d8f458
if [[ ${1:-} != inside ]]; then
    input=$(realpath "$1"); out=$(realpath -m "$2"); [[ ! -e "$out" ]] || { echo 'need a new image directory' >&2; exit 1; }
    mkdir -p "$out"; cd "$input"
    gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg --status-fd 1 SHA256SUMS.gpg SHA256SUMS >"$out/signature.txt"
    grep -Fqx "$sum *$name" SHA256SUMS; printf '%s  %s\n' "$sum" "$name" | sha256sum -c
    mkdir "$out/root"; fakeroot bash "$0" inside "$input/$name" "$out"
    truncate -s 128M "$out/blank-overlay.ext4"; /usr/sbin/mke2fs -q -t ext4 -L chrix-g1-rw -U 851e8f9b-24ce-4ed6-a050-5a1c0b3b77ca -E lazy_itable_init=0,nodiscard "$out/blank-overlay.ext4"
    (cd "$out" && sha256sum ubuntu.squashfs blank-overlay.ext4 >SHA256SUMS);exit
fi
archive=$2;out=$3; root="$out/root"; tar --numeric-owner -xJpf "$archive" -C "$root"
cd "$root"; mkdir -p etc/cloud etc/systemd/system usr/local/lib/chrix
install -m755 "$here/ubuntu-accept" usr/local/lib/chrix/accept
install -m644 "$here/accept.service" etc/systemd/system/chrix-g1-accept.service
install -m644 "$here/accept.target" etc/systemd/system/chrix-g1-accept.target
# This offline headless machine has no cloud metadata, external NIC, cloud boot disk or serial getty.
touch etc/cloud/cloud-init.disabled; printf '# G1 mounts its overlay root in initramfs.\n' >etc/fstab
for unit in systemd-networkd-wait-online.service serial-getty@hvc0.service; do ln -sfn /dev/null "etc/systemd/system/$unit"; done
test -x usr/lib/systemd/systemd && test -x usr/bin/systemctl
mksquashfs . "$out/ubuntu.squashfs" -noappend -comp gzip -b 131072 -processors 4 -no-progress -mkfs-time 0
