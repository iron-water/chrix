#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Same bootstrap on Chrix and unkernel. BusyBox only mounts the verified Ubuntu root;
# every tested tool and its libraries come from that root, not from this initramfs.
set -eu
bb=/bin/busybox
$bb mount -t devtmpfs devtmpfs /dev
exec </dev/hvc0 >/dev/hvc0 2>&1
finish() { rc=$?; echo "APP-SUITE-EXIT=$rc"; $bb poweroff -f; }
trap finish EXIT
$bb mount -t proc proc /proc
$bb mount -t sysfs sysfs /sys
$bb mkdir -p /app-lower /app-tmp /app-root
disk=/dev/vda; [ -b "$disk" ] || disk=/dev/wda
$bb mount -t squashfs -o ro "$disk" /app-lower
$bb mount -t tmpfs -o size=96m,nodev,nosuid tmpfs /app-tmp
$bb mkdir -p /app-tmp/work /app-tmp/upper
$bb mount -t overlay -o lowerdir=/app-lower,upperdir=/app-tmp/upper,workdir=/app-tmp/work overlay /app-root
for name in dev proc sys; do $bb mount -o bind /$name /app-root/$name; done
$bb ip link set lo up
$bb cp /app-workflows.py /app-root/tmp/app-workflows.py
$bb chroot /app-root /usr/bin/python3 -I -B -u /tmp/app-workflows.py all
