#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Same real display, client, input and pixels in both guests. Only the launcher uses BusyBox.
set -eu
bb=/bin/busybox
$bb mount -t devtmpfs devtmpfs /dev
exec </dev/hvc0 >/dev/hvc0 2>&1
finish() { rc=$?; echo "X11-SUITE-EXIT=$rc"; $bb poweroff -f; }; trap finish EXIT
$bb mount -t proc proc /proc; $bb mount -t sysfs sysfs /sys
disk=/dev/vda; upper=/dev/vdb; if [ ! -b "$disk" ]; then disk=/dev/wda;upper=/dev/wdb;fi
$bb mount -t squashfs -o ro "$disk" /lower; $bb mount -t ext4 "$upper" /persist
$bb mount -t overlay -o lowerdir=/lower,upperdir=/persist/upper,workdir=/persist/work overlay /newroot
for n in dev proc sys;do $bb mount -o bind /$n /newroot/$n;done
$bb mount -t tmpfs -o size=12m,nodev,nosuid tmpfs /newroot/run
$bb cp /display-guest.py /display-check.py /newroot/run/
$bb chroot /newroot /usr/bin/python3 -I -B -u /run/display-check.py
