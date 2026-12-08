#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0-or-later
set -eu
BB=/bin/busybox
$BB mount -t devtmpfs -o mode=0755 devtmpfs /dev
exec </dev/hvc0 >/dev/hvc0 2>&1
$BB mount -t proc proc /proc
$BB mount -t sysfs sysfs /sys
$BB mkdir -p /web-lower /web-disk /web-root
$BB mount -t erofs -o ro /dev/wda /web-lower
$BB mount -t ext4 /dev/wdb /web-disk
$BB mkdir -p /web-disk/upper /web-disk/work
$BB mount -t overlay -o lowerdir=/web-lower,upperdir=/web-disk/upper,workdir=/web-disk/work overlay /web-root
$BB mkdir -p /web-root/usr/local/lib/chrix /web-root/run /web-root/root
$BB cp /web-terminal /web-root/usr/local/lib/chrix/web-terminal
$BB cp /chrix-web-agent /web-root/usr/local/lib/chrix/web-agent
$BB cp /bin/busybox /web-root/usr/local/lib/chrix/busybox
$BB cp /chrix-guest-http /web-root/usr/local/lib/chrix/loopback-http
$BB ip link set lo up
if [ -x /chrix-parallel-check ];then $BB cp /chrix-parallel-check /web-root/usr/local/lib/chrix/parallel-check;fi
for d in dev proc sys;do $BB mount --move /$d /web-root/$d;done
$BB mount -t tmpfs -o mode=755,nosuid,nodev,size=16m tmpfs /web-root/run
case " $($BB cat /web-root/proc/cmdline) " in *' chrix.net=local '*)
    $BB ip link set lo up; $BB ip link set eth0 up; $BB ip addr add 10.0.2.15/24 dev eth0; $BB ip route add default via 10.0.2.2 dev eth0
    if [ -L /web-root/etc/resolv.conf ];then $BB rm /web-root/etc/resolv.conf;fi
    printf 'nameserver 10.0.2.3\n' > /web-root/etc/resolv.conf;; esac
exec $BB switch_root /web-root /usr/local/lib/chrix/web-terminal
