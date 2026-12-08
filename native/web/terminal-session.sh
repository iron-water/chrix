#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Only boot mechanics use the pinned initramfs helper; /bin/sh and user tools
# must come from the selected EROFS distribution (Debian need not ship poweroff).
export HOME=/root TERM=vt100 PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
BB=/usr/local/lib/chrix/busybox
cd /root || exit 125
$BB mkdir -p /dev/pts
$BB mount -t devpts devpts /dev/pts || exit 125
/usr/local/lib/chrix/web-agent &
echo 'CHRIX-WEB-READY'
# Start a fresh guest session and acquire hvc0 as its controlling TTY. An input
# byte 0x03 then signals the actual foreground job, not the OS/browser process.
$BB setsid /bin/sh -c 'exec </dev/hvc0 >/dev/hvc0 2>&1; exec /bin/sh -i'
$BB sync
exec $BB poweroff -f
