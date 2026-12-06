"""Extend the frozen G1 cpio; use Linux virtio disk names in the Ubuntu bootstrap only."""
from pathlib import Path
import sys
def append(base,items):
    data=bytearray(); entries=[*items,('TRAILER!!!',0,b'')]
    for ino,(name,mode,payload) in enumerate(entries,1):
        n=name.encode()+b'\0';fields=(ino,mode,0,0,1,0,len(payload),0,0,0,0,len(n),0)
        data+=b'070701'+b''.join(f'{v:08x}'.encode() for v in fields)+n;data+=bytes(-len(data)%4)+payload;data+=bytes(-len(data)%4)
    data+=bytes(-len(data)%512);return base+data
if __name__=='__main__':
    root=Path(__file__).resolve().parents[1];probe,agent,net,out=map(Path,sys.argv[1:]);init=(root/'native/g1/guest/ubuntu-init').read_bytes().replace(b'/dev/wda',b'/dev/vda').replace(b'/dev/wdb',b'/dev/vdb')
    setup=b'''$BB mkdir -p /newroot/usr/local/lib/chrix /newroot/etc/systemd/system/multi-user.target.wants
$BB cp /chrix-agent /newroot/usr/local/lib/chrix/agent
$BB cp /chrix-agent.service /newroot/etc/systemd/system/chrix-agent.service
$BB ln -snf ../chrix-agent.service /newroot/etc/systemd/system/multi-user.target.wants/chrix-agent.service
$BB cp /chrix-tty.service /newroot/etc/systemd/system/chrix-tty.service
$BB ln -snf ../chrix-tty.service /newroot/etc/systemd/system/multi-user.target.wants/chrix-tty.service
# This boot's grants only; never persist a 9p entry in fstab.
for arg in $($BB cat /proc/cmdline); do
    case "$arg" in
      chrix.share=*) spec=${arg#chrix.share=}; mode=${spec%%:*}; drive=${spec#*:};
        case "$mode:$drive" in ro:[a-z]|rw:[a-z]|ro:host|rw:host) ;; *) exit 2;; esac
        $BB mkdir -p /newroot/mnt/"$drive"
        $BB mount -t 9p -o "$mode,trans=virtio,version=9p2000.L,cache=none,nosuid,nodev,noexec" host /newroot/mnt/"$drive";;
      chrix.net=ipv4)
        $BB ip link set eth0 up; $BB ip addr add 192.168.127.2/24 dev eth0
        $BB ip route add default via 192.168.127.1 dev eth0
        ;; esac
done
# Preserve user-managed regular resolver files; never follow a distro symlink when writing.
dns=/newroot/etc/resolv.conf
if [ -L "$dns" ] || [ ! -e "$dns" ] || $BB grep -qx '# Chrix resolver' "$dns"; then
    $BB rm -f "$dns"; echo '# Chrix resolver' > "$dns"
    case " $($BB cat /proc/cmdline) " in *' chrix.net=ipv4 '*) echo 'nameserver 192.168.127.1' >> "$dns";; esac
fi
''';init=init.replace(b'for fs in dev proc sys;',setup+b'for fs in dev proc sys;')
    service=b'[Unit]\nDescription=Local Chrix vsock guest agent\nAfter=local-fs.target\n[Service]\nExecStart=/usr/local/lib/chrix/agent\nRestart=on-failure\nTimeoutStopSec=5s\n[Install]\nWantedBy=multi-user.target\n'
    tty=b'[Unit]\nDescription=Chrix local owner console\nAfter=local-fs.target\nConditionKernelCommandLine=chrix.tty=1\nConflicts=serial-getty@hvc0.service\n[Service]\nExecStart=-/bin/bash -l\nEnvironment=TERM=xterm-256color\nStandardInput=tty-force\nStandardOutput=tty\nStandardError=tty\nTTYPath=/dev/hvc0\nTTYReset=yes\nSendSIGHUP=yes\nTimeoutStopSec=3s\nRestart=on-failure\nRestartSec=2\n[Install]\nWantedBy=multi-user.target\n'
    out.write_bytes(append((root/'.work/g1/g1.cpio').read_bytes(),[('init',0o100755,init),('device-probe',0o100755,probe.read_bytes()),('net-probe',0o100755,net.read_bytes()),('chrix-agent',0o100755,agent.read_bytes()),('chrix-agent.service',0o100644,service),('chrix-tty.service',0o100644,tty)]))
