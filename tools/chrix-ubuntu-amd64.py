# SPDX-License-Identifier: GPL-2.0-or-later
"""Build a Chrix native amd64 environment from the full signed Ubuntu cloud root.
The builder never runs a target ELF or extracts rootfs links onto a host filesystem.
"""
import argparse,json,lzma,runpy,shutil,subprocess,tarfile,tempfile
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parents[1];common=runpy.run_path(str(ROOT/'tools/chrix-compat-kit.py'));append=runpy.run_path(str(ROOT/'tools/chrix-initramfs.py'))['append'];sha=common['sha'];need=common['need']
def build(a):
    out=a.out.resolve();need(not out.exists(),'new output directory required');out.mkdir(parents=True);cloud=a.cloud.resolve();img=cloud/common['CLOUD'];pin=common['CLOUD_SHA']
    subprocess.run(['gpgv','--keyring','/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg',cloud/'SHA256SUMS.gpg',cloud/'SHA256SUMS'],check=True);need(pin+' *'+img.name in (cloud/'SHA256SUMS').read_text().splitlines() and sha(img)==pin,'Ubuntu digest mismatch');need(subprocess.check_output([a.zig,'version'],text=True).strip()=='0.16.0','expected Zig 0.16.0');
    if a.node:need(sha(a.node)==common['NODE_SHA'],'expected pinned Node Linux x64 tar.xz')
    with tempfile.TemporaryDirectory(prefix='chrix-ubuntu64-') as tmp:
        work=Path(tmp);items=[(p,0o40755,b'') for p in ('dev','proc','sys','lower','data','newroot')];
        for n,source in [('init','native/x64/ubuntu-boot.c'),('agent','native/g3/guest/agent.c'),('supervise','native/g3/guest/distro-init.c'),('service','native/g3/guest/service.c')]:
            exe=work/n;subprocess.run([a.zig,'cc','-target','x86_64-linux-musl','-mcpu=baseline','-static','-Os','-s','-Wall','-Wextra','-Werror',ROOT/source,'-o',exe],check=True);items.append((n,0o100755,exe.read_bytes()))
        for name,program in [('chrix-agent','agent'),('chrix-services','service --daemon')]:
            unit=f'[Unit]\nDescription={name} on native amd64\nAfter=local-fs.target\n[Service]\nExecStart=/usr/local/lib/chrix/{program}\nEnvironment=PATH=/opt/chrix-node/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin\nRestart=on-failure\nTimeoutStopSec=8s\n[Install]\nWantedBy=multi-user.target\n';items.append((name+'.service',0o100644,unit.encode()))
        items.append(('serial-console.conf',0o100644,b'[Unit]\n# This machine exposes hvc0, not a Linux virtual video console.\nConditionPathExists=/sys/class/vtconsole/vtcon0\n'));(out/'native.cpio').write_bytes(append(b'',items));
        if a.job:(out/'job.cpio').write_bytes(append((out/'native.cpio').read_bytes(),[('job',0o100644,a.job.read_bytes())]));
        # mksquashfs receives regular tar streams only, preserving the complete original
        # Unix ownership, mode bits, links and package DB. squashfs-tools may
        # omit system POSIX ACL keys; do not claim a byte-for-byte disk image.
        args=['mksquashfs','-',str(out/'ubuntu-amd64.squashfs'),'-tar','-ignore-zeros','-numeric-owner','-noappend','-no-progress','-processors','4','-comp','zstd','-mkfs-time','0'];
        if a.reuse_root:
            need(a.root_pin and sha(a.reuse_root)==a.root_pin,'unexpected existing root digest');shutil.copyfile(a.reuse_root,out/'ubuntu-amd64.squashfs')
        else:
            with subprocess.Popen(args,stdin=subprocess.PIPE) as proc:
                with lzma.open(img,'rb') as f:shutil.copyfileobj(f,proc.stdin)
                if a.node:
                    with tarfile.open(a.node,'r|xz') as src,tarfile.open(fileobj=proc.stdin,mode='w|') as dest:
                        for m in src:
                            p=PurePosixPath(m.name);need(not p.is_absolute() and '..' not in p.parts and p.parts[0]==common['NODE_NAME'],'Node archive path');buf=src.extractfile(m) if m.isfile() else None;m.name=str(PurePosixPath('opt/chrix-node',*p.parts[1:]));m.uid=m.gid=0;m.uname=m.gname='root';dest.addfile(m,buf)
                proc.stdin.close();need(proc.wait()==0,'mksquashfs failed')
        blank=out/'blank.ext4';
        with blank.open('xb') as f:f.truncate(256<<20)
        subprocess.run(['mke2fs','-q','-F','-t','ext4','-L','chrix-g1-rw','-m','0','-E','lazy_itable_init=0,nodiscard',blank],check=True)
    m={'Version':1,'Architecture':'amd64','Initrd':'native.cpio','Root':'ubuntu-amd64.squashfs','Blank':'blank.ext4'}
    for k in ('Root','Initrd','Blank'):m[k+'Sha']=sha(out/m[k]);
    (out/'manifest.json').write_text(json.dumps(m,indent=2)+'\n');print('Chrix native amd64 assets:',sha(out/'manifest.json'),flush=True)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,required=True);p.add_argument('--cloud',type=Path,required=True);p.add_argument('--node',type=Path);p.add_argument('--job',type=Path);p.add_argument('--reuse-root',type=Path,help='reuse a previously built root when changing only the bootstrap');p.add_argument('--root-pin');p.add_argument('--zig',default='zig');build(p.parse_args())
