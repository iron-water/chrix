# SPDX-License-Identifier: GPL-2.0-or-later
"""Build a volatile, native-G5 Alpine x86_64 root; never execute a guest program on the builder."""
import argparse
import hashlib
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import tempfile

ROOT=Path(__file__).resolve().parents[1]
# Alpine's https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/latest-releases.yaml
MINIROOT='cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012'
def image(source,script,apks=(),index=None,simd_zig=None,jobs=()):
    records={}
    with source.open('rb') as f:
        if hashlib.file_digest(f,'sha256').hexdigest()!=MINIROOT:raise ValueError('expected Alpine 3.24.4 x86_64 minirootfs')
        f.seek(0)
        with tarfile.open(fileobj=f,mode='r|gz') as t:
            for m in t:
                path=PurePosixPath(m.name)
                if str(path)=='.':continue
                if path.is_absolute() or '..' in path.parts or str(path) in records:raise ValueError('invalid distribution path')
                if m.isdir():kind,data=0o040000,b''
                elif m.issym():kind,data=0o120000,m.linkname.encode()
                elif m.isfile():kind,data=0o100000,t.extractfile(m).read()
                else:raise ValueError('unexpected distribution file type')
                records[str(path)]=(kind|m.mode,m.uid,m.gid,int(m.mtime),data)
    if {'init','chrix-run.sh'} & records.keys():raise ValueError('entry clashes with distribution')
    for key in ('bin/busybox','lib/ld-musl-x86_64.so.1'):
        elf=records[key][-1]
        if elf[:6]!=b'\x7fELF\x02\x01' or elf[18:20]!=b'\x3e\x00':raise ValueError('expected original Linux amd64 ELF')
    with tempfile.TemporaryDirectory(prefix='chrix-amd64-init-') as tmp:
        exe=Path(tmp)/'init';subprocess.run(['cc','-m64','-Os','-nostdlib','-static','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-no-pie','-Wl,--build-id=none',ROOT/'native/x64/root-init.c',ROOT/'native/x64/root-start.S','-o',exe],check=True)
        records['init']=(0o100755,0,0,0,exe.read_bytes())
        if simd_zig:
            if subprocess.check_output([simd_zig,'version'],text=True).strip()!='0.16.0':raise ValueError('expected Zig 0.16.0 for the optional SIMD probe')
            f=Path(tmp)/'simd-fault';subprocess.run([simd_zig,'cc','-target','x86_64-linux-musl','-mcpu=baseline','-Os','-static','-s','-D_GNU_SOURCE','-Wall','-Wextra','-Werror',ROOT/'tests/software/amd64-simd-fault.c','-o',f],check=True);records['chrix-simd-fault']=(0o100755,0,0,0,f.read_bytes())
    if script is not None:records['chrix-run.sh']=(0o100644,0,0,0,script.read_bytes())
    for task in jobs:
        if not re.fullmatch(r'[A-Za-z0-9_-]+\.sh',task.name) or task.stat().st_size>65536:raise ValueError('expected a small, explicitly named shell script')
        for parent in ('opt','opt/chrix-jobs'):records.setdefault(parent,(0o40755,0,0,0,b''))
        n='opt/chrix-jobs/'+task.name
        if n in records:raise ValueError('duplicate guest job name')
        records[n]=(0o100644,0,0,0,task.read_bytes())
    if apks or index:
        records.setdefault('opt',(0o40755,0,0,0,b''));records['opt/chrix-pkgs']=(0o40755,0,0,0,b'');total=0
        location='opt/chrix-pkgs/'
        if index:
            pin,f=index;src=Path(f);location+='x86_64/';records[location[:-1]]=(0o40755,0,0,0,b'')
            if src.stat().st_size>16<<20:raise ValueError('large APK index')
            b=src.read_bytes()
            if hashlib.sha256(b).hexdigest()!=pin:raise ValueError('wrong local APK index')
            records[location+'APKINDEX.tar.gz']=(0o100644,0,0,0,b)
        for pin,path in apks:
            f=Path(path);n=location+f.name;total+=f.stat().st_size
            if total>128<<20 or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._+-]*\.apk',f.name) or n in records:raise ValueError('invalid, duplicate or oversized local APK')
            b=f.read_bytes()
            if hashlib.sha256(b).hexdigest()!=pin:raise ValueError('local APK digest mismatch')
            records[n]=(0o100644,0,0,0,b) # input bytes only; the guest's apk decides whether to trust/install it
    # Directories must precede children; never create archive symlinks on the host.
    out=bytearray();names=sorted(records,key=lambda n:(n.count('/'),n));records['TRAILER!!!']=(0,0,0,0,b'')
    for ino,k in enumerate([*names,'TRAILER!!!'],1):
        mode,uid,gid,mtime,payload=records[k];name=k.encode()+b'\0';fields=(ino,mode,uid,gid,1,mtime,len(payload),0,0,0,0,len(name),0)
        out+=b'070701'+b''.join(f'{v:08x}'.encode() for v in fields)+name;out+=bytes(-len(out)%4)+payload;out+=bytes(-len(out)%4)
    return out+bytes(-len(out)%512)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('minirootfs',type=Path);p.add_argument('out',type=Path);p.add_argument('--script',type=Path,help='run this literal script in the guest instead of its interactive shell');p.add_argument('--job-script',type=Path,action='append',default=[],help='include a local shell script in /opt/chrix-jobs without starting it');p.add_argument('--apk',nargs=2,metavar=('SHA256','FILE'),action='append',default=[],help='stage a local trusted package under /opt/chrix-pkgs (do not install it on the host)');p.add_argument('--apk-index',nargs=2,metavar=('SHA256','FILE'),help='stage a signed x86_64 Alpine repository index with the package files');p.add_argument('--simd-probe-zig',help='use this pinned Zig to include the optional x86 SIGFPE oracle');a=p.parse_args();data=image(a.minirootfs,a.script,a.apk,a.apk_index,a.simd_probe_zig,a.job_script)
    with a.out.open('xb') as f:f.write(data)
    print(hashlib.sha256(data).hexdigest(),a.out)
