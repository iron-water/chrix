"""Build and check a small, pinned LTP syscall subset (in addition to the G1 acceptance matrix)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import uuid

ROOT=Path(__file__).resolve().parents[1]; G1=ROOT/'.work/g1'
TAG='20260930';TAR_SHA='5e89be99b88ada0dee4e7f6d1f61a034e70183e8f229b9c50fdae2d688e16f60'
CASES=['fork/fork01','execve/execve01','mmap/mmap01','rt_sigprocmask/rt_sigprocmask01','futex/futex_wait01','open/open01']
ALL=[*CASES,'execve/execve01_child'];NAMES=[x.split('/')[1] for x in CASES]
def need(value,msg):
    if not value:raise ValueError(msg)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def build(w):
    b=Path(os.environ.get('G01_WORK',Path.home()/'.local/share/chrix/g0.1-a406e9d'));src=w/'ltp-src'
    w.mkdir(parents=True,exist_ok=False);p=G1/'inputs'/f'ltp-full-{TAG}.tar.bz2';need(sha(p)==TAR_SHA,'wrong LTP source archive')
    with tarfile.open(p) as t:
        prefix=t.getmembers()[0].name.split('/')[0];t.extractall(w,filter='data')
    (w/prefix).rename(src)
    z=b/'rootfs/opt/g01/zig-x86_64-linux-0.16.0/zig'; env=dict(os.environ,CC=f'{z} cc -target aarch64-linux-musl -mcpu=generic',CFLAGS='-O2',LDFLAGS='-static',AR='ar',RANLIB='ranlib')
    with (w/'build.log').open('wb') as log:
        for cmd in [['./configure','--host=aarch64-linux-musl','--build=x86_64-linux-gnu','--without-numa','--without-tirpc'],['make','-j8','-C','lib','libltp.a'],
                    *[['make','-C','testcases/kernel/syscalls/'+x.split('/')[0],x.split('/')[1]] for x in ALL]]:
            subprocess.run(cmd,cwd=src,env=env,check=True,stdout=log,stderr=subprocess.STDOUT)
    package(src)

def package(src):
    # The kernel accepts a concatenation of newc archives. Keep the proven G1 boot image unchanged.
    data=bytearray();ino=0
    def add(n,m,b):
        nonlocal ino
        ino+=1;name=n.encode()+b'\0';v=(ino,m,0,0,1,0,len(b),0,0,0,0,len(name),0)
        data.extend(b'070701'+b''.join(f'{i:08x}'.encode() for i in v)+name);data.extend(b'\0'*(-len(data)%4));data.extend(b);data.extend(b'\0'*(-len(data)%4))
    for d in ['ltp','tmp']:add(d,0o41777 if d=='tmp' else 0o40755,b'')
    for x in ALL:
        blob=(src/'testcases/kernel/syscalls'/x).read_bytes();need(blob[:6]==b'\x7fELF\x02\x01' and int.from_bytes(blob[18:20],'little')==183,'not AArch64: '+x);add('ltp/'+x.split('/')[1],0o100755,blob)
    shell='''#!/bin/busybox sh
set -eu
B=/bin/busybox
$B mount -t devtmpfs devtmpfs /dev
exec </dev/hvc0 >/dev/hvc0 2>&1
$B mount -t proc proc /proc
$B mount -t sysfs sysfs /sys
$B mkdir -p /dev/shm
$B mount -t tmpfs -o mode=1777 tmpfs /dev/shm
export PATH=/ltp:/bin TMPDIR=/tmp LTP_COLORIZE_OUTPUT=n
bad=0
for t in CASES; do
    echo G1-LTP-BEGIN=$t
    if /ltp/$t; then echo G1-LTP-PASS=$t; else echo G1-LTP-FAIL=$t; bad=1; fi
done
if [ "$bad" -eq 0 ]; then $B poweroff -f; else $B halt -f; fi
'''.replace('CASES',' '.join(NAMES)).encode()
    add('ltp-init',0o100755,shell);add('TRAILER!!!',0,b'');data.extend(b'\0'*(-len(data)%512));(G1/'ltp.cpio').write_bytes((G1/'g1.cpio').read_bytes()+data)

def run():
    e=G1/('ltp-run-'+uuid.uuid4().hex[:10]);e.mkdir();cpio=G1/'ltp.cpio';k=G1/'worker/chrix-kernel.dll';log=e/'ltp.log';print('RUN',e,flush=True)
    with log.open('wb') as out:
        r=subprocess.run([G1/'worker/Chrix.G1.exe',cpio,sha(cpio),'console=hvc0 rdinit=/ltp-init','384'],stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT,timeout=120)
    s=log.read_bytes().decode(errors='replace').replace('\r','');
    need(r.returncode==0 and not re.search(r'^G1-LTP-FAIL|\b(TFAIL|TBROK|TCONF):',s,re.M),'LTP failure: see '+str(log))
    lines=re.findall(r'^G1-LTP-PASS=(\w+)$',s,re.M);need(lines==NAMES,'missing LTP cases')
    rep=dict(tag=TAG,sourceTarSha256=TAR_SHA,kernelSha256=sha(k),cpioSha256=sha(cpio),exit=r.returncode,cases=lines,logSha256=sha(log))
    (e/'ltp.json').write_text(json.dumps(rep,indent=2)+'\n',encoding='utf8');print('PASS LTP: '+', '.join(lines))

def verify(e):
    rep=json.loads((e/'ltp.json').read_text(encoding='utf-8'));log=e/'ltp.log';text=log.read_bytes().decode('utf-8','replace').replace('\r','')
    need(rep['tag']==TAG and rep['sourceTarSha256']==TAR_SHA and rep['cases']==NAMES and rep['exit']==0,'LTP source/case list')
    need(sha(log)==rep['logSha256'] and sha(G1/'worker/chrix-kernel.dll')==rep['kernelSha256'] and sha(G1/'ltp.cpio')==rep['cpioSha256'],'LTP log, kernel or cpio changed')
    need(re.findall(r'^G1-LTP-PASS=(\w+)$',text,re.M)==NAMES and not re.search(r'^G1-LTP-FAIL|\b(TFAIL|TBROK|TCONF):',text,re.M),'incomplete or nonpassing LTP results')
    print('PASS archived LTP: kernel/ramfs/log digests and six actually executed tests')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('task',choices=('build','run','verify'));p.add_argument('--build-dir',type=Path);p.add_argument('--evidence',type=Path,default=ROOT/'docs/evidence/g1');a=p.parse_args()
    try:
        if a.task=='run':run()
        elif a.task=='verify':verify(a.evidence)
        elif a.build_dir:build(a.build_dir.resolve())
        else:p.error('build requires a new --build-dir')
    except (ValueError,OSError,subprocess.SubprocessError) as ex:sys.exit('FAIL: '+str(ex))
