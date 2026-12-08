# SPDX-License-Identifier: GPL-2.0-or-later
"""Prepare an opt-in *guest* Linux-user compatibility kit. No host package installation,
binfmt registration, foreign program execution, or redistribution of package binaries."""
import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import subprocess
import tarfile
import tempfile

ROOT=Path(__file__).resolve().parents[1]
SNAP='https://snapshot.ubuntu.com/ubuntu/20261124T000000Z/'
SUITES={'resolute':'45f95ce276cdba3e41870516a130e03c58b8b7a79e9546b0efe9e526d255740c','resolute-updates':'be61ca1bc9a6b006757c9e582419f6645cc58550cfecb547c0f575af8d06f4b2'}
QEMU='78cb5cf93e3d603d2bb163e4f43508b6a2f5b64150bb1f22f4226c1b4ebf47d2'
CLOUD='ubuntu-26.04-minimal-cloudimg-amd64-root.tar.xz';CLOUD_SHA='79af8c272dada800338396bfda6d3a4d8217dcd970735859c0507146aa8486f6'
I386=('dash','bash','mawk','grep','sed','gzip','libc6','libtinfo6','libpcre2-8-0','libacl1','libattr1','libselinux1','busybox-static')
TOOLS=('dash','bash','mawk','grep','sed','gzip')
NODE_NAME='node-v26.14.0-linux-x64';NODE_SHA='9d71dc178e15eb59247e7acfc863b1ad501d0c8feffbec81ff775d43cfb0e8f1'

def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def fetch(cache,name,rel,pin,allow):
    need(not rel.startswith('/') and '..' not in PurePosixPath(rel).parts and '/' not in name,'invalid signed index path');p=cache/name
    if not p.is_file():
        need(allow,'missing offline input: '+name)
        with tempfile.NamedTemporaryFile(dir=cache) as tmp:
            subprocess.run(['curl','--silent','--show-error','--fail','--location','--retry','2','--max-time','240',SNAP+rel,'-o',tmp.name],check=True);need(sha(Path(tmp.name))==pin,'download digest: '+name);os.link(tmp.name,p)
    need(sha(p)==pin,'unexpected cached bytes: '+name);return p
def index(a,suite,key):
    stem='snapshot.ubuntu.com_ubuntu_20261124T000000Z_dists_'+suite+'_';rel=a.apt_cache/'lists'/(stem+'InRelease');need(sha(rel)==SUITES[suite],'release digest');subprocess.run(['gpgv','--keyring','/usr/share/keyrings/ubuntu-archive-keyring.gpg',rel],check=True)
    table={name:(int(size),pin) for pin,size,name in re.findall(r'^ ([0-9a-f]{64}) +([0-9]+) (\S+)$',rel.read_text().split('\nSHA256:\n',1)[1],re.M)}
    size,pin=table[key];p=a.apt_cache/'lists'/(stem+key.replace('/','_'))
    if not p.is_file():p=fetch(a.cache,'main-i386-packages.xz','dists/'+suite+'/'+key,pin,a.download)
    need(p.stat().st_size==size and sha(p)==pin,'signed index mismatch: '+key)
    text=(lzma.open if key.endswith('.xz') else open)(p,'rt',encoding='utf8')
    with text:
        row={}
        for line in text:
            if line=='\n':
                if row:yield row
                row={}
            elif not line.startswith(' ') and ': ' in line:
                k,v=line.rstrip('\n').split(': ',1)
                if k in ('Package','Version','Architecture','Filename','SHA256'):row[k]=v
        if row:yield row

def package(a,row):
    path=row['Filename'];need(path.startswith('pool/') and re.fullmatch('[a-f0-9]{64}',row['SHA256']),'invalid signed package');return fetch(a.cache,PurePosixPath(path).name,path,row['SHA256'],a.download)

def virtual_file(name,links):
    for _ in range(24):
        if name not in links:return name
        name=links[name]
    raise ValueError('link cycle in signed image')

def extract_members(archive,dest,names,libs,links):
    # Never extract an archive path or create an archive-provided symlink on the builder.
    # Only copy regular ELF payloads into the private pool of candidates.
    for m in archive:
        n=m.name.removeprefix('./');p=PurePosixPath(n)
        if p.is_absolute() or '..' in p.parts:raise ValueError('unexpected archive name')
        if not(n in names or (p.parent.as_posix() in libs and '.so' in p.name)):continue
        if m.issym() or m.islnk():
            target=('/'+m.linkname.lstrip('/')) if m.islnk() or m.linkname.startswith('/') else '/'+str(p.parent)+'/'+m.linkname
            links[n]=posixpath.normpath(target).lstrip('/');continue
        if not m.isfile():continue
        need(m.size<=128<<20,'oversize candidate');f=dest/n;f.parent.mkdir(parents=True,exist_ok=True)
        with archive.extractfile(m) as src,f.open('xb') as out:shutil.copyfileobj(src,out)

def sysroot(a,tmp,tree,isa,debfiles):
    trip='x86_64-linux-gnu' if isa=='amd64' else 'i386-linux-gnu';machine=62 if isa=='amd64' else 3;cls=2 if machine==62 else 1
    libdirs={'usr/lib/'+trip,'lib/'+trip};pool=tmp/('pool-'+isa);pool.mkdir();links={};names={'usr/bin/'+n for n in (*TOOLS,'coreutils','busybox')}|{'bin/'+n for n in (*TOOLS,'busybox')}
    if isa=='amd64':
        with tarfile.open(a.cloud/CLOUD,'r|xz') as tar:extract_members(tar,pool,names,libdirs,links)
    else:
        for deb in debfiles:
            with subprocess.Popen(['dpkg-deb','--fsys-tarfile',deb],stdout=subprocess.PIPE) as proc:
                with tarfile.open(fileobj=proc.stdout,mode='r|') as tar:extract_members(tar,pool,names,libdirs,links)
                while proc.stdout.read(65536):pass
                need(proc.wait()==0,'dpkg-deb extraction')
    root=tree/'upper/opt/chrix/abi'/isa
    for n in ('usr/bin','usr/lib/chrix','usr/lib/'+trip,'etc','dev','proc','root','tmp'): (root/n).mkdir(parents=True,exist_ok=True)
    (root/'bin').symlink_to('usr/bin');(root/'lib').symlink_to('usr/lib');(root/'tmp').chmod(0o1777);(root/'root').chmod(0o700)
    def locate(n):
        for s in (n,'usr/'+n if not n.startswith('usr/') else n[4:]):
            q=pool/virtual_file(s,links)
            if q.is_file():return q
        raise ValueError('missing signed payload: '+n)
    pending=[];installed={}
    def install(src,dst):
        if dst in installed:return
        b=src.read_bytes()[:20];need(b[:6]==b'\x7fELF'+bytes([cls,1]) and int.from_bytes(b[18:20],'little')==machine,str(src)+' is not '+isa)
        output=root/dst;output.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(src,output);output.chmod(0o755);installed[dst]=sha(output);pending.append(output)
    for n in TOOLS:install(locate('usr/bin/'+n),'usr/bin/'+n)
    if isa=='amd64' and a.node:
        # A pinned distribution of the real Node executable and npm scripts. Do
        # not run either on the builder, nor extract archive links onto the host.
        with tarfile.open(a.node,'r|xz') as tar:
            for m in tar:
                path=PurePosixPath(m.name)
                if path.is_absolute() or '..' in path.parts or path.parts[0]!=NODE_NAME:raise ValueError('unexpected Node archive path')
                n='/'.join(path.parts[1:]);script=n.startswith('lib/node_modules/npm/') and m.isfile()
                if n=='bin/node' and m.isfile():
                    host=tmp/'node-amd64';f=tar.extractfile(m)
                    with host.open('xb') as out:shutil.copyfileobj(f,out)
                    install(host,'usr/bin/node')
                elif script:
                    p=root/'usr'/n;p.parent.mkdir(parents=True,exist_ok=True)
                    with tar.extractfile(m) as src,p.open('xb') as out:shutil.copyfileobj(src,out)
                    p.chmod(0o755 if m.mode&0o111 else 0o644)
        need('usr/bin/node' in installed and (root/'usr/lib/node_modules/npm/bin/npm-cli.js').is_file(),'missing Node/npm')
        (root/'usr/bin/npm').symlink_to('../lib/node_modules/npm/bin/npm-cli.js')
    multi='coreutils' if isa=='amd64' else 'busybox';install(locate('usr/bin/'+multi),'usr/bin/'+multi)
    for n in ('cat','ls','sort','wc','true','false','env','printf','mkdir','cp','mv','touch','rm','sha256sum','uname'):
        # The distribution implements these as distinct names of a multi-call ELF.
        # Linking *through* /usr/bin/coreutils changes /proc/self/exe to "coreutils"
        # and makes real uutils treat an input filename as a subcommand.
        os.link(root/'usr/bin'/multi,root/'usr/bin'/n)
    (root/'usr/bin/sh').symlink_to('dash');(root/'usr/bin/awk').symlink_to('mawk')
    while pending:
        exe=pending.pop();info=subprocess.check_output(['readelf','-Wld',exe],text=True,env={**os.environ,'LC_ALL':'C'})
        for soname in re.findall(r'Shared library: \[([^\]]+)\]',info):
            need('/' not in soname,'bad dependency name');n='usr/lib/'+trip+'/'+soname;install(locate(n),n)
        interp=re.search(r'\[Requesting program interpreter: (/[^\]]+)\]',info)
        if interp:
            target=interp[1].lstrip('/');need(target in ('lib64/ld-linux-x86-64.so.2','lib/ld-linux.so.2'),'unexpected interpreter');install(locate('usr/lib/'+trip+'/'+PurePosixPath(target).name),target)
    return root,installed

def build(a):
    bundle=a.bundle.resolve(strict=True);img=a.out.resolve();need(not img.exists() and not img.is_relative_to(bundle),'new separate output required');a.cache.mkdir(parents=True,exist_ok=True)
    need(sha(bundle/'inventory.json')==a.bundle_pin,'independent runtime pin mismatch');inv=json.loads((bundle/'inventory.json').read_bytes());mf=bundle/'assets/manifest.json';need(sha(mf)==inv['assets/manifest.json'],'manifest mismatch');base=json.loads(mf.read_bytes())
    for k in ('Initrd','Root','Blank'):
        p=(mf.parent/base[k]).resolve(strict=True);need(p.parent==mf.parent and sha(p)==inv['assets/'+p.name]==base[k+'Sha'],'base asset: '+k)
    need(base['RootSha']=='c649b1f7e7ccc3fe9e50c492ae967f8583e0a786e8ea75a30f448e2c0f183d99','Ubuntu base required')
    subprocess.run(['gpgv','--keyring','/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg',a.cloud/'SHA256SUMS.gpg',a.cloud/'SHA256SUMS'],check=True)
    need(CLOUD_SHA+' *'+CLOUD in (a.cloud/'SHA256SUMS').read_text().splitlines() and sha(a.cloud/CLOUD)==CLOUD_SHA,'unsigned/different amd64 cloud root')
    qrow=next(r for r in index(a,'resolute-updates','universe/binary-arm64/Packages') if r['Package']=='qemu-user' and r['SHA256']==QEMU and r['Architecture']=='arm64');q=package(a,qrow)
    rows={r['Package']:r for r in index(a,'resolute','main/binary-i386/Packages.xz') if r['Package'] in I386 and r['Architecture']=='i386'};need(set(rows)==set(I386),'missing i386 packages');debs=[package(a,rows[n]) for n in I386]
    if a.node:need(sha(a.node)==NODE_SHA,'wrong upstream Node 26.14.0 Linux x64 archive')
    need(subprocess.check_output([a.zig,'version'],text=True).strip()=='0.16.0','wrong cross compiler');img.mkdir(parents=True);receipt={'cloudRoot':CLOUD_SHA,'releasePins':SUITES,'qemu':qrow,'i386Packages':rows,'files':{}}
    if a.node:receipt['amd64NodeArchiveSha256']=NODE_SHA
    with tempfile.TemporaryDirectory(prefix='chrix-compat-') as td:
        tmp=Path(td);tree=tmp/'fs';upper=tree/'upper';(tree/'work').mkdir(parents=True);entry=upper/'usr/local/lib/chrix/compat-run';entry.parent.mkdir(parents=True)
        subprocess.run([a.zig,'cc','-target','aarch64-linux-musl','-mcpu=generic','-static','-Os','-s','-Wall','-Wextra','-Werror',ROOT/'native/g3/guest/compat-run.c','-o',entry],check=True)
        interp=tmp/'compat-interp';subprocess.run([a.zig,'cc','-target','aarch64-linux-musl','-mcpu=generic','-static','-Os','-s','-Wall','-Wextra','-Werror',ROOT/'native/g3/guest/compat-interp.c','-o',interp],check=True)
        qsrc=tmp/'q';qsrc.mkdir();wanted={'usr/bin/qemu-x86_64','usr/bin/qemu-i386'}
        with subprocess.Popen(['dpkg-deb','--fsys-tarfile',q],stdout=subprocess.PIPE) as proc:
            with tarfile.open(fileobj=proc.stdout,mode='r|') as tar:extract_members(tar,qsrc,wanted,set(),{})
            while proc.stdout.read(65536):pass
            need(proc.wait()==0,'qemu extract')
        for isa,exe in [('amd64','qemu-x86_64'),('i386','qemu-i386')]:
            r,files=sysroot(a,tmp,tree,isa,debs);src=qsrc/'usr/bin'/exe;h=src.read_bytes()[:20];need(h[:6]==b'\x7fELF\x02\x01' and int.from_bytes(h[18:20],'little')==183,'emulator is not ARM64')
            target=r/'usr/lib/chrix/linux-user';shutil.copyfile(src,target);target.chmod(0o755);files['usr/lib/chrix/linux-user']=sha(target);handler=r/'usr/lib/chrix/binfmt';shutil.copyfile(interp,handler);handler.chmod(0o755);files['usr/lib/chrix/binfmt']=sha(handler);receipt['files'][isa]=files
        disk=img/'blank-compat.ext4'
        with disk.open('xb') as f:f.truncate((768 if a.node else 384)<<20)
        # Only local guest assets; no device or target executable is opened by the builder.
        subprocess.run(['fakeroot','bash','-euc','chown -Rh 0:0 -- "$1"; mke2fs -q -t ext4 -L chrix-g1-rw -E lazy_itable_init=0,nodiscard -d "$1" "$2"','bash',tree,disk],check=True)
        if a.deb:
            control=upper/'DEBIAN';control.mkdir();(control/'control').write_text('Package: chrix-linux-user-kit\nVersion: 1.0\nArchitecture: arm64\nMaintainer: Chrix contributors\nDescription: Local-only software ABI kit, no maintainer scripts\n');deb=img/'chrix-linux-user-kit.deb'
            subprocess.run(['dpkg-deb','--root-owner-group','-Zgzip','-z1','--build',upper,deb],check=True);receipt['localDebSha256']=sha(deb);print('Local optional .deb SHA-256:',receipt['localDebSha256'])
    for k in ('Initrd','Root'):base[k]=os.path.relpath(mf.parent/base[k],img)
    base.update(Blank=disk.name,BlankSha=sha(disk),ForeignAbis=True);(img/'provenance.json').write_text(json.dumps(receipt,indent=2)+'\n');out=img/'manifest.json';out.write_text(json.dumps(base,indent=2)+'\n');print('Compatibility assets SHA-256:',sha(out))

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    for n in ('bundle','apt-cache','cloud','cache','out'):ap.add_argument('--'+n,type=Path,required=True)
    ap.add_argument('--bundle-pin',required=True);ap.add_argument('--zig',default='zig');ap.add_argument('--node',type=Path,help='also include the pinned official Node 26.14.0 Linux x64 tar.xz and npm');ap.add_argument('--download',action='store_true',help='fetch missing signed snapshot packages into the supplied cache');ap.add_argument('--deb',action='store_true',help='also produce a local-only package installable in an existing Ubuntu/Debian guest');build(ap.parse_args())
