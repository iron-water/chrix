# SPDX-License-Identifier: GPL-2.0-or-later
"""Build an amd64 runtime fixture from two signed-index Ubuntu packages. Do not run the target code on the builder."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
PINS={'klibc-utils':'642657e87e56184a3d696f35019531ece1f7fd1b220c3df79776e7dba756cc16','libklibc':'a09471ffaac8fbd48194007a4400325a9e0ec69eabbdcc23916011b4060c777e'}
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def need(ok,why):
    if not ok:raise ValueError(why)
def main(a):
    release=a.inrelease.resolve(strict=True);index=a.index.resolve(strict=True);need(sha(release)=='45f95ce276cdba3e41870516a130e03c58b8b7a79e9546b0efe9e526d255740c','unexpected release')
    subprocess.run(['gpgv','--keyring','/usr/share/keyrings/ubuntu-archive-keyring.gpg',release],check=True)
    listing=release.read_text().split('\nSHA256:\n',1)[1].split('\nSHA512:',1)[0].splitlines();r=next(x.split() for x in listing if x.split()[-1:]==['main/binary-amd64/Packages']);need(index.stat().st_size==int(r[1]) and sha(index)==r[0],'wrong amd64 index')
    text=index.read_text();out=a.out.resolve();out.mkdir(parents=True,exist_ok=False);names=('true','false','cat','mkdir','mv','sh','ls')
    with tempfile.TemporaryDirectory(prefix='chrix-klibc-') as tmp:
        d=Path(tmp);tree=d/'root'
        for pkg,pin in PINS.items():
            row=next(s for s in text.split('\n\n') if s.startswith('Package: '+pkg+'\n') and 'Version: 2.0.14-1ubuntu2' in s.splitlines());need('Architecture: amd64' in row.splitlines() and 'SHA256: '+pin in row.splitlines(),'wrong signed package '+pkg)
            deb=a.packages/(pkg+'.deb');need(sha(deb)==pin,'wrong .deb '+pkg);subprocess.run(['dpkg-deb','-x',deb,tree],check=True)
        images={};lib=None
        for n in names:
            p=tree/'usr/lib/klibc/bin'/n;outl=subprocess.check_output(['readelf','-Wl',p],text=True);m=re.search(r'\[Requesting program interpreter: (/usr/lib/klibc-[A-Za-z0-9_-]+\.so)\]',outl);need(m and (lib is None or lib==m[1]),'expected shared klibc');lib=m[1];images['bin/'+n]=p.read_bytes()
        images[lib.lstrip('/')]=(tree/lib.lstrip('/')).read_bytes();supervisor=d/'supervisor'
        subprocess.run(['cc','-static','-nostdlib','-ffreestanding','-fno-stack-protector','-fno-builtin','-fno-pie','-no-pie','-Wl,--build-id=none','-Os',HERE/'amd64-init.c',ROOT/'tests/parity/entry.S','-o',supervisor],check=True)
        inode=[(n,0o40755,b'') for n in ('dev','bin','tmp','usr','usr/lib')];inode += [(n,0o100755,b) for n,b in images.items()];inode += [('fixture.txt',0o100644,b'Ubuntu original amd64 cat bytes\n'),('init',0o100755,supervisor.read_bytes())]
        img=out/'ubuntu-klibc.cpio';img.write_bytes(runpy.run_path(str(ROOT/'tools/chrix-initramfs.py'))['append'](b'',inode))
        (out/'inputs.json').write_text(json.dumps({'packages':PINS,'interpreter':lib,'elfs':{n:hashlib.sha256(b).hexdigest() for n,b in images.items()},'initrdSha256':sha(img)},indent=2)+'\n');print('amd64 initramfs SHA-256:',sha(img))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--inrelease',type=Path,required=True);p.add_argument('--index',type=Path,required=True);p.add_argument('--packages',type=Path,required=True);p.add_argument('--out',type=Path,required=True);main(p.parse_args())
