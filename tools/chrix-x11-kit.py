# SPDX-License-Identifier: GPL-2.0-or-later
"""Prepare an optional LOCAL ARM64 X11 package overlay on Linux. Never install a package on the builder."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

RELEASE={'resolute':'45f95ce276cdba3e41870516a130e03c58b8b7a79e9546b0efe9e526d255740c','resolute-updates':'be61ca1bc9a6b006757c9e582419f6645cc58550cfecb547c0f575af8d06f4b2','resolute-security':'bcaef70bcc180a14fc578c46b225664458eeb98ee8655881171866249c9f2cf8'}
PACKAGES=('xvfb','xauth','x11-utils','x11-apps','libxtst6','x11-xkb-utils','xkb-data','xfonts-base')
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def need(ok,msg):
    if not ok:raise ValueError(msg)

def build(a):
    b=a.bundle.resolve(strict=True);out=a.out.resolve();apt=a.apt_cache.resolve(strict=True);need(not out.exists() and not out.is_relative_to(b) and not out.is_relative_to(apt),'new separate output required')
    need(sha(b/'inventory.json')==a.bundle_pin,'bundle manifest digest');inventory=json.loads((b/'inventory.json').read_bytes());mfile=b/'assets/manifest.json';need(sha(mfile)==inventory['assets/manifest.json'],'asset manifest');m=json.loads(mfile.read_bytes())
    for key in ('Initrd','Root','Blank'):
        p=(b/'assets'/m[key]).resolve(strict=True);need(p.parent==b/'assets' and sha(p)==m[key+'Sha']==inventory['assets/'+p.name],key+' input mismatch')
    need(m['RootSha']=='c649b1f7e7ccc3fe9e50c492ae967f8583e0a786e8ea75a30f448e2c0f183d99','expected Ubuntu base for apt status')
    # Independently bind every .deb to the signed Packages index, including dependencies.
    allowed=set()
    for suite,pin in RELEASE.items():
        stem='snapshot.ubuntu.com_ubuntu_20261124T000000Z_dists_'+suite+'_';release=apt/'lists'/(stem+'InRelease')
        need(sha(release)==pin,'unexpected release '+suite);subprocess.run(['gpgv','--keyring','/usr/share/keyrings/ubuntu-archive-keyring.gpg',release],check=True)
        hashes=release.read_text().split('\nSHA256:\n',1)[1].split('\nSHA512:',1)[0].splitlines()
        for component in ('main','universe'):
            index=apt/'lists'/(stem+component+'_binary-arm64_Packages');row=next(x.split() for x in hashes if x.split()[-1:]==[component+'/binary-arm64/Packages'])
            need(index.stat().st_size==int(row[1]) and sha(index)==row[0],'package index mismatch')
            with index.open() as f:
                for line in f:
                    if line.startswith('SHA256: '):allowed.add(line[8:].strip())
    out.mkdir(parents=True);provenance=[]
    with tempfile.TemporaryDirectory(prefix='chrix-x11-data-') as tmp:
        tmp=Path(tmp);cache=tmp/'archives';(cache/'partial').mkdir(parents=True);tree=tmp/'fs';upper=tree/'upper';upper.mkdir(parents=True);(tree/'work').mkdir()
        with (out/'apt.log').open('wb') as log:
            subprocess.run(['apt-get','--download-only','--no-install-recommends','-y','-o','Dir::Cache::archives='+str(cache),'install',*PACKAGES],env={**os.environ,'APT_CONFIG':str(apt/'apt.conf')},stdout=log,check=True)
        for deb in sorted(cache.glob('*.deb')):
            digest=sha(deb);need(digest in allowed,'.deb not in pinned signed index: '+deb.name);arch=subprocess.check_output(['dpkg-deb','-f',deb,'Architecture'],text=True).strip();need(arch in ('all','arm64'),'wrong architecture');provenance.append([deb.name,digest]);subprocess.run(['dpkg-deb','-x',deb,upper],check=True)
        need(all((upper/'usr/bin'/x).is_file() for x in ('Xvfb','xmessage','xauth','xkbcomp')),'missing X11 runtime')
        img=out/'blank-x11.ext4'
        with img.open('xb') as f:f.truncate(384<<20)
        subprocess.run(['fakeroot','bash','-euc','chown -R 0:0 -- "$1"; mke2fs -q -t ext4 -L chrix-g1-rw -E lazy_itable_init=0,nodiscard -d "$1" "$2"','bash',tree,img],check=True)
    for key in ('Initrd','Root'):m[key]=os.path.relpath(b/'assets'/m[key],out)
    m.update(Blank=img.name,BlankSha=sha(img));(out/'packages.json').write_text(json.dumps(provenance,indent=2)+'\n');manifest=out/'manifest.json';manifest.write_text(json.dumps(m,indent=2)+'\n');print('X11 asset manifest SHA-256:',sha(manifest))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--bundle-pin',required=True);p.add_argument('--apt-cache',type=Path,required=True,help='private signed snapshot cache from tests/oci/builder-inputs.sh (work/devkit-20261124)');p.add_argument('--out',type=Path,required=True);build(p.parse_args())
