# SPDX-License-Identifier: GPL-2.0-or-later
"""APT download-only, pinned signed Ubuntu snapshot. No maintainer scripts or target executables run on the builder."""
from pathlib import Path
import hashlib,json,os,subprocess,sys

kit,tree,out,tmp=map(Path,sys.argv[1:]);archives=tmp/'engine-archives';(archives/'partial').mkdir(parents=True);cache=kit/'work/devkit-20261124';env={**os.environ,'APT_CONFIG':str(cache/'apt.conf')}
pins={'docker.io':('29.1.3-0ubuntu4.1','bbae502879eff3c76fdccc3e5fb850298fe3ea328cec74be4923d7a78b288c46'),
      'containerd':('2.2.2-0ubuntu1.2','61c93f6ada553c84c42c756f5615d370cc68412ba13d8f3d1849aca600452127'),
      'runc':('1.4.0-0ubuntu1','5a89a8b31dbc92ab0c977ac3348ee9fe7a7c884d0ec5b81912d9901d8d898661')}
release_pins={'resolute':'45f95ce276cdba3e41870516a130e03c58b8b7a79e9546b0efe9e526d255740c','resolute-updates':'be61ca1bc9a6b006757c9e582419f6645cc58550cfecb547c0f575af8d06f4b2','resolute-security':'bcaef70bcc180a14fc578c46b225664458eeb98ee8655881171866249c9f2cf8'}
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
for suite,pin in release_pins.items():
    f=cache/'lists'/f'snapshot.ubuntu.com_ubuntu_20261124T000000Z_dists_{suite}_InRelease'
    if sha(f)!=pin:raise ValueError('unexpected release index: '+suite)
    subprocess.run(['gpgv','--keyring','/usr/share/keyrings/ubuntu-archive-keyring.gpg',f],check=True)
    for component in ('main','universe'):
        key=component+'/binary-arm64/Packages';s=f.read_text().split('\nSHA256:\n',1)[1].split('\nSHA512:',1)[0];row=next(l.split() for l in s.splitlines() if l.split()[-1:]==[key]);i=f.with_name(f.name.replace('InRelease',component+'_binary-arm64_Packages'))
        if i.stat().st_size!=int(row[1]) or sha(i)!=row[0]:raise ValueError('package index mismatch: '+key)
with (out/'engine-download.log').open('wb') as log:
    subprocess.run(['apt-get','-y','--download-only','--no-install-recommends','-o','Dir::Cache::archives='+str(archives),'install',*[p+':arm64='+v for p,(v,_) in pins.items()]],env=env,check=True,stdout=log)
seen={};provenance=[]
for f in sorted(archives.glob('*.deb')):
    name,version,arch=subprocess.check_output(['dpkg-deb','-f',f,'Package','Version','Architecture'],text=True).splitlines();name,version,arch=[s.split(': ',1)[1] for s in (name,version,arch)];dig=sha(f)
    if name in pins and (version,dig)!=pins[name]:raise ValueError('package digest: '+name)
    if arch not in ('all','arm64'):raise ValueError('not a guest package')
    provenance.append([name,version,arch,dig]);seen[name]=dig;subprocess.run(['dpkg-deb','-x',f,tree/'upper'],check=True)
if not pins.keys()<=seen.keys():raise ValueError('not all daemon inputs downloaded')
# Normalize only the trusted fixture command paths, not policy or runtime defaults.
for name in ('dockerd','containerd','containerd-shim-runc-v2','ctr','runc'):
    dest=tree/'upper/usr/bin'/name
    if not dest.exists():
        src=next((q for q in (tree/'upper').rglob(name) if q.is_file() and not q.is_symlink()),None)
        if src is None:raise ValueError('missing runtime: '+name)
        os.link(src,dest)
(out/'engine-packages.json').write_text(json.dumps(provenance,indent=2)+'\n')
