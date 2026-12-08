# SPDX-License-Identifier: GPL-2.0-or-later
"""Prepare a local empty-cache Go 1.26 ARM64 tools disk from a signed Ubuntu snapshot."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

source=runpy.run_path(str(Path(__file__).with_name('chrix-compat-kit.py')));need,sha=source['need'],source['sha']
PINS={'golang-1.26-go':'72689e13f3a3817e2863eaeaf1d5d76874da8447c62e17fea8e0bf6cac50a61f','golang-1.26-src':'e86fcc27e243b7b8bb8efc86d4b05126bc0eca927fcaaa3d84df889d2356efc5'}
def build(a):
    b=a.bundle.resolve(strict=True);out=a.out.resolve();need(not out.exists() and not out.is_relative_to(b),'new separate output required');need(sha(b/'inventory.json')==a.bundle_pin,'runtime pin');inv=json.loads((b/'inventory.json').read_bytes());p=b/'assets/manifest.json';need(sha(p)==inv['assets/manifest.json'],'asset identity');m=json.loads(p.read_bytes())
    for k in ('Root','Initrd','Blank'):
        f=(p.parent/m[k]).resolve(strict=True);need(f.parent==p.parent and sha(f)==m[k+'Sha']==inv['assets/'+f.name],'asset '+k)
    need(m['RootSha']=='c649b1f7e7ccc3fe9e50c492ae967f8583e0a786e8ea75a30f448e2c0f183d99','need the locked minimal Ubuntu root');a.cache.mkdir(exist_ok=True,parents=True)
    rows={r['Package']:r for r in source['index'](a,'resolute-updates','main/binary-arm64/Packages') if PINS.get(r['Package'])==r.get('SHA256') and r['Architecture'] in ('all','arm64')};need(rows.keys()==PINS.keys(),'unexpected Go payloads');out.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix='chrix-go-kit-') as tmp:
        t=Path(tmp);u=t/'upper';u.mkdir();(t/'work').mkdir()
        for row in rows.values():subprocess.run(['dpkg-deb','-x',source['package'](a,row),u],check=True)
        gr=u/'usr/lib/go-1.26';need((gr/'bin/go').is_file() and (gr/'src/runtime').is_dir() and not (gr/'pkg/linux_arm64').exists(),'expected source and compiler, not seeded object archives');bindir=u/'usr/local/bin';bindir.mkdir(parents=True);(bindir/'go').symlink_to('/usr/lib/go-1.26/bin/go')
        img=out/'go-empty.ext4'
        with img.open('xb') as f:f.truncate(1200<<20)
        subprocess.run(['fakeroot','bash','-euc','chown -Rh 0:0 -- "$1"; mke2fs -q -t ext4 -L chrix-g1-rw -E lazy_itable_init=0,nodiscard -d "$1" "$2"','bash',t,img],check=True)
    for k in ('Initrd','Root'):m[k]=os.path.relpath(b/'assets'/m[k],out)
    m.update(Blank=img.name,BlankSha=sha(img));p=out/'manifest.json';p.write_text(json.dumps(m,indent=2)+'\n');(out/'packages.json').write_text(json.dumps(rows,indent=2)+'\n');print('Empty Go assets SHA-256:',sha(p))
if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    for n in ('bundle','out','cache','apt-cache'):ap.add_argument('--'+n,type=Path,required=True)
    ap.add_argument('--bundle-pin',required=True);ap.add_argument('--download',action='store_true');build(ap.parse_args())
