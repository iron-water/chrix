# SPDX-License-Identifier: GPL-2.0-or-later
"""Run the reference Alpine and Debian distribution bytes as independent offline Chrix environments."""
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'tests/storage-refs'));import guest_session as gs

def main(a):
    gs.PRIVATE=a.scratch.resolve();images=a.images.resolve(strict=True)
    def exercise(s):
        catalog=json.loads(s.cli('distro','list').stdout);roots={r['name']:r for r in catalog['roots']};gs.need(set(roots)=={'alpine','debian'} and not any(r['registered'] for r in roots.values()),'fresh registry')
        gs.need(s.cli('create','missing','restricted','--distro','alpine',check=False).returncode!=0 and not (s.home/'missing').exists(),'missing image created environment')
        gs.need(s.cli('distro','add','alpine',images/'debian.erofs',check=False).returncode!=0,'wrong image accepted');s.report['reference']=catalog['reference'];s.report['distributions']={}
        for n in ('alpine','debian'):
            raw=images/(n+'.erofs');pin=roots[n]['sha256'];gs.need(gs.sha(raw)==pin,n+' input digest')
            for fresh in (True,False):gs.need(json.loads(s.cli('distro','add',n,raw).stdout)['added']==fresh,'expected idempotent registration')
            name='env-'+n;s.cli('create',name,'restricted','--distro',n,'--offline');gs.need(json.loads((s.home/name/'environment.json').read_bytes())['RootSha']==pin,'root not bound')
            with s.boot(name,'jit',root_kind='erofs'):
                def app(*args):return s.cli('run',name,'--',*args).stdout
                release=app('/bin/sh','-c','. /etc/os-release; printf "%s %s" "$ID" "$VERSION_ID"').decode();gs.need(release.split()[0]==n,n+' identity: '+release)
                init=app('/bin/sh','-c','readlink /proc/1/exe').strip();gs.need(init==b'/usr/local/lib/chrix/init','not the product init')
                output=app('/bin/sh','-c',"set -e; test ! -e /sys/class/net/eth0; printf 'pear 2\\napple 3\\npear 5\\n' | awk '{a[$1]+=$2} END {for(k in a) print k, a[k]}' | sort; printf 'guest:%s' \"$1\" > /root/distro-witness",'sh',n)
                gs.need(output==b'apple 3\npear 7\n','distribution pipeline: '+str(output))
                package=app('/bin/sh','-c','apk --print-arch && apk info -e busybox' if n=='alpine' else "dpkg-query -W -f='${Package} ${Version} ${Architecture}\\n' dpkg && apt --version").decode().strip()
                gs.need(('aarch64' in package if n=='alpine' else 'arm64' in package and 'apt ' in package),package)
                s.report['distributions'][n]={'release':release,'rootSha256':pin,'packageQuery':package,'programOutput':output.decode()}
            s.cli('snapshot',name,'saved');restored='restored-'+n;s.cli('restore',name,'saved',restored)
            gs.need(json.loads((s.home/restored/'environment.json').read_bytes())['RootSha']==pin,'restore used default distro')
            with s.boot(restored,'jit',root_kind='erofs'):
                gs.need(s.command(restored,'cat /root/distro-witness').stdout==('guest:'+n).encode(),'restored file mismatch')
            archive=s.dir/(n+'.zip');s.cli('export',name,'saved',archive);home=s.dir/('new-home-'+n);before=s.env['CHRIX_HOME'];s.env['CHRIX_HOME']=str(home)
            try:
                gs.need(s.cli('import',archive,'portable',check=False).returncode!=0 and not (home/'portable').exists(),'import without registered base succeeded')
                s.cli('distro','add',n,raw);s.cli('import',archive,'portable');meta=json.loads((home/'portable/environment.json').read_bytes());gs.need(meta['RootSha']==pin and meta['Profile']=='restricted' and not meta['Network'] and meta['Share'] is None,'imported grants/base identity')
                gs.need(gs.sha(home/'portable/overlay.ext4')==gs.sha(s.home/name/'snapshots/saved/overlay.ext4'),'imported disk bytes differ')
            finally:s.env['CHRIX_HOME']=before
            gs.need(gs.sha(raw)==pin,'upstream image changed');print('PASS',n,release,package,flush=True)
    return gs.run('distros',a.bundle,exercise,expected_inventory_sha256=a.bundle_pin)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--bundle-pin',type=gs.inventory_pin,required=True);p.add_argument('--images',type=Path,required=True);p.add_argument('--scratch',type=Path,required=True);sys.exit(main(p.parse_args()))
