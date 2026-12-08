# SPDX-License-Identifier: GPL-2.0-or-later
"""Boot identical Ubuntu root bytes and application script on two local ARM64 kernels."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
sys.path.insert(0,str(HERE.parent/'storage-refs'))
import guest_session as gs
from run import CASES, result


def main(a):
    bundle=a.bundle.resolve(strict=True);gs.verify_package(bundle,a.bundle_pin);assets=bundle/'assets';manifest=json.loads((assets/'manifest.json').read_bytes())
    ro=assets/manifest['Root'];base=assets/manifest['Initrd'];blank=assets/manifest['Blank']
    for item,key in ((ro,'Root'),(base,'Initrd'),(blank,'Blank')):gs.need(gs.sha(item)==manifest[key+'Sha'],'asset '+key)
    output=a.out_parent.resolve();gs.need(not output.is_relative_to(bundle),'output in input');output.mkdir(exist_ok=True,parents=True)
    d=Path(tempfile.mkdtemp(prefix='linux-pair-',dir=output));print('Evidence:',d,flush=True)
    ref=runpy.run_path(str(ROOT/'tools/chrix-arm64-perf.py'));cli=ref['reference'](a.archive.resolve(strict=True),d)
    gs.need(ref['tree_digest'](cli.parents[1])==ref['RELEASE_TREE'],'upstream tree mismatch')
    data=(HERE/'workflows.py').read_bytes();cpio=d/'pair.cpio';append=runpy.run_path(str(ROOT/'tools/chrix-initramfs.py'))['append']
    graphics=a.x11_assets is not None
    if graphics:
        gs.need(a.x11_pin and gs.sha(a.x11_assets)==a.x11_pin,'graphics manifest pin');m=json.loads(a.x11_assets.read_bytes());gs.need(m['RootSha']==manifest['RootSha'] and m['InitrdSha']==manifest['InitrdSha'],'different base for X11')
        blank=(a.x11_assets.parent/m['Blank']).resolve(strict=True);gs.need(gs.sha(blank)==m['BlankSha'],'graphics overlay bytes')
        entries=[('apps-init',0o100755,(HERE/'x11-reference-init.sh').read_bytes()),('display-guest.py',0o100644,(ROOT/'sdk/python/chrix_x11_guest.py').read_bytes()),('display-check.py',0o100644,(HERE/'x11_reference_guest.py').read_bytes())]
    else:entries=[('apps-init',0o100755,(HERE/'compare-init.sh').read_bytes()),('app-workflows.py',0o100644,data)]
    cpio.write_bytes(append(base.read_bytes(),entries))
    env={k:v for k,v in os.environ.items() if not k.upper().startswith(('CHRIX_','KW_','UNKERNEL_','NODE_OPTIONS','COMPLUS_','DOTNET_'))}
    env.update(CHRIX_HOME=str(d/'home'),CHRIX_RUNTIME=str(bundle/'worker'),UNKERNEL_CACHE_DIR=str(d/'cache'))
    upper=d/'overlay.ext4';shutil.copyfile(blank,upper);cmdline='console=hvc0 rdinit=/apps-init';node=shutil.which('node');gs.need(node,'need local Node for the upstream reference')
    launches={'chrix':[bundle/'chrix.exe','boot',cpio,gs.sha(cpio),cmdline,'512','jit','--arch','arm64','--offline','--lower',ro,manifest['RootSha'],'--upper',upper,'--timeout','480'],
              'unkernel':[node,cli,'--distro','none','--no-net','--disk',str(ro)+':ro','--cpus','1','--mem','512','--initrd',cpio,'--append',cmdline,'--timeout','480']}
    if graphics:
        disk=d/'reference.ext4';shutil.copyfile(blank,disk);args=launches['unkernel'];at=args.index('--cpus');args[at:at]=['--disk',disk]
    report={'bundlePin':a.bundle_pin,'reference':ref['RELEASE'],'archiveSha256':ref['ARCHIVE'],'rootSha256':gs.sha(ro),'initrdSha256':gs.sha(cpio),'workflowsSha256':hashlib.sha256(entries[-1][2]).hexdigest(),'graphicsManifestSha256':a.x11_pin if graphics else None,'backends':{}}
    for name,cmd in launches.items():
        row=report['backends'][name]={'pass':False};log=d/(name+'.log')
        try:
            with log.open('xb') as f:
                p=subprocess.run(cmd,env=env,cwd=d,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,timeout=520,creationflags=subprocess.CREATE_NO_WINDOW)
            row['exit']=p.returncode;raw=log.read_bytes().replace(b'\r',b'');row['logSha256']=gs.sha(log)
            marker=rb'^X11-SUITE-EXIT=(\d+)$' if graphics else rb'^APP-SUITE-EXIT=(\d+)$';gs.need(p.returncode==0 and re.findall(marker,raw,re.M)==[b'0'],'guest workload/exit')
            if graphics:
                xs=re.findall(rb'^X11-APP (.+)$',raw,re.M);gs.need(len(xs)==1,'missing guest GUI evidence');row['apps']=json.loads(xs[0]);gs.need(row['apps']['clientExit']==37 and (row['apps']['width'],row['apps']['height'])==(320,180),'wrong GUI result')
            else:row['apps']=result(raw,CASES)
            if name=='chrix':
                dev=[json.loads(x) for x in re.findall(rb'^\[devices\] (.+)$',raw,re.M)];gs.need(len(dev)==1 and dev[0]['machine']==183 and dev[0]['rc']==0 and dev[0]['compiled']>0 and all(t['Rejects']==0 for t in dev[0]['devices']) and b'[broker] appContainer=true capabilities=0 jobLimit=1' in raw,'Chrix execution path')
            else:gs.need(b'[host] kernel exited: halt (code 0)' in raw,'unkernel did not halt normally')
            row['pass']=True
        except (OSError,ValueError,subprocess.SubprocessError) as e:row['error']=str(e)
        print(name,row['pass'],row.get('error',''),flush=True);(d/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf8')
    gs.verify_package(bundle,a.bundle_pin);report['matched']=all(r['pass'] for r in report['backends'].values()) and report['backends']['chrix']['apps']==report['backends']['unkernel']['apps']
    (d/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf8');return 0 if report['matched'] else 1


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--bundle-pin',type=gs.inventory_pin,required=True);p.add_argument('--archive',type=Path,required=True);p.add_argument('--out-parent',type=Path,required=True);p.add_argument('--x11-assets',type=Path);p.add_argument('--x11-pin',type=gs.inventory_pin);sys.exit(main(p.parse_args()))
