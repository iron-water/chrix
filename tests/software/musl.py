# SPDX-License-Identifier: GPL-2.0-or-later
"""Boot Alpine x86_64 using the Windows C# CPU. Guest output, child status, ISA and shutdown must all agree."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'storage-refs'));import guest_session as gs
def main(a):
    b=a.bundle.resolve(strict=True);img=a.image.resolve(strict=True);gs.verify_package(b,a.bundle_pin);gs.need(gs.sha(img)==a.image_pin,'wrong initramfs');runtime=a.runtime.resolve(strict=True) if a.runtime else b/'worker'
    a.out.mkdir(exist_ok=True,parents=True);d=Path(tempfile.mkdtemp(prefix='musl-',dir=a.out.resolve()));print('Evidence:',d,flush=True);log=d/'guest.log'
    seconds=360 if a.jq else 90;env={**os.environ,'CHRIX_HOME':str(d/'home'),'CHRIX_RUNTIME':str(runtime)};args=[b/'chrix.exe','boot',img,a.image_pin,'console=hvc0 rdinit=/init'+(' chrix.x64-decode=1' if a.diagnose else ''),'256','interp','--arch','amd64','--offline','--timeout',str(seconds)]
    with log.open('xb') as f:r=subprocess.run(args,stdout=f,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,env=env,cwd=d,timeout=seconds+30,creationflags=subprocess.CREATE_NO_WINDOW)
    raw=log.read_bytes().replace(b'\r',b'');markers=([b'AMD64-XM vector=19 divide-by-zero frame-edit retry=inf'] if a.xm else [b'{"names":["pear","pea"],"total":14}',b'ALPINE-JQ-WORK-PASS'] if a.jq else [b'ALPINE:3.24.4:x86_64',b'apple 4',b'orange 12',b'ALPINE-MUSL-WORK-PASS'])+[b'CHRIX-AMD64-SHELL-EXIT=037'];rows=raw.splitlines();dev=re.findall(rb'^\[devices\] (.+)$',raw,re.M);v=json.loads(dev[0]) if len(dev)==1 else {};ok=bool([x for x in rows if x in markers]==markers and r.returncode==0 and v.get('machine')==62 and v.get('rc')==0 and v.get('mode')=='interp' and b'unhandled trap' not in raw and re.search(rb'^\[broker\] appContainer=true capabilities=0 jobLimit=1 .* exit=0$',raw,re.M));gs.verify_package(b,a.bundle_pin)
    print('\n'.join(k.decode(errors='replace') for k in rows if k in markers or any(x in k for x in (b'x64-decode',b'unhandled trap',b'Invalid system call',b'SHELL-EXIT',b'sh:',b'chrix:'))),flush=True)
    managed=runtime/'Chrix.Worker.dll';(d/'report.json').write_text(json.dumps(dict(passed=ok,workerExit=r.returncode,workerSha256=gs.sha(runtime/'Chrix.Worker.exe'),workerAssemblySha256=gs.sha(managed) if managed.is_file() else None,developmentRuntimeOverride=bool(a.runtime),bundleSha256=a.bundle_pin,imageSha256=a.image_pin,logSha256=gs.sha(log)),indent=2)+'\n');return int(not ok)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('bundle','image','out'):p.add_argument('--'+k,type=Path,required=True)
    for k in ('bundle-pin','image-pin'):p.add_argument('--'+k,type=gs.inventory_pin,required=True)
    p.add_argument('--runtime',type=Path,help='explicit private development worker (not a package acceptance)');p.add_argument('--diagnose',action='store_true');m=p.add_mutually_exclusive_group();m.add_argument('--jq',action='store_true',help='require the original package-manager and JSON application workflow');m.add_argument('--xm',action='store_true',help='real x86 SIMD exception/signal frame and retry');sys.exit(main(p.parse_args()))
