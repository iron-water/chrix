# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify real distribution binary output, positive and negative exits as well as a clean x64 shutdown."""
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
    b=a.bundle.resolve(strict=True);cpio=a.image.resolve(strict=True);gs.verify_package(b,a.bundle_pin);gs.need(gs.sha(cpio)==a.image_pin,'initrd mismatch');parent=a.out_parent.resolve();gs.need(not parent.is_relative_to(b),'output in bundle');parent.mkdir(exist_ok=True,parents=True)
    d=Path(tempfile.mkdtemp(prefix='amd64-apps-',dir=parent));env={**os.environ,'CHRIX_RUNTIME':str(b/'worker'),'CHRIX_HOME':str(d/'home')};log=d/'guest.log'
    with log.open('xb') as f:p=subprocess.run([b/'chrix.exe','boot',cpio,a.image_pin,'console=hvc0 rdinit=/init','256','interp','--arch','amd64','--offline','--timeout','90'],env=env,cwd=d,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,timeout=125,creationflags=subprocess.CREATE_NO_WINDOW)
    raw=log.read_bytes().replace(b'\r',b'');lines=raw.splitlines();expected=[b'KLIBC '+c+b' ok' for c in (b'true',b'false',b'cat',b'mkdir',b'shell',b'ls',b'missing')]+[b'KLIBC SUITE PASS'];good=[x for x in lines if x.startswith(b'KLIBC ')]==expected
    devices=re.findall(rb'^\[devices\] (.+)$',raw,re.M);v=json.loads(devices[0]) if len(devices)==1 else {}
    ok=bool(good and p.returncode==0 and v.get('rc')==0 and v.get('machine')==62 and v.get('mode')=='interp' and b'Ubuntu original amd64 cat bytes' in lines and b'shell-saved' in lines and b'/missing-file: No such file or directory' in lines and re.search(rb'^-\S+\s+\d+\s+0\s+0\s+12 b$',raw,re.M) and re.search(rb'^\[broker\] appContainer=true capabilities=0 jobLimit=1 .* exit=0$',raw,re.M))
    gs.verify_package(b,a.bundle_pin);(d/'report.json').write_text(json.dumps({'ok':ok,'bundleSha256':a.bundle_pin,'imageSha256':a.image_pin,'logSha256':gs.sha(log),'workerExit':p.returncode,'expectedCases':[v.decode() for v in expected]},indent=2)+'\n');print('PASS' if ok else 'FAIL',d);return int(not ok)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--bundle-pin',type=gs.inventory_pin,required=True);p.add_argument('--image',type=Path,required=True);p.add_argument('--image-pin',type=gs.inventory_pin,required=True);p.add_argument('--out-parent',type=Path,required=True);sys.exit(main(p.parse_args()))
