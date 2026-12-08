# SPDX-License-Identifier: GPL-2.0-or-later
"""Actual streamed file transfers; both ends are fresh and the delivered CLI and worker stay unchanged."""
import argparse
import concurrent.futures
import hashlib
import json
from pathlib import Path
import random
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'storage-refs'))
import guest_session as gs


def exercise(s):
    name='large-files';s.cli('create',name,'restricted','--offline');items=[(s.dir/'archive.bin','/root/archive.bin',random.Random(517).randbytes(2*1024*1024+19)),(s.dir/'second.bin','/root/second.bin',random.Random(619).randbytes(131077)),(s.dir/'empty.bin','/root/empty.bin',b'')]
    for p,_,b in items:p.write_bytes(b)
    def check_receipt(reply,b):r=json.loads(reply.stdout);gs.need(r['bytes']==len(b) and r['sha256']==hashlib.sha256(b).hexdigest(),'transfer receipt')
    def upload(it):p,guest,b=it;check_receipt(s.cli('upload',name,p,guest,timeout=360),b)
    def download(it):
        p,guest,b=it;dest=p.with_suffix('.out');check_receipt(s.cli('download',name,guest,dest,timeout=360),b);gs.need(dest.read_bytes()==b,'host bytes differ')
    with s.boot(name,'jit'):
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:list(pool.map(upload,items))
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:list(pool.map(download,items))
        for p,guest,b in items:
            gs.need(s.cli('upload',name,p,guest,check=False).returncode!=0,'overwrote guest file');gs.need(s.cli('download',name,guest,p,check=False).returncode!=0 and p.read_bytes()==b,'overwrote host file')
            gs.need(s.command(name,'sha256sum '+guest).stdout.split()[0].decode()==hashlib.sha256(b).hexdigest(),'guest data changed')
        target=s.dir/'absent.out';gs.need(s.cli('download',name,'/root/file-does-not-exist',target,check=False).returncode!=0 and not target.exists() and not list(s.dir.glob('.chrix-part-*')),'failed download published or leaked stage')
        gs.need(s.command(name,'printf alive').stdout==b'alive','session lost after refusals');s.report['sizes']=[len(b) for _,_,b in items];s.report['noOverwrite']=True


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--bundle-pin',type=gs.inventory_pin,required=True);p.add_argument('--out-parent',type=Path,required=True);a=p.parse_args();gs.PRIVATE=a.out_parent.resolve();sys.exit(gs.run('files',a.bundle,exercise,expected_inventory_sha256=a.bundle_pin))
