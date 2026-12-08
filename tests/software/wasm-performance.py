# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare matched Node/Wasm backends on the same static ARM64 ELF, not the Windows PE path."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import random
import runpy
import shutil
import statistics
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2];helpers=runpy.run_path(str(ROOT/'tools/chrix-arm64-perf.py'));sha=helpers['sha'];need=helpers['need']
MARKS=['PAIR-READY','PAIR-PROCESS=128:COW:PIPE:37','PAIR-CRC32=262144:c133e990','PAIR-GUEST-EXIT=37']
def main(a):
    need(sha(a.kernel)==a.kernel_pin and sha(a.cpio)=='feb960b720530f9ccf7804a92c8c2b8ffce29c5520bb53564f129bf50a16cd72','input digest');a.out.mkdir(exist_ok=True,parents=True);d=Path(tempfile.mkdtemp(prefix='wasm-pairs-',dir=a.out.resolve()));cli=helpers['reference'](a.archive.resolve(),d);need(helpers['tree_digest'](cli.parents[1])==helpers['RELEASE_TREE'],'reference mismatch');node=shutil.which('node');need(node,'Node required')
    identity=subprocess.check_output([node,'--input-type=module','-e',"import{readFile}from'node:fs/promises';const m=await WebAssembly.compile(await readFile(process.argv[1]));console.log(WebAssembly.Module.exports(m).some(x=>x.name==='chrix_web_abi'));",a.kernel.resolve()],text=True).strip();need(identity=='true','not a Chrix guest CPU')
    raw={'classification':'Node/Wasm development comparison, not an exclusive host window','reference':helpers['RELEASE'],'kernelSha256':a.kernel_pin,'cpioSha256':sha(a.cpio),'node':subprocess.check_output([node,'--version'],text=True).strip(),'rows':[]};print('Evidence:',d,flush=True)
    env={k:v for k,v in os.environ.items() if not k.upper().startswith(('NODE_OPTIONS','KW_','CHRIX_','UNKERNEL_'))};env['UNKERNEL_CACHE_DIR']=str(d/'cache')
    for i in range(a.pairs+1):
        for name in (('chrix','reference') if i%2==0 else ('reference','chrix')):
            cmd=[node,cli];cmd+=(['--kernel',a.kernel.resolve()] if name=='chrix' else []);cmd+=['--distro','none','--no-net','--cpus','1','--mem','256','--initrd',a.cpio.resolve(),'--append','console=hvc0 rdinit=/init','--timeout','45'];
            # Shared marker/host clock discipline. Distinct intermediate marks have their own times.
            import threading,time
            stamps=[];log=d/f'{i:02d}-{name}.log'
            with log.open('xb') as f,subprocess.Popen(cmd,cwd=d,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0)) as p:
                def read():
                    for line in p.stdout:
                        tick=time.perf_counter_ns();f.write(line);s=line.strip()
                        if s.startswith(b'PAIR-'):stamps.append((s.decode(),tick))
                thread=threading.Thread(target=read);thread.start()
                try:rc=p.wait(65)
                except subprocess.TimeoutExpired:p.terminate();p.wait(12);rc=124
                thread.join(5);need(not thread.is_alive(),'console not closed')
            valid=rc==0 and [s for s,_ in stamps]==MARKS and b'[host] kernel exited: halt (code 0)' in log.read_bytes();row={'backend':name,'round':i,'valid':valid,'logSha256':sha(log),'exit':rc}
            if valid:row['ms']={k:(stamps[j+1][1]-stamps[j][1])/1e6 for j,k in enumerate(('forkPipeCow128','crc32_256KiB'))}
            raw['rows'].append(row);(d/'report.json').write_text(json.dumps(raw,indent=2)+'\n');need(valid,'incorrect guest result')
    raw['summary']={}
    for work in ('forkPipeCow128','crc32_256KiB'):
        def vals(k):return [r['ms'][work] for r in raw['rows'] if r['round'] and r['backend']==k]
        x,y=vals('chrix'),vals('reference');ratios=[c/r for c,r in zip(x,y)];rng=random.Random(10);ci=sorted(statistics.median(rng.choices(ratios,k=len(ratios))) for _ in range(10001));p95=lambda v:sorted(v)[math.ceil(len(v)*.95)-1]
        raw['summary'][work]={'chrixMs':{'p50':statistics.median(x),'p95':p95(x)},'referenceMs':{'p50':statistics.median(y),'p95':p95(y)},'p50Ratio':statistics.median(x)/statistics.median(y),'pairedMedianCI95':[ci[250],ci[9750]]}
    (d/'report.json').write_text(json.dumps(raw,indent=2)+'\n');print(json.dumps(raw['summary']))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','cpio','archive','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--kernel-pin',required=True);p.add_argument('--pairs',type=int,default=10,choices=range(1,51));main(p.parse_args())
