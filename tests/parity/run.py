# SPDX-License-Identifier: GPL-2.0-or-later
"""Measure identical Linux ELFs per reference. WSL2 is never installed, stopped, reconfigured or rebooted."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import runpy
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'tests/storage-refs'))
import guest_session as gs

perf=runpy.run_path(str(ROOT/'tools/chrix-arm64-perf.py'))
MARKS=['PAIR-READY','PAIR-PROCESS=128:COW:PIPE:37','PAIR-CRC32=262144:c133e990']
PAIRINGS={'unkernel':('chrix-arm64','unkernel-arm64'), 'wsl2':('chrix-amd64','wsl2-amd64'), 'previous':('chrix-arm64','previous-arm64'),'previous-amd64':('chrix-amd64','previous-amd64')}


def save(path,obj):path.write_text(json.dumps(obj,indent=2)+'\n',encoding='utf8')


def trial(backend,cmd,env,path,amd64_mode='interp'):
    stamps=[];error=None
    with path.open('xb') as f, subprocess.Popen(cmd,cwd=path.parent,env=env,stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW) as p:
        def read():
            for line in p.stdout:
                moment=time.perf_counter_ns();line=line.replace(b'\r',b'')
                if line.startswith(b'PAIR-'):stamps.append((line.strip().decode(errors='replace'),moment))
                f.write(line)
        thread=threading.Thread(target=read);thread.start()
        try:code=p.wait(90)
        except subprocess.TimeoutExpired:
            p.terminate();p.wait(15);code=p.returncode;error='90 s timeout'
        thread.join(12);gs.need(not thread.is_alive(),'output pipe did not close')
    raw=path.read_bytes();wsl=backend=='wsl2-amd64';marks=[s for s,_ in stamps]
    ok=not error and code==(37 if wsl else 0) and marks==(MARKS if wsl else MARKS+['PAIR-GUEST-EXIT=37'])
    if backend.startswith(('chrix','previous-')):
        devices=re.findall(rb'^\[devices\] (.+)$',raw,re.M);v=json.loads(devices[0]) if len(devices)==1 else {}
        arm=backend.endswith('-arm64')
        want_mode='jit' if arm else amd64_mode
        ok=ok and v.get('rc')==0 and v.get('machine')==(183 if arm else 62) and v.get('mode')==want_mode and (want_mode!='jit' or v.get('compiled',0)>0) and [x['Id'] for x in v.get('devices',[])]==[3,19] and all(x['Rejects']==0 for x in v['devices']) and re.search(rb'^\[broker\] appContainer=true capabilities=0 jobLimit=1 .* exit=0\s*$',raw,re.M) is not None
    if backend=='unkernel-arm64':ok=ok and b'[host] kernel exited: halt (code 0)' in raw
    row={'backend':backend,'exit':code,'markers':marks,'valid':ok,'error':error,'log':path.name,'logSha256':gs.sha(path)}
    if ok:
        row['ms']={name:(stamps[i+1][1]-stamps[i][1])/1e6 for i,name in enumerate(('forkPipeCow128','crc32_256KiB'))}
    return row


def paired(rows,labels):
    left,right=labels;out={};good=[r for r in rows if r['backend'] in labels]
    if not all(r['valid'] for r in good):return None
    for field in ('forkPipeCow128','crc32_256KiB'):
        times=[[r['ms'][field] for r in good if r['backend']==k and r['round']>0] for k in labels]
        if not times[0] or len(times[0])!=len(times[1]) or min(times[0]+times[1])<=0:return None
        p95=lambda a:sorted(a)[math.ceil(.95*len(a))-1]
        x,y=times;ratios=[l/r for l,r in zip(x,y)];rng=random.Random(20261208)
        mids=sorted(statistics.median(rng.choices(ratios,k=len(ratios))) for _ in range(10001))
        out[field]={k:{'p50Ms':statistics.median(a),'p95Ms':p95(a)} for k,a in zip(labels,times)}
        out[field].update(p50Ratio=statistics.median(x)/statistics.median(y),p95Ratio=p95(x)/p95(y),pairedMedian95=[mids[250],mids[9750]])
    return out


def main(a):
    root=a.inputs.resolve(strict=True);bundle=a.bundle.resolve(strict=True)
    gs.verify_package(bundle,a.bundle_pin)
    raw=(root/'inputs.json').read_bytes();gs.need(hashlib.sha256(raw).hexdigest()==a.input_pin,'fixture manifest digest')
    m=json.loads(raw);gs.need(m['zig']=='0.16.0' and set(m['targets'])=={'arm64','amd64'},'fixture version')
    for n in ('probe.c','init.c','entry.S','sys.h','build.py'):gs.need(gs.sha(Path(__file__).with_name(n))==m['sources'][n],'fixture source: '+n)
    for isa in ('arm64','amd64'):
        for n in ('init','probe','initrd.cpio'):gs.need(gs.sha(root/isa/n)==m['targets'][isa][n],isa+'/'+n)
    output=(ROOT/'.work/parity') if a.out_parent is None else a.out_parent.resolve()
    gs.need(not output.is_relative_to(bundle) and not output.is_relative_to(root),'output overlaps an input')
    output.mkdir(parents=True,exist_ok=True);d=Path(tempfile.mkdtemp(prefix='pairs-',dir=output));print('Evidence:',d,flush=True)
    env={k:v for k,v in os.environ.items() if not k.upper().startswith(('CHRIX_','KW_','UNKERNEL_','NODE_OPTIONS','COMPLUS_','DOTNET_'))}
    env.update(CHRIX_RUNTIME=str(bundle/'worker'),CHRIX_HOME=str(d/'home'),UNKERNEL_CACHE_DIR=str(d/'reference-cache'))
    opts='console=hvc0 rdinit=/init';commands={};envs={}
    report={'classification':'development; same ELF per reference; not startup/memory or whole-product acceptance','pairs':a.pairs,
            'host':{'windowsBuild':sys.getwindowsversion().build,'logicalProcessors':os.cpu_count(),'exclusive':False},
            'inputSha256':a.input_pin,'bundleSha256':a.bundle_pin,'amd64Mode':a.amd64_mode,'targets':m['targets'],'references':{},'rows':[]}
    for ref in a.reference:
        left,right=PAIRINGS[ref];isa=left.split('-')[1];cpio=root/isa/'initrd.cpio'
        commands[left]=[bundle/'chrix.exe','boot',cpio,m['targets'][isa]['initrd.cpio'],opts,'256','jit' if isa=='arm64' else a.amd64_mode,'--arch',isa,'--offline','--timeout','60']
        if ref=='wsl2':
            wsl=shutil.which('wsl');gs.need(wsl and a.distro,'provide an existing running WSL2 distro')
            def capture(*args):return subprocess.check_output([wsl,*args],env=env,timeout=20)
            running=capture('--list','--running','--quiet').decode('utf-16-le').replace('\x00','').lstrip('\ufeff').splitlines()
            gs.need(a.distro in {s.strip() for s in running},'start the intended WSL2 distro separately; this collector does not change its lifecycle')
            listing=capture('--list','--verbose').decode('utf-16-le').replace('\x00','')
            gs.need(re.search(r'^\s*\*?\s*'+re.escape(a.distro)+r'\s+\S+\s+2\s*$',listing,re.M),'not a WSL2 distribution')
            head=['-d',a.distro,'--exec'];version=capture(*head,'uname','-mr').decode().strip()
            gs.need('WSL2' in version.upper() and version.endswith('x86_64'),'expected native x86-64 WSL2')
            path=capture(*head,'wslpath','-a',str(root/'amd64/probe')).decode().strip()
            gs.need(capture(*head,'sha256sum','--',path).decode().split()[0]==m['targets'][isa]['probe'],'WSL input differs')
            commands[right]=[wsl,*head,path];report['references'][ref]={'version':capture('--version').decode('utf-16-le').splitlines()[0],'kernel':version,'distro':a.distro,'warmDistribution':True}
        elif ref in ('previous','previous-amd64'):
            gs.need(len(a.reference)==1 and a.previous_bundle and a.previous_pin,'compare prior worker separately with its independently supplied pin')
            old=a.previous_bundle.resolve(strict=True);gs.verify_package(old,a.previous_pin)
            oldinv,newinv=[json.loads((b/'inventory.json').read_bytes()) for b in (old,bundle)]
            gs.need(oldinv.keys()==newinv.keys() and {k for k in oldinv if oldinv[k]!=newinv[k]}=={'worker/Chrix.Worker.exe'},'expected just a worker change')
            commands[right]=[old/'chrix.exe',*commands[left][1:]];envs[right]={**env,'CHRIX_RUNTIME':str(old/'worker')};report['references'][ref]={'bundleSha256':a.previous_pin,'onlyChangedFile':'worker/Chrix.Worker.exe'}
        else:
            gs.need(a.archive,'--archive is required for the unkernel reference');node=shutil.which('node');gs.need(node,'local Node required')
            cli=perf['reference'](a.archive.resolve(strict=True),d);gs.need(perf['tree_digest'](cli.parents[1])==perf['RELEASE_TREE'],'reference tree digest')
            commands[right]=[node,cli,'--cpus','1','--mem','256','--no-net','--distro','none','--initrd',cpio,'--append',opts,'--timeout','60']
            report['references'][ref]={'release':perf['RELEASE'],'archiveSha256':perf['ARCHIVE'],'node':subprocess.check_output([node,'--version'],text=True).strip()}
    order=list(a.reference);save(d/'report.json',report)
    for n in range(a.pairs+1):
        for ref in order if n%2==0 else reversed(order):
            names=PAIRINGS[ref];names=names if (n+order.index(ref))%2==0 else names[::-1]
            for backend in names:
                try:row=trial(backend,commands[backend],envs.get(backend,env),d/f'{n:02d}-{backend}.log',a.amd64_mode)
                except (OSError,ValueError,subprocess.SubprocessError) as exc:row={'backend':backend,'valid':False,'error':str(exc)}
                row['round']=n;report['rows'].append(row);save(d/'report.json',report);print(n,backend,row['valid'],row.get('ms',''),flush=True)
        if any(not r['valid'] for r in report['rows']):break  # retain the full failing round; do not silently retry
    report['completeRounds']=len(report['rows'])//len(commands)
    report['summary']={r:paired(report['rows'],PAIRINGS[r]) if report['completeRounds']==a.pairs+1 else None for r in order}
    gs.verify_package(bundle,a.bundle_pin)
    if 'previous' in order or 'previous-amd64' in order:gs.verify_package(old,a.previous_pin)
    save(d/'report.json',report)
    return int(not all(report['summary'].values()))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--reference',choices=tuple(PAIRINGS),nargs='+',required=True);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--bundle-pin',type=gs.inventory_pin,required=True);p.add_argument('--inputs',type=Path,required=True);p.add_argument('--input-pin',type=gs.inventory_pin,required=True);p.add_argument('--archive',type=Path);p.add_argument('--distro');p.add_argument('--previous-bundle',type=Path);p.add_argument('--previous-pin',type=gs.inventory_pin);p.add_argument('--amd64-mode',choices=('interp','jit'),default='interp');p.add_argument('--pairs',type=int,choices=range(1,51),default=10);p.add_argument('--out-parent',type=Path);a=p.parse_args()
    if len(set(a.reference))!=len(a.reference):p.error('duplicate reference')
    sys.exit(main(a))
