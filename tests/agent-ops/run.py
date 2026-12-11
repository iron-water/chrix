# SPDX-License-Identifier: GPL-2.0-or-later
"""Measure the frozen agent CLI exam end to end in a booted guest and in an already
running WSL2 reference. One operation is one host->guest invocation, timed on the
same host monotonic clock; boot, fixture preparation and tool installation are not
measured. The fixture and every expected output are pinned by inputs.json, so a
changed workload or a drifted oracle is a hard failure, not a new baseline.

Freeze the oracle once from the reference, then review the inputs.json diff:

    python -B tests/agent-ops/run.py --freeze inputs.json --distro Ubuntu-26.04

Collect an interleaved A/B sample with an independently pinned package:

    python -B tests/agent-ops/run.py --bundle $bundle --bundle-pin $pin `
      --input-pin $inputPin --distro Ubuntu-26.04 --pairs 8
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'tests/storage-refs'))
import guest_session as gs

HERE=Path(__file__).resolve().parent
FIXTURE='agent-ops'
SCHEMA=1
# Each entry is a workload an agent runs many times a day. argv is executed
# directly (no host shell); sh -c appears only where a pipeline is the workload.
OPS=[
    {'name':'grep-tree','timeout':60,
     'argv':['/bin/sh','-c',"LC_ALL=C grep -rn --include='*.c' chrix_needle src | LC_ALL=C sort"]},
    {'name':'find-count','timeout':60,
     'argv':['/bin/sh','-c',"find src -type f -name '*.c' | wc -l"]},
    {'name':'awk-tally','timeout':60,
     'argv':['/usr/bin/awk','-f','tools/tally.awk','src/index.txt']},
    {'name':'shell-loop','timeout':60,
     'argv':['/bin/sh','-c','i=0; s=0; while [ $i -lt 2000 ]; do s=$((s+i)); i=$((i+1)); done; printf \'%s\\n\' "$s"']},
    {'name':'python-scan','timeout':90,
     'argv':['/usr/bin/python3','-c','import hashlib,pathlib;d=[hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(pathlib.Path("src").rglob("*.c"))];print(len(d),sum(map(len,d)))']},
    {'name':'git-status','timeout':60,'requires':'/usr/bin/git',
     'argv':['/usr/bin/git','status','--porcelain']},
    {'name':'git-log','timeout':60,'requires':'/usr/bin/git',
     'argv':['/usr/bin/git','log','--format=%H %s']},
    {'name':'git-diff','timeout':60,'requires':'/usr/bin/git',
     'argv':['/usr/bin/git','diff']},
]
PROBES=[['/usr/bin/uname','-r'],['/usr/bin/grep','--version'],['/usr/bin/python3','--version']]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def save(path,obj):
    Path(path).write_text(json.dumps(obj,indent=2)+'\n',encoding='utf-8')


def p95(values):
    return sorted(values)[math.ceil(.95*len(values))-1]


def bootstrap_median_ci(values,seed):
    rng=random.Random(seed);samples=sorted(statistics.median(rng.choices(values,k=len(values))) for _ in range(10001))
    return [samples[250],samples[9750]]


def wsl_path(path):
    out=subprocess.run(['wsl','-d',DISTRO,'--exec','wslpath','-a',str(path)],capture_output=True,text=True,timeout=60)
    gs.need(out.returncode==0,'wslpath failed: '+out.stderr[-200:])
    return out.stdout.strip()


def wsl(*argv,timeout=180):
    return subprocess.run(['wsl','-d',DISTRO,*argv],capture_output=True,timeout=timeout,
                          creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))


def prepare_in_reference(script,directory):
    return wsl('--exec','/bin/sh',wsl_path(script),directory)


def require_running_wsl():
    gs.need(shutil.which('wsl'),'wsl.exe is required for the reference and must not be started by this collector')
    listing=subprocess.run(['wsl','--list','--running','--quiet'],capture_output=True,timeout=60).stdout
    running={x.strip() for x in listing.decode('utf-16-le').replace('\x00','').lstrip('\ufeff').splitlines() if x.strip()}
    gs.need(DISTRO in running,f'start {DISTRO} separately; this collector never changes its lifecycle')
    verbose=subprocess.run(['wsl','--list','--verbose'],capture_output=True,timeout=60).stdout.decode('utf-16-le').replace('\x00','')
    gs.need(re.search(r'^\s*\*?\s*'+re.escape(DISTRO)+r'\s+\S+\s+2\s*$',verbose,re.M),'the reference must be a WSL2 distribution')
    probe=wsl('--exec','uname','-mr')
    gs.need(probe.returncode==0,'reference probe failed')
    version=probe.stdout.decode().strip()
    gs.need('WSL2' in version.upper() and version.endswith('x86_64'),'expected a native x86-64 WSL2 kernel: '+version)


def prepare_summary(stdout):
    return [line for line in stdout.decode(errors='replace').splitlines() if line.startswith(('git=','files='))]


def freeze(a):
    require_running_wsl()
    script=(HERE/'prepare.sh').resolve(strict=True)
    directory=f'/tmp/{FIXTURE}-freeze-{os.getpid()}'
    out=prepare_in_reference(script,directory)
    gs.need(out.returncode==0,'prepare.sh failed in the reference: '+out.stderr.decode(errors='replace')[-400:])
    summary=prepare_summary(out.stdout)
    gs.need(summary and summary[-1].startswith('files='),'prepare.sh did not print its summary')
    ops=[]
    for op in OPS:
        r=wsl('--cd',directory,'--exec',*op['argv'],timeout=op['timeout']+30)
        gs.need(r.returncode==0,f'{op["name"]}: exit {r.returncode}: {r.stderr.decode(errors="replace")[-300:]}')
        gs.need(len(r.stdout)>0,f'{op["name"]}: empty output is not a usable oracle')
        ops.append({**op,'cwd':'.','expect':{'sha256':sha(r.stdout),'bytes':len(r.stdout),'exit':r.returncode}})
    probes=[{'argv':p,'stdout':wsl('--exec',*p).stdout.decode(errors='replace')} for p in PROBES]
    manifest={'version':SCHEMA,'fixture':FIXTURE,
              'prepare':{'file':'prepare.sh','sha256':sha(script.read_bytes()),'summary':summary},
              'ops':ops,'probes':probes,
              'classification':'development diagnostic; host->guest latency of agent CLI operations, not a whole-product certificate'}
    save(a.freeze,manifest)
    wsl('--exec','rm','-rf',directory)
    print('Frozen oracle:',a.freeze,'; inputs pin',sha(Path(a.freeze).read_bytes()),flush=True)
    return 0


def verified_inputs(path,pin):
    raw=Path(path).read_bytes()
    gs.need(sha(raw)==pin,'inputs.json digest does not match --input-pin')
    m=json.loads(raw)
    gs.need(m.get('version')==SCHEMA and m.get('fixture')==FIXTURE,'unexpected fixture manifest')
    gs.need(m['prepare']['sha256']==sha((HERE/'prepare.sh').read_bytes()),'prepare.sh changed since the oracle was frozen')
    gs.need([{k:o[k] for k in ('name','argv','timeout')} for o in m['ops']]==
            [{k:o[k] for k in ('name','argv','timeout')} for o in OPS],'the workload table changed since the oracle was frozen')
    return m


def tools(a):
    out=[]
    for spec in a.tool or ():
        name,_,path=spec.partition('=')
        p=Path(path).resolve(strict=True)
        out.append({'name':name,'path':p,'sha256':gs.sha(p)})
    return out


def chrix_command(exe,name,argv,timeout):
    return [str(exe),'run',name,'--cwd',f'/{FIXTURE}','--timeout',str(timeout),'--',*argv]


def invoke(cmd,cwd,timeout,env=None):
    start=time.perf_counter_ns()
    p=subprocess.run(cmd,cwd=cwd,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout)
    return p.returncode,p.stdout,p.stderr,(time.perf_counter_ns()-start)/1e6


def measure(backend,cmd,cwd,op,expect,env=None):
    try:
        code,out,err,ms=invoke(cmd,cwd,op['timeout']+180,env)
    except subprocess.TimeoutExpired:
        return {'backend':backend,'op':op['name'],'valid':False,'error':'host timeout'}
    row={'backend':backend,'op':op['name'],'exit':code,'ms':round(ms,3),'bytes':len(out),'sha256':sha(out),
         'stderrSha256':sha(err)}
    row['valid']=code==expect['exit'] and row['sha256']==expect['sha256'] and row['bytes']==expect['bytes']
    if not row['valid']:
        row['error']=f"exit {code}, {len(out)} bytes, sha256 {row['sha256']}"
        row['stderr']=err[:300].decode(errors='replace')
    return row


def classify(rows,ops,measured):
    summary={}
    for op in ops:
        name=op['name']
        pair=[r for r in rows if r['op']==name and r['round']>0 and r['backend'] in measured]
        if set(r['backend'] for r in pair)!=set(measured):continue
        if not all(r['valid'] for r in pair):summary[name]={'valid':False};continue
        times={b:[r['ms'] for r in pair if r['backend']==b] for b in measured}
        ratios=[l/r for l,r in zip(times['chrix'],times['wsl2'])]
        summary[name]={'valid':True,
                       'samples':len(times['chrix']),
                       'chrix':{'p50Ms':statistics.median(times['chrix']),'p95Ms':p95(times['chrix'])},
                       'wsl2':{'p50Ms':statistics.median(times['wsl2']),'p95Ms':p95(times['wsl2'])},
                       'p50Ratio':statistics.median(times['chrix'])/statistics.median(times['wsl2']),
                       'p95Ratio':p95(times['chrix'])/p95(times['wsl2']),
                       'pairedMedian95':bootstrap_median_ci(ratios,20261210)}
    return summary


def result_summary(summary):
    oks=[v['p50Ratio'] for v in summary.values() if v.get('valid')]
    return {'measuredOps':len(oks),'geomeanP50Ratio':math.exp(sum(map(math.log,oks))/len(oks)) if oks else None}


def collect(a):
    bundle=a.bundle.resolve(strict=True)
    pin=gs.verify_package(bundle,a.bundle_pin)
    inputs=verified_inputs(a.inputs,a.input_pin)
    installs=tools(a)
    require_running_wsl()
    amd64=bundle/'assets/amd64/manifest.json'
    gs.need(amd64.is_file(),'this exam needs the native amd64 assets')
    output=(ROOT/'.work/agent-ops') if a.out_parent is None else a.out_parent.resolve()
    gs.need(not output.is_relative_to(bundle),'output must stay outside the package')
    output.mkdir(parents=True,exist_ok=True)
    d=Path(tempfile.mkdtemp(prefix='ops-',dir=output));print('Evidence:',d,flush=True)
    env={k:v for k,v in os.environ.items() if not k.upper().startswith(('CHRIX_','KW_','UNKERNEL_','DOTNET_'))}
    env['CHRIX_HOME']=str(d/'home')
    exe=bundle/'chrix.exe'
    report={'schema':SCHEMA,'classification':inputs['classification'],'bundleSha256':pin,'inputSha256':a.input_pin,
            'pairs':a.pairs,'guest':{},'rows':[],'summary':{},'skipped':{},'tools':[{'name':t['name'],'sha256':t['sha256']} for t in installs],
            'host':{'windowsBuild':sys.getwindowsversion().build,'logicalProcessors':os.cpu_count(),'exclusive':False}}
    def cli(*args,check=True,timeout=200):
        p=subprocess.run([str(exe),*args],cwd=d,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout,
                         creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        if check:gs.need(p.returncode==0,f'{args[0]}: exit {p.returncode}: {p.stderr[-400:]!r}')
        return p
    script=(HERE/'prepare.sh').resolve(strict=True)
    name='ops';log=(d/'1-start.log').open('xb');proc=None;t0=time.monotonic()
    try:
        cli('create',name,'restricted','--arch','amd64','--offline')
        proc=subprocess.Popen([str(exe),'start',name,'jit'],cwd=d,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,
                              creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        end=time.monotonic()+a.boot_seconds;ready=False
        while time.monotonic()<end and proc.poll() is None:
            r=cli('run',name,'--timeout','8','--','/usr/bin/readlink','/proc/1/exe',check=False,timeout=60)
            if r.returncode==0:ready=True;break
            time.sleep(1)
        gs.need(ready,'the amd64 guest did not become reachable')
        report['guest']['bootSeconds']=round(time.monotonic()-t0,2)
        gs.need(cli('run',name,'--','/usr/bin/uname','-m').stdout==b'x86_64\n','expected x86_64')
        cli('upload',name,str(script),f'/{FIXTURE}-prepare.sh')
        prep=cli('run',name,'--timeout','120','--','/bin/sh',f'/{FIXTURE}-prepare.sh',f'/{FIXTURE}')
        report['guest']['prepare']=prepare_summary(prep.stdout)
        gs.need(any(x.startswith('files=') for x in report['guest']['prepare']),'guest fixture preparation failed')
        guest_git=[x for x in report['guest']['prepare'] if x.startswith('git=')]
        report['guest']['git']=guest_git[0][4:] if guest_git else 'absent'
        for t in installs:
            gs.need(cli('pkg',name,'install-local',str(t['path']),timeout=300).returncode==0,f'installing pinned {t["name"]} failed')
        report['probes']={}
        for probe in inputs['probes']:
            r=cli('run',name,'--timeout','60','--',*probe['argv'],check=False)
            report['probes'][' '.join(probe['argv'])]=r.stdout.decode(errors='replace').strip().splitlines()[:1]
        reference_dir=f'/tmp/{FIXTURE}-{a.input_pin[:8]}-{os.getpid()}'
        out=prepare_in_reference(script,reference_dir)
        gs.need(out.returncode==0,'prepare.sh failed in the reference: '+out.stderr.decode(errors='replace')[-400:])
        report['reference']={'distro':DISTRO,'prepare':prepare_summary(out.stdout),
                             'kernel':wsl('--exec','uname','-mr').stdout.decode().strip()}
        gs.need(report['reference']['prepare'][-1].split('=')[1]==report['guest']['prepare'][-1].split('=')[1],
                'the two sides did not build the same number of fixture files')
        reference_git=[x for x in report['reference']['prepare'] if x.startswith('git=')]
        report['reference']['git']=reference_git[0][4:] if reference_git else 'absent'
        if report['guest']['git']!='absent' and report['reference']['git']!='absent':
            gs.need(report['guest']['git']==report['reference']['git'],'both sides must build the same fixture HEAD')
        measured=['chrix','wsl2']
        skipped={}
        for op in inputs['ops']:
            if op.get('requires') and report['guest']['git']=='absent':
                skipped[op['name']]='guest image has no '+op['requires']+'; supply --tool '+op['requires'].rsplit('/',1)[-1]+'=FILE.deb'
        report['skipped']=skipped
        live=[op for op in inputs['ops'] if op['name'] not in skipped]
        for n in range(a.pairs+1):
            for index,op in enumerate(live):
                order=measured if (n+index)%2==0 else measured[::-1]
                for backend in order:
                    if backend=='chrix':
                        row=measure(backend,chrix_command(exe,name,op['argv'],op['timeout']),d,op,op['expect'],env)
                    else:
                        row=measure(backend,['wsl','-d',DISTRO,'--cd',reference_dir,'--exec',*op['argv']],None,op,op['expect'])
                    row['round']=n;report['rows'].append(row);save(d/'report.json',report)
                    print(n,op['name'],backend,row['valid'],row['ms'],flush=True)
            if any(not r['valid'] for r in report['rows']):break  # keep the whole failing round, never retry quietly
        report['completeRounds']=len(report['rows'])//(len(live)*len(measured))
        report['summary']=classify(report['rows'],live,measured) if report['completeRounds']==a.pairs+1 else {}
        report['result']=result_summary(report['summary'])
        gs.verify_package(bundle,a.bundle_pin)
        report['complete']=not report['skipped']
        report['passed']=bool(report['summary']) and all(v.get('valid') for v in report['summary'].values())
        report['status']='pass' if report['passed'] and report['complete'] else 'partial' if report['passed'] else 'fail'
    except Exception as e:
        report.update(passed=False,status='fail',error=str(e))
    finally:
        try:
            if proc is not None and proc.poll() is None:
                cli('stop',name,check=False,timeout=300);proc.wait(60)
        except (OSError,subprocess.SubprocessError,ValueError):pass
        finally:
            if proc is not None and proc.poll() is None:proc.terminate();proc.wait(20)
            log.close()
            raw=(d/'1-start.log').read_bytes() if (d/'1-start.log').is_file() else b''
            report['guest']['logSha256']=sha(raw);report['guest']['workerExit']=None if proc is None else proc.returncode
            report['guest']['unhandledTrap']=b'unhandled trap' in raw
            if not report['guest']['unhandledTrap'] and report['guest']['workerExit'] is not None and report['guest']['workerExit']!=0:
                report.update(passed=False,status='fail',error=report.get('error') or 'guest worker did not exit cleanly')
            wsl('--exec','rm','-rf',f'/tmp/{FIXTURE}-{a.input_pin[:8]}-{os.getpid()}')
            save(d/'report.json',report)
    print(json.dumps({'status':report.get('status'),'passed':report.get('passed'),'complete':report.get('complete'),
                      'result':report.get('result'),'skipped':report.get('skipped'),'error':report.get('error')},indent=2),flush=True)
    # 0 = a complete exam, 77 = everything measured passed but a workload stayed unsupported, 1 = failure.
    return {'pass':0,'partial':77}.get(report.get('status'),1)


if __name__=='__main__':
    global DISTRO
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--freeze',type=Path,help='write the reference oracle to this new file instead of measuring')
    p.add_argument('--bundle',type=Path);p.add_argument('--bundle-pin',type=gs.inventory_pin)
    p.add_argument('--inputs',type=Path,default=HERE/'inputs.json');p.add_argument('--input-pin',type=gs.inventory_pin)
    p.add_argument('--distro',default='Ubuntu-26.04');p.add_argument('--pairs',type=int,choices=range(1,51),default=8)
    p.add_argument('--tool',action='append',help='NAME=local pinned .deb installed before measuring')
    p.add_argument('--boot-seconds',type=int,default=420);p.add_argument('--out-parent',type=Path)
    a=p.parse_args();DISTRO=a.distro
    if a.freeze:
        if a.bundle:p.error('--freeze writes the oracle; drop --bundle')
        sys.exit(freeze(a))
    if not (a.bundle and a.bundle_pin and a.input_pin):p.error('measurement needs --bundle, --bundle-pin and --input-pin')
    sys.exit(collect(a))
