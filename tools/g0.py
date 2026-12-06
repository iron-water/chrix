"""G0 Windows x64 acceptance. 'run' makes a fresh private run directory; 'verify' is offline."""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

sys.dont_write_bytecode = True
import verify as baseline

ROOT=baseline.ROOT
SRC=ROOT/'probes/g0'
G01=ROOT/'.work/g01/artifacts'
PIN=baseline.LOCK['upstream']['commit']
need=baseline.require


def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def recipe_hash():
    files=[ROOT/'tools/g0.py', ROOT/'tools/g0-linux.sh', *[p for p in SRC.rglob('*') if p.is_file() and '__pycache__' not in p.parts]]
    h=hashlib.sha256()
    for p in sorted(files):
        h.update(p.relative_to(ROOT).as_posix().encode()+b'\0'+p.read_bytes().replace(b'\r\n',b'\n')+b'\0')
    return h.hexdigest()


def jsonfile(path,data): path.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')


def marker(text, key):
    rows=[json.loads(s) for s in text.splitlines() if s.startswith('{')]
    rows=[r for r in rows if r.get('gate',r.get('event'))==key]; need(len(rows)==1,'missing/ambiguous '+key); return rows[0]


def boot_events(text):
    version=re.search(r'Linux version (\S+).*? #([0-9a-f]+) ',text)
    need(version is not None,'no running kernel ID')
    checks=['Kernel command line: console=hvc0 rdinit=/usr/bin/abitest','Run /usr/bin/abitest as init process',
            'abitest: arm64 ABI on unkernel','abitest: 0 failure(s)','reboot: Power down']
    pos=version.end()
    for s in checks:
        pos=text.find(s,pos); need(pos>=0,'boot milestone absent or out of order: '+s); pos+=len(s)
    return [f'Linux {version[1]} #{version[2]}',*checks]


def check_evidence(e):
    report=json.loads((e/'report.json').read_text(encoding='utf-8'))
    need(report['schema']==1 and report['upstream']==PIN and report['recipeSha256']==recipe_hash(),'wrong source or stale G0 probes')
    need(report['g01Manifest']==sha(ROOT/'docs/evidence/g01/SHA256SUMS'),'wrong G0.1 input')
    need(report['exits']=={'linux':0,'build':0,'abi':0,'queue':0,'fiber':0,'strict':0,'fault':86,'cdb':0,'sandbox':0,'system':0,'virtual1':0,'virtual2':0},'missing/failing process')
    img=report['image']; need(img['linkedRxMatch'] and img['wxSections']==0 and img['rejectedRelocations']==2 and img['pdata'] and img['textBytes']>0,'image gate')
    abi=report['abi']; need((abi['size'],abi['alignment'],abi['rejected'],abi['entries'],abi['offsets'],abi['value'])==(800,16,5,1,[0,248,256,264,268,272,276,280,288],'f3f7fe09181615f4'),'ABI gate')
    for k in ('fiber','strict'):
        f=report[k];need(f['mode']==k and f['roundTrips']==f['peerTrips']==4096 and f['bad']==0 and f['sameThread'] and f['fullGC']>=4 and f['gcOnFiber']==4
                          and f['managedSamples']==4 and f['nativeCaught']==1 and f['managedCaught'] and f['nativeFrames']>=3,'GC/exception gate')
    need(report['strict']['shadowStack']==report['strict']['strictShadowStack']==1,'strict CET did not take effect')
    dbg=report['debugger'];need(dbg['exception']=='e1470004' and dbg['registers']==['rip','rsp','rbp'] and dbg['frames']==['g0_fault_leaf','g0_frame_mid','g0_fiber_body'] and dbg['protectedDacl'],'debugger gate')
    s=report['sandbox'];need(s['managedWorker'] and not s['elevated'] and s['tokenCapabilities']==0 and s['sidMatched'] and s['inJob'] and s['activeLimit']==1 and s['memoryLimitMiB']==512 and s['secondDenied'] in (5,1816) and s['killOnClose'] and s['privateReadDenied']==5 and s['readOnlyWriteDenied']==5 and s['loopback'] in ('WSAEACCES','deadline') and s['acceptedFromWorker']==0 and s['parentConnectControls']==2 and s['brokerDenied']==3 and s['ping'] and s['environmentFiltered'],'sandbox gate')
    b=report['boots']; expected=boot_events((ROOT/'docs/evidence/g01/abitest.log').read_text(encoding='utf-8'))
    for name in ('system','virtual1','virtual2'):
        row=b[name]; need(row['events']==expected and row['kind']=='halt' and row['code']==0,'full-kernel boot gate')
        need(row['mode']==('system' if name=='system' else 'virtual') and (row['reads']==0 if name=='system' else row['reads']>0),'WASI clock gate')
    need(report['queue']==dict(gate='queue',chainedBytes=3,usedBytes=0,invalidRejected=9,noPartialCommit=True,indexWrap16=True),'track D descriptor gate')
    names=['trace','trace-repeat','tick13','monotonic','guest-fault','oracle']; raw=[]
    for name in names:
        p=e/(name+'.jsonl');need(sha(p)==report['traceSha256'][name],f'{name}: trace digest');raw.append(p.read_bytes())
    spec=importlib.util.spec_from_file_location('g0_trace',SRC/'trace/check.py'); trace=importlib.util.module_from_spec(spec);spec.loader.exec_module(trace)
    trace.check(*raw,PIN)
    print('PASS G0.1–G0.5: baseline, ABI/image, GC/CET/unwind, clock/replay, AppContainer/Job',flush=True)


def run(args):
    need(sys.platform=='win32','run requires Windows x64'); baseline.source(); baseline.g01(G01)
    recipe=recipe_hash()
    subprocess.run(['git','-C',ROOT/'unkernel','diff','--quiet','HEAD','--'],check=True)
    d=ROOT/'.work/g0'/('run-'+uuid.uuid4().hex[:12]); d.mkdir(parents=True); e=d/'evidence';e.mkdir(); logs=d/'logs';logs.mkdir(); crash=d/'private';crash.mkdir()
    print('RUN',d,flush=True);exits={}
    def call(label,cmd,code=0,timeout=60,cwd=d,env=None):
        print('  '+label,flush=True); log=logs/(label+'.log')
        with log.open('wb') as out:
            p=subprocess.run(list(map(str,cmd)),cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT,timeout=timeout,creationflags=subprocess.CREATE_NO_WINDOW)
        exits[label]=p.returncode;text=log.read_bytes().decode('utf-8','replace');need(code==p.returncode,label+f': exit {p.returncode}: '+text[-3000:]);return text
    call('linux',['wsl.exe','-d',args.wsl,'--cd',ROOT,'--exec','bash','tools/g0-linux.sh',d.relative_to(ROOT).as_posix()],timeout=300)
    build=call('build',['pwsh','-NoProfile','-File',SRC/'build.ps1','-Out',d],timeout=240); image=marker(build,'image')
    app=d/'GateProbe.exe';abi=marker(call('abi',[app,'abi']),'abi'); queue=marker(call('queue',[app,'queue']),'queue');fiber=marker(call('fiber',[app,'fiber']),'fiber'); strict=marker(call('strict',[app,'strict']),'fiber')
    fault=call('fault',[app,'fault'],code=86,cwd=crash);need('captured own process dump' in fault,'missing fault evidence');dump=crash/'controlled.dmp'
    need(dump.read_bytes()[:4]==b'MDMP','missing minidump')
    env=dict(os.environ,_NT_SYMBOL_PATH=str(d),_NT_ALT_SYMBOL_PATH='',G0_DUMP_PATH=str(dump))
    acl=subprocess.check_output(['pwsh','-NoProfile','-Command','(Get-Acl -LiteralPath $env:G0_DUMP_PATH).AreAccessRulesProtected'],text=True,env=env,timeout=20).strip()
    need(acl=='True','unprotected dump'); cdb=args.cdb
    if not cdb:
        cdb=Path(subprocess.check_output(['pwsh','-NoProfile','-Command',"(Get-AppxPackage Microsoft.WinDbg).InstallLocation"],text=True,timeout=20).strip())/'amd64/cdb.exe'
    text=call('cdb',[cdb,'-sins','-y',d,'-z',dump,'-c','.ecxr;.exr -1;r;k 12;q'],env=env,timeout=60)
    need(re.search(r'ExceptionCode:\s*e1470004',text,re.I),'wrong exception in dump');need(re.search(r'rip=[0-9a-f]+ rsp=[0-9a-f]+ rbp=[0-9a-f]+',text,re.I),'missing exception registers')
    frames=re.findall(r'g0_fiber!(g0_fault_leaf|g0_frame_mid|g0_fiber_body)\+',text)
    debug=dict(exception='e1470004',registers=['rip','rsp','rbp'],frames=frames,protectedDacl=True,version=next((x.strip() for x in text.splitlines() if 'Debugger Version' in x),''))
    sandbox=marker(call('sandbox',[d/'g0_broker.exe'],timeout=45),'sandbox')
    boots={}
    for name,mode in [('system','system'),('virtual1','virtual'),('virtual2','virtual')]:
        text=call(name,['node',SRC/'boot.mjs',ROOT/'unkernel',G01,mode],timeout=60); result=marker(text,'boot-exit');boots[name]={**result,'events':boot_events(text)}
    traces={}
    for name in ['trace','trace-repeat','tick13','monotonic','guest-fault','oracle']:
        p=d/(name+'.jsonl'); (e/p.name).write_bytes(p.read_bytes());traces[name]=sha(p)
    need(recipe==recipe_hash(),'probe sources changed during this run')
    report=dict(schema=1,observedUtc=datetime.datetime.now(datetime.timezone.utc).isoformat(),osBuild=sys.getwindowsversion().build,
                upstream=PIN,recipeSha256=recipe,g01Manifest=sha(ROOT/'docs/evidence/g01/SHA256SUMS'),exits=exits,image=image,abi=abi,queue=queue,fiber=fiber,strict=strict,debugger=debug,sandbox=sandbox,boots=boots,traceSha256=traces)
    jsonfile(e/'report.json',report);check_evidence(e); print('Evidence:',e)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='task',required=True)
    r=sub.add_parser('run');r.add_argument('--wsl',default='Ubuntu-26.04');r.add_argument('--cdb',type=Path)
    v=sub.add_parser('verify');v.add_argument('evidence',nargs='?',type=Path,default=ROOT/'docs/evidence/g0')
    a=p.parse_args()
    try:
        if a.task=='run': run(a)
        else: baseline.source();baseline.g01(G01);check_evidence(a.evidence)
    except (OSError,KeyError,ValueError,subprocess.SubprocessError) as ex: sys.exit(f'FAIL: {ex}')
