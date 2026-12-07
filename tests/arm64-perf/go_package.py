"""One bounded, package-only cold ARM64 Go compiler diagnosis. NOT the Go project acceptance gate."""
import argparse, hashlib, json, os, re, shutil, subprocess, time, uuid
from pathlib import Path


def need(ok,msg):
    if not ok:raise ValueError(msg)


def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()


def phases(out):
    """Go writes BEGIN/END events individually; a timed-out array need not have a closing bracket."""
    opened={}; completed={}; first=None
    for line in (out/'trace').read_text(encoding='utf8').splitlines():
        try:e=json.loads(line.lstrip(','))
        except ValueError:continue
        if not isinstance(e,dict) or e.get('ph') not in ('B','E'):continue
        name,ts=e['name'],e['ts'];key=(e['tid'],name)
        if first is None:first=ts
        if e['ph']=='B':opened[key]=ts
        elif key in opened:
            seconds=(ts-opened.pop(key))/1e6
            if name=='load.PackagesAndErrors' or name.startswith('Executing action (build '):completed[name]=round(seconds,3)
    result={'completedSeconds':completed,'stillOpenAtEnd':{n:round((t-first)/1e6,3) for (_,n),t in opened.items()},'compilerMs':None}
    if (out/'bench').is_file():
        result['compilerMs']={k:round(int(ns)/1e6,3) for k,ns in re.findall(r'^BenchmarkCompile:internal/abi:(\S+)\s+1\s+(\d+) ns/op',(out/'bench').read_text(),re.M)}
    return result


def run(a):
    token=uuid.uuid4().hex[:10];root=Path(__file__).resolve().parents[2];out=root/'.work/arm64-perf'/('go-abi-'+token);out.mkdir(parents=True);print(out,flush=True)
    b=a.bundle.resolve();m=b/'inventory.json';assets=a.assets.resolve();need(digest(m)==a.inventory_sha256,'inventory digest');i=json.loads(m.read_bytes());j=json.loads(assets.read_bytes())
    for n in ('chrix.exe','chrix-job.dll','worker/Chrix.Worker.exe','worker/chrix-kernel.dll','worker/chrix-device-shim.dll'):need(digest(b/n)==i[n],n)
    need(shutil.disk_usage(out).free>(assets.parent/j['Blank']).stat().st_size+512*1024**2,'disk space')
    env={**os.environ,'CHRIX_HOME':str(out/'home'),'CHRIX_ASSETS':str(assets),'CHRIX_RUNTIME':str(b/'worker')};name='abi-'+token;exe=b/'chrix.exe';budget=240
    report=dict(profile='one standard package, empty cache; not build/test of the project',inventorySha256=a.inventory_sha256,
                workerSha256=i['worker/Chrix.Worker.exe'],rootSha256=j['RootSha'],blankSha256=j['BlankSha'],mode='jit',budgetSeconds=budget,goExit=None,passed=False)
    def cli(op,*args):return subprocess.run([exe,op,name,*args],env=env,stdin=subprocess.DEVNULL,capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW)
    def ok(op,*args):
        r=cli(op,*args);need(r.returncode==0,f'{op}: {r.returncode} {(r.stderr+r.stdout)[-500:]!r}');return r.stdout
    try:
        ok('create','restricted','--offline')
        with (out/'boot.raw').open('xb') as log:
            proc=subprocess.Popen([exe,'start',name,'jit'],env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW)
            try:
                end=time.monotonic()+330
                while proc.poll() is None and time.monotonic()<end:
                    r=cli('exec','printf READY','--timeout','5')
                    if r.returncode==0 and r.stdout==b'READY':break
                    time.sleep(1)
                else:raise RuntimeError('guest not ready')
                ok('put',Path(__file__).with_name('abi.sh'),'/run/abi.sh');ok('exec',f'systemd-run --no-block --unit=chrix-abi --property=RuntimeMaxSec={budget}s /bin/sh /run/abi.sh');t=time.monotonic()
                while time.monotonic()<t+budget+10:
                    time.sleep(6);r=cli('exec','if test -s /run/chrix-abi/exit; then cat /run/chrix-abi/exit; else ps -C go,compile,asm -o time,args --cols 200; fi','--timeout','8')
                    if r.returncode==0 and r.stdout.strip().isdigit():report['goExit']=int(r.stdout.strip());break
                    with (out/'samples.log').open('ab') as f:f.write(f'{time.monotonic()-t:.3f}s\n'.encode()+r.stdout+b'\n')
                report['elapsedToPollSeconds']=round(time.monotonic()-t,3)
                state=cli('exec','systemctl show chrix-abi -p LoadState -p Result -p ExecMainCode -p ExecMainStatus','--timeout','8')
                report['unit']=dict(s.split('=',1) for s in state.stdout.decode().splitlines() if '=' in s)
                if report['goExit'] is None:cli('exec','systemctl --no-block stop chrix-abi','--timeout','8')
                for n in ('env','bench','build.x','trace'):
                    path='/run/chrix-abi/'+n;r=cli('get',path,out/n)
                    if r.returncode==27: # the normal single-get ceiling is 64 KiB
                        size=int(ok('exec','wc -c <'+path));need(size<=2*1024**2,'unexpected trace size')
                        with (out/n).open('xb') as f:
                            for skip in range(0,size,32768):
                                chunk=ok('exec',f'dd if={path} bs=32768 skip={skip//32768} count=1 status=none');need(len(chunk)==min(size-skip,32768),'short trace');f.write(chunk)
                    elif r.returncode and not (n=='bench' and r.returncode==2 and report['goExit']!=0):raise ValueError(f'read {n}: {r.returncode}')
                report.update(phases(out))
                envgo=json.loads((out/'env').read_bytes());report['goEnv']=envgo;need(envgo['GOARCH']=='arm64' and envgo['GOCACHE']=='/run/chrix-abi/cache','wrong guest/profile')
            finally:
                need(proc.poll() is None,'guest exited before stop');report['stopExit']=cli('stop').returncode;need(report['stopExit']==0,'normal stop failed');report['workerExit']=proc.wait(20)
        raw=(out/'boot.raw').read_bytes();dev=json.loads(re.search(rb'^\[devices\] (.*)$',raw,re.M)[1]);report['devices']=dev
        need(report['workerExit']==dev['rc']==0 and dev['machine']==183 and dev['mode']=='jit' and all(x['Rejects']==0 for x in dev['devices']) and re.search(rb'^\[broker\] appContainer=true capabilities=0 jobLimit=1 .* exit=0\s*$',raw,re.M),'guest/broker/device error')
        report['passed']=report['goExit']==0 and (report.get('compilerMs') or {}).get('total',0)>0
    except Exception as e:report['error']=str(e);raise
    finally:(out/'report.json').write_text(json.dumps(report,indent=2)+'\n');print('package-only result:',report['goExit'],report.get('compilerMs'),flush=True)
    return 0 if report['passed'] else 1


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',type=Path);p.add_argument('--assets',type=Path);p.add_argument('--inventory-sha256');p.add_argument('--replay',type=Path,help='read a recorded package trace, do not start a guest');a=p.parse_args()
    if a.replay:
        old=json.loads((a.replay/'report.json').read_bytes());print(json.dumps({'passed':old['passed'],'goExit':old['goExit'],'unit':old.get('unit'),**phases(a.replay)},indent=2));raise SystemExit(0 if old['passed'] else 1)
    if not all((a.bundle,a.assets,a.inventory_sha256)):p.error('a run requires --bundle, --assets and --inventory-sha256')
    raise SystemExit(run(a))
