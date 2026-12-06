"""Repeat ONE slow ARM64 devkit smoke as a time-bounded guest systemd job, not a long RPC.
Does not alter global API deadlines. No networking; separate writable disk and owned guest paths.
"""
from pathlib import Path
import argparse,datetime,hashlib,json,os,subprocess,time,uuid
R=Path(__file__).resolve().parents[1];B=R/'.work/product';F=R/'tests/workloads/smoke.sh'
def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def main(args):
    name=args.language;bin=args.bundle.resolve();assets=args.assets.resolve();d=B/('long-'+name+'-'+uuid.uuid4().hex[:10]);d.mkdir()
    if args.rebind_initrd:
        fixture=json.loads(assets.read_bytes());current=json.loads((bin/'assets/manifest.json').read_bytes());initrd=(bin/'assets'/current['Initrd']).resolve();assert digest(initrd)==current['InitrdSha'];fixture.update(Initrd=str(initrd),InitrdSha=current['InitrdSha'],Root=str((assets.parent/fixture['Root']).resolve()),Blank=str((assets.parent/fixture['Blank']).resolve()));assets=d/'effective-assets.json';assets.write_text(json.dumps(fixture))
    env={**os.environ,'CHRIX_HOME':str(d/'envs'),'CHRIX_RUNTIME':str(bin/'worker'),'CHRIX_ASSETS':str(assets)};exe=bin/'chrix.exe';print('RUN',d,flush=True)
    def cli(*a,t=140):return subprocess.run([exe,*a],env=env,stdin=subprocess.DEVNULL,capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW,timeout=t)
    c=cli('create','dev','restricted');assert c.returncode==0,c.stderr
    with (d/'boot.raw').open('wb') as log:
        p=subprocess.Popen([exe,'start','dev',args.mode],env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            limit=time.monotonic()+400
            while time.monotonic()<limit and p.poll() is None:
                r=cli('exec','dev','printf READY','--timeout','5',t=20)
                if r.returncode==0 and r.stdout==b'READY':break
                time.sleep(1)
            else:raise RuntimeError('guest did not become ready')
            assert cli('put','dev',F,'/run/chrix-long.sh').returncode==0
            # Restrict CPU-heavy tool defaults to the single-vCPU guest. Exit file is written AFTER
            # the original script (including its output assertion) finishes, not on service startup.
            shell=f'export GOMAXPROCS=1 GOFLAGS=-p=1 CARGO_BUILD_JOBS=1; sh /run/chrix-long.sh {name} >/run/chrix-long.log 2>&1; echo $? >/run/chrix-long.exit'
            if args.go_std_seed:
                assert name=='go';shell='export CGO_ENABLED=0 GOCACHE=/root/.cache/go-build; '+shell
            r=cli('exec','dev',f"systemd-run --no-block --unit=chrix-long --property=RuntimeMaxSec={args.seconds}s /bin/sh -c '{shell}'");assert r.returncode==0,r.stdout
            end=time.monotonic()+args.seconds+15;rc=124
            while time.monotonic()<end:
                if p.poll() is not None:raise RuntimeError('guest stopped before workload completion; this is not a passing trial')
                time.sleep(6);read=cli('exec','dev','test -f /run/chrix-long.exit && cat /run/chrix-long.exit','--timeout','8',t=22)
                if read.returncode==0 and read.stdout.strip().isdigit():rc=int(read.stdout.strip());break
            if rc==124:cli('exec','dev','systemctl --no-block stop chrix-long.service','--timeout','8',t=22)
            r=cli('exec','dev','tail -c 8192 /run/chrix-long.log','--timeout','30');result=r.stdout.decode('utf8','replace');print(f'{name} exit={rc}: {result[-625:]}',flush=True);assert cli('stop','dev',t=230).returncode==0 and p.wait(20)==0
        finally:
            if p.poll() is None:p.terminate();p.wait(15)
    a=json.loads(assets.read_bytes());j={'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'language':name,'budgetSeconds':args.seconds,'mode':args.mode,'exit':rc,'passed':rc==0 and f'PASS {name} result=42' in result,'output':result,'rootSha256':a['RootSha'],'blankSha256':a['BlankSha'],'standardLibrarySeed':args.go_std_seed,'fixtureSha256':digest(F),'workerSha256':digest(bin/'worker/Chrix.Worker.exe'),'bootLogSha256':digest(d/'boot.raw')};(d/'result.json').write_text(json.dumps(j,indent=2)+'\n');print('Evidence:',d/'result.json');return 0 if j['passed'] else 1
if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('language',choices=['node','go','rust','java','python','c-cpp']);a.add_argument('--bundle',required=True,type=Path);a.add_argument('--assets',type=Path,default=B/'devkit/manifest.json');a.add_argument('--rebind-initrd',action='store_true');a.add_argument('--go-std-seed',action='store_true');a.add_argument('--seconds',default=600,type=int,choices=range(120,1801),metavar='120..1800');a.add_argument('--mode',default='interp',choices=['interp','jit']);raise SystemExit(main(a.parse_args()))
