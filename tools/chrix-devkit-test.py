"""Boot a fresh isolated Ubuntu developer image; run all six inside the guest, then shut it down.
An incomplete workload gate returns non-zero and preserves its real per-language outcomes.
"""
from pathlib import Path
import argparse,datetime,hashlib,json,os,subprocess,sys,time,uuid
R=Path(__file__).resolve().parents[1];B=R/'.work/product'
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--assets',type=Path,default=B/'devkit/manifest.json');ap.add_argument('--bin',type=Path,default=B);args=ap.parse_args();assets=args.assets.resolve();bin=args.bin.resolve();root=B/('toolchain-'+uuid.uuid4().hex[:12]);e=root/'evidence';e.mkdir(parents=True);env={**os.environ,'CHRIX_ASSETS':str(assets),'CHRIX_HOME':str(root/'envs'),'CHRIX_RUNTIME':str(bin/'worker')};exe=bin/'chrix.exe';print('RUN',root,flush=True)
    def run(*args,timeout=145):return subprocess.run([exe,*args],env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout,creationflags=subprocess.CREATE_NO_WINDOW)
    cr=run('create','dev','restricted',timeout=120);assert cr.returncode==0,cr.stderr;log=root/'boot.raw'
    with log.open('wb') as f:
        worker=subprocess.Popen([exe,'start','dev','jit'],env=env,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            deadline=time.monotonic()+420
            while worker.poll() is None and time.monotonic()<deadline:
                p=run('exec','dev','printf DEV-READY','--timeout','5',timeout=22)
                if p.returncode==0 and p.stdout==b'DEV-READY':break
                time.sleep(1)
            else:raise RuntimeError('Ubuntu devkit did not report ready; see '+str(log))
            version=run('exec','dev','dpkg --print-architecture; readlink /proc/1/exe');assert version.returncode==0 and b'arm64' in version.stdout and b'/usr/lib/systemd/systemd' in version.stdout
            p=subprocess.run([sys.executable,R/'tools/chrix-workloads.py','dev','--bin',bin,'--out',e/'workloads.json'],env=env,timeout=930);assert (e/'workloads.json').is_file();shutdown=run('stop','dev',timeout=230);assert shutdown.returncode==0,shutdown.stderr;assert worker.wait(30)==0
        finally:
            if worker.poll() is None:worker.terminate();worker.wait(20)
    lock=assets.parent/'packages.tsv';lock=lock if lock.is_file() else assets.parent.parent/'notices/devkit/packages.tsv';a=json.loads(assets.read_text());j=json.loads((e/'workloads.json').read_text());j['image']='Ubuntu 26.04.1 arm64 developer fixture, offline, native Windows AppContainer, managed JIT';j['rootSha256']=a['RootSha'];j['initrdSha256']=a['InitrdSha'];j['packagesSha256']=sha(lock);j['kernelSha256']=sha(bin/'worker/chrix-kernel.dll');j['time']=datetime.datetime.now(datetime.timezone.utc).isoformat();j['bootLogSha256']=sha(log);(e/'workloads.json').write_text(json.dumps(j,indent=2)+'\n');print('Evidence:',e);return p.returncode
if __name__=='__main__':sys.exit(main())
