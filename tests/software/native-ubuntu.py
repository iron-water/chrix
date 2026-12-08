# SPDX-License-Identifier: GPL-2.0-or-later
"""Boot a fresh offline native Ubuntu amd64 disk pair. A zero worker status alone never passes."""
import argparse,hashlib,json,os,re,shutil,subprocess,tempfile,time,threading
from pathlib import Path
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def main(a):
    assets=a.assets.resolve();m=json.loads((assets/'manifest.json').read_bytes());bundle=a.cli.resolve().parent
    if a.bundle_pin:
        import sys;sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'storage-refs'));import guest_session as gs
        gs.verify_package(bundle,a.bundle_pin);gs.need(a.runtime.resolve()==bundle/'worker','qualification must use the actual packaged worker')
    if a.asset_pin and sha(assets/'manifest.json')!=a.asset_pin:raise ValueError('asset digest')
    if not(m['Architecture']=='amd64' and sha(assets/m['Root'])==m['RootSha'] and sha(assets/m['Blank'])==m['BlankSha']):raise ValueError('wrong native amd64 root or blank upper')
    a.out.mkdir(parents=True,exist_ok=True);d=Path(tempfile.mkdtemp(dir=a.out.resolve(),prefix='native-'));print('Evidence:',d,flush=True);rw=d/'overlay.ext4';shutil.copyfile(assets/m['Blank'],rw);cpio=a.image.resolve() if a.image else assets/'job.cpio';t=time.monotonic();log=d/'boot.log'
    cmd=[a.cli.resolve(),'boot',cpio,sha(cpio),'console=hvc0 rdinit=/init'+(' chrix.x64-decode=1' if a.diagnose else ''),'768',a.mode,'--arch','amd64','--lower',assets/m['Root'],m['RootSha'],'--upper',rw,'--offline','--timeout',str(a.seconds)];env={**os.environ,'CHRIX_HOME':str(d/'home'),'CHRIX_RUNTIME':str(a.runtime.resolve())}
    stamps={}
    with log.open('xb') as f,subprocess.Popen(cmd,cwd=d,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW) as r:
        def record():
            for row in r.stdout:
                now=time.monotonic();f.write(row);f.flush();s=row.strip()
                if s in (b'NPM-BEGIN',b'NPM-END',b'LOCKED-NPM-BEGIN',b'LOCKED-NPM-END'):stamps[s.decode()]=now
        reader=threading.Thread(target=record);reader.start()
        try:r.wait(a.seconds+35)
        except subprocess.TimeoutExpired:r.terminate();r.wait(15)
        finally:reader.join(20)
    raw=log.read_bytes().replace(b'\r',b'');req=['UBUNTU:ubuntu:26.04:amd64','apple 3','pear 9','PKG:libc6:amd64','NATIVE-UBUNTU-TOOLS-PASS','CHRIX-AMD64-JOB-EXIT=37'];
    if a.node:req+=['ENGINE:linux:x64:v26.14.0','NATIVE-NODE-NPM=42']
    if a.locked:req=['LOCKED-NPM-BEGIN','LOCKED-NPM-END','CHRIX-REGISTRY-SMOKE=42','LOCKED-NATIVE-SOFTWARE-PASS','CHRIX-AMD64-JOB-EXIT=37']
    dd=re.findall(rb'^\[devices\] (.+)$',raw,re.M);devices=json.loads(dd[0]) if len(dd)==1 else {};lines=raw.decode(errors='replace').splitlines();ok=r.returncode==0 and devices.get('rc')==0 and devices.get('machine')==62 and devices.get('mode')==a.mode and (a.mode!='jit' or devices.get('compiled',0)>0) and devices.get('hostMath') and devices.get('mathSteps',0)>0 and all(s in lines for s in req) and b'unhandled trap' not in raw and re.search(rb'^\[broker\] appContainer=true capabilities=0 jobLimit=1 .* exit=0$',raw,re.M)!=None
    if a.bundle_pin:gs.verify_package(bundle,a.bundle_pin)
    begin='LOCKED-NPM-BEGIN' if a.locked else 'NPM-BEGIN';end=begin.replace('BEGIN','END');install=round(stamps[end]-stamps[begin],3) if begin in stamps and end in stamps else None
    (d/'report.json').write_text(json.dumps(dict(passed=bool(ok),bundleSha256=a.bundle_pin,sha256={p.name:sha(p) for p in (cpio,assets/'manifest.json',a.runtime/'chrix-device-shim.dll',a.runtime.parent/'x64/chrix-kernel.dll',log)},requested=req,installHostSeconds=install,elapsedSec=round(time.monotonic()-t,2),workerExit=r.returncode,devices=devices),indent=2)+'\n');print('\n'.join(lines[-16:]));return int(not ok)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cli','runtime','assets','out'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--bundle-pin');p.add_argument('--asset-pin');p.add_argument('--image',type=Path);p.add_argument('--mode',choices=('interp','jit'),default='interp');p.add_argument('--diagnose',action='store_true');p.add_argument('--node',action='store_true');p.add_argument('--locked',action='store_true');p.add_argument('--seconds',type=int,default=600);raise SystemExit(main(p.parse_args()))
