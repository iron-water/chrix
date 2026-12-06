"""Prove JIT request degrades to the managed interpreter when the CLR feature is unavailable.
Use a fresh private apphost configuration, never change machine policy or the canonical worker.
"""
import hashlib,json,shutil,subprocess,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];w=ROOT/'.work/g2/worker';d=w.parent/('no-emit-'+uuid.uuid4().hex[:10]);d.mkdir()
for n in ('Chrix.G2.exe','Chrix.G2.dll','Chrix.G2.deps.json','Chrix.G2.runtimeconfig.json','chrix-kernel.dll','chrix-g2-shim.dll'):
    shutil.copyfile(w/n,d/n)
p=d/'Chrix.G2.runtimeconfig.json';j=json.loads(p.read_text(encoding='utf-8-sig'));j['runtimeOptions'].setdefault('configProperties',{})['System.Runtime.CompilerServices.RuntimeFeature.IsDynamicCodeSupported']=False;p.write_text(json.dumps(j),encoding='utf-8')
f=ROOT/'.work/g1/g1.cpio';proc=subprocess.run([d/'Chrix.G2.exe',f,hashlib.sha256(f.read_bytes()).hexdigest(),'console=hvc0 rdinit=/g1-init','256','jit'],cwd=d,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=30)
(d/'boot.log').write_bytes(proc.stdout);s=proc.stdout.decode().splitlines();out=[x for x in s if x.startswith('[g2]') or x=='G1 PID1 PASS'];
if proc.returncode!=0 or len(out)!=3 or 'dynamic code unavailable' not in out[0] or out[1]!='G1 PID1 PASS' or 'mode=interp' not in out[2] or 'ilMethods=0 ilRetired=0 nativeCpu=0' not in out[2]:raise SystemExit('FAIL: no-emit guest: '+str(d))
(d/'no-emit.log').write_bytes(('\n'.join(out)+'\n').encode());print('PASS per-process no-emit fallback:',d)
