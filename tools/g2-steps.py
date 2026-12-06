"""Independent per-instruction QEMU + kwemu check of both G2 backends; not just a final hash."""
import argparse,datetime,hashlib,json,re,subprocess,sys,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];G2=ROOT/'.work/g2';ST=G2/'steps';EXE=G2/'worker/Chrix.G2.exe'
def need(x,msg):
    if not x:raise ValueError(msg)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def observe(raw):
    raw=raw.replace(b'\r',b'');a,b,c=raw.partition(b'G2-STEPS-BEGIN\n');data,end,tail=c.partition(b'G2-STEPS-END\n');need(b and end and b'reboot: Power down' in tail,'steps image did not finish');return data
def test_trace(data,want):
    steps=data.splitlines();ref=want.splitlines();need(len(steps)==len(ref)==256,'expected 256 steps')
    for i,(row,base) in enumerate(zip(steps,ref)):
        need(len(row)==352 and int.from_bytes(bytes.fromhex(row[:8].decode()),'little')==i,'bad record size/index')
        if row!=base:
            a,b=bytes.fromhex(row.decode()),bytes.fromhex(base.decode());k=next(j for j in range(len(a)) if a[j]!=b[j]);raise ValueError(f'first divergent step={i}, word={int.from_bytes(b[4:8],"little"):08x}, byte={k}')
def inputs():
    return {str(p.relative_to(ROOT)):sha(p) for p in [ST/'qemu.hex',ST/'kwemu.hex',ST/'steps.cpio',ST/'steps.elf',EXE,EXE.with_suffix('.dll'),EXE.parent/'chrix-kernel.dll',EXE.parent/'chrix-g2-shim.dll',Path(__file__).resolve(),ROOT/'probes/g2-steps/generate.py',ROOT/'probes/g2-steps/build.sh']}
def verify(e):
    rep=json.loads((e/'steps.json').read_text());need(rep['inputs']==inputs() and rep['count']==256,'input mismatch');q=(ST/'qemu.hex').read_bytes();test_trace((ST/'kwemu.hex').read_bytes(),q)
    for m in ('interp','jit'):
        p=e/(m+'.hex');v=rep['modes'][m];need(v['exit']==0 and v['digest']==sha(p),'step run failed');test_trace(p.read_bytes(),q)
        need((v['methods']>=200 and v['compiled']>100000) if m=='jit' else v['methods']==v['compiled']==0,'did not exercise warm per-word blocks')
    print('PASS 256 step-by-step records: PC offset, instruction, X0–7, NZCV, FPSR, V0–3 and memory agree under QEMU / kwemu / C# interp / IL JIT')
def run():
    e=G2/('steps-run-'+uuid.uuid4().hex[:10]);e.mkdir();rep=dict(inputs=inputs(),count=256,modes={},time=datetime.datetime.now(datetime.timezone.utc).isoformat());q=(ST/'qemu.hex').read_bytes()
    for m in ('interp','jit'):
        f=ST/'steps.cpio';p=subprocess.run([EXE,f,sha(f),'console=hvc0 rdinit=/step-init','256',m],cwd=EXE.parent,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=120);(e/(m+'.log')).write_bytes(p.stdout);need(p.returncode==0,'bad exit');data=observe(p.stdout);test_trace(data,q);path=e/(m+'.hex');path.write_bytes(data)
        tier=re.search(rb'ilMethods=(\d+) ilRetired=(\d+) nativeCpu=0',p.stdout);need(tier is not None,'no tier report');rep['modes'][m]=dict(exit=p.returncode,digest=sha(path),methods=int(tier[1]),compiled=int(tier[2]))
    (e/'steps.json').write_text(json.dumps(rep,indent=2)+'\n');verify(e);print(e)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('task',choices=('run','verify'));p.add_argument('--evidence',type=Path,default=ROOT/'docs/evidence/g2/steps');a=p.parse_args()
    try:run() if a.task=='run' else verify(a.evidence)
    except (OSError,ValueError,subprocess.SubprocessError) as ex:sys.exit('FAIL: '+str(ex))
