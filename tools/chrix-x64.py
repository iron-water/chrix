"""Check the first controlled x86-64 static guest, including the independent native Linux oracle."""
from pathlib import Path
import argparse,datetime,hashlib,json,re,subprocess,struct,sys,uuid
R=Path(__file__).resolve().parents[1];B=R/'.work/product';X=B/'x64';DEFAULT=R/'docs/evidence/product-dev/x64'
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def need(b,m):
    if not b:raise ValueError(m)
def pins():return {p.relative_to(R).as_posix():sha(p) for p in [*sorted((R/'native/x64').glob('*')),R/'tools/chrix-x64.py',R/'tools/chrix-x64-fixture.sh',R/'native/g3/build-linux.sh',R/'tools/chrix-kernel.sh',B/'worker/Chrix.Worker.dll',B/'worker/chrix-device-shim.dll',B/'chrix.dll',B/'chrix-job.dll',X/'probe.elf',X/'x64.cpio',X/'chrix-kernel.dll',X/'build-inputs.txt',X/'kernel.config'] if p.is_file()}
def check(e):
    j=json.loads((e/'report.json').read_text());need(j['inputs']==pins() and all(sha(e/n)==h for n,h in j['logs'].items()),'hash mismatch');need(re.search(r'^G5-X64 PASS .+$',(e/'oracle.log').read_text(),re.M).group() in (e/'boot.log').read_text(),'oracle mismatch');need(j['machine']==62 and j['guestRetired']>0 and j['wrongMachineRefused'],'invalid result');print('PASS actual EM_X86_64 static init, FS/clone/wait/COW/ENOSYS, native Linux oracle, cross-ISA refusal')
def run():
    e=X/('accept-'+uuid.uuid4().hex[:12]);e.mkdir();p=X/'probe.elf';need(p.read_bytes()[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<H',p.read_bytes(),18)[0]==62,'not AMD64 ELF');b=X/'chrix-kernel.dll';need(sha(b)+'  chrix-kernel.dll' in (X/'build-inputs.txt').read_text(),'build proof stale');f=X/'x64.cpio';args=[B/'chrix.exe','boot',f,sha(f),'console=hvc0 rdinit=/x64-probe','256','interp','--offline','--timeout','20'];p=subprocess.run([*args,'--arch','amd64'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=30);raw=p.stdout.replace(b'\r\n',b'\n');need(p.returncode==0 and b'guest=amd64' in raw and b'Run /x64-probe as init process' in raw and b'appContainer=true capabilities=0' in raw,'no isolated amd64 boot: '+repr(raw[-750:]));(e/'boot.log').write_bytes(raw);(e/'oracle.log').write_bytes((X/'oracle.log').read_bytes().replace(b'\r\n',b'\n'));s=json.loads(re.search(rb'^\[devices\] (.+)$',raw,re.M)[1]);p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=30);need(p.returncode!=0 and b'G5-X64 PASS' not in p.stdout and (b'error -8' in p.stdout or b'error -2' in p.stdout or b'No working init' in p.stdout),'arm64 kernel accepted wrong init');(e/'wrong-machine.log').write_bytes(b'\n'.join(l for l in p.stdout.replace(b'\r',b'').splitlines() if b'init process' in l or b'error ' in l or b'working init' in l)+b'\n');j=dict(time=datetime.datetime.now(datetime.timezone.utc).isoformat(),inputs=pins(),machine=s['machine'],guestRetired=s['retired'],wrongMachineRefused=True,logs={n:sha(e/n) for n in ['boot.log','oracle.log','wrong-machine.log']});(e/'report.json').write_text(json.dumps(j,indent=2)+'\n');check(e);print('Evidence:',e)
if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('task',choices=['run','verify']);a.add_argument('--evidence',type=Path,default=DEFAULT);o=a.parse_args();
    try:run() if o.task=='run' else check(o.evidence)
    except (ValueError,OSError,subprocess.SubprocessError) as ex:sys.exit('FAIL: '+str(ex))
