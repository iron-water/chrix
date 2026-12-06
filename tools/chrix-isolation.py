"""Fault-containment test: terminate only the staged worker of a broker launched by THIS test."""
from pathlib import Path
import concurrent.futures,ctypes as c,ctypes.wintypes as w,datetime,hashlib,json,os,shutil,subprocess,sys,tempfile,threading,time,uuid
R=Path(__file__).resolve().parents[1];B=R/'.work/product';IM=R/'.work/g1/images';D=R/'docs/evidence/product-dev/isolation'
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def need(v,msg):
    if not v:raise ValueError(msg)
def pins():return {p.relative_to(R).as_posix():sha(p) for p in [Path(__file__).resolve(),B/'chrix.dll',B/'chrix-job.dll',B/'worker/Chrix.Worker.dll',B/'worker/chrix-kernel.dll',B/'worker/chrix-device-shim.dll',B/'virtio.cpio']}
def handle(p):
    # Obtain a handle (not just a PID) while our own broker and its exact worker are still alive.
    listing=subprocess.check_output(['powershell','-NoProfile','-NonInteractive','-Command',f'Get-CimInstance Win32_Process -Filter "ParentProcessId={p.pid} AND Name=\'Chrix.Worker.exe\'" | Select-Object -ExpandProperty ProcessId'],creationflags=subprocess.CREATE_NO_WINDOW,text=True).strip();need(listing.isdecimal() and p.poll() is None,'expected one owned live worker');k=c.WinDLL('kernel32',use_last_error=True);k.OpenProcess.argtypes=[w.DWORD,w.BOOL,w.DWORD];k.OpenProcess.restype=w.HANDLE;h=k.OpenProcess(0x101001,False,int(listing));need(h,'cannot open owned worker');k.QueryFullProcessImageNameW.argtypes=[w.HANDLE,w.DWORD,w.LPWSTR,c.POINTER(w.DWORD)];size=w.DWORD(32768);buf=c.create_unicode_buffer(size.value);need(k.QueryFullProcessImageNameW(h,0,buf,c.byref(size)),'worker image');img=Path(buf.value);need(img.name.lower()=='chrix.worker.exe' and img.parent.parent.resolve()==Path(tempfile.gettempdir()).resolve() and img.parent.name.startswith('chrix-worker-') and p.poll() is None,'not a test-owned staged image');return k,w.HANDLE(h)
def verify(e):
    j=json.loads((e/'report.json').read_bytes());need(j['inputs']==pins() and j['crashedExit']==73 and j['survivingExit']==0 and j['survivingDiskVerified'] and sha(e/'survivor.log')==j['logSha256'],'bad fault-containment evidence');print('PASS two simultaneous restricted workers: target exit 73, peer still serves console/vsock/disk and exits 0')
def run():
    d=B/('pair-'+uuid.uuid4().hex[:12]);e=d/'evidence';e.mkdir(parents=True);ps=[];ts=[];buffers=[bytearray(),bytearray()];ready=[threading.Event(),threading.Event()];file=IM/'ubuntu.squashfs';base=sha(file)
    try:
        for i in range(2):
            home=d/str(i);share=home/'share';share.mkdir(parents=True);(share/'hello.txt').write_bytes(b'host-to-guest\n');disk=home/'overlay.ext4';shutil.copyfile(IM/'blank-overlay.ext4',disk);f=B/'virtio.cpio';args=[B/'chrix.exe','boot',f,sha(f),'console=hvc0 rdinit=/device-probe g3share=ro','256','interp','--lower',file,base,'--upper',disk,'--share-ro',share,'--offline','--timeout','90'];p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW);ps.append(p)
            def read(index,p):
                answered=False
                while data:=p.stdout.read1(8192):
                    buffers[index].extend(data);tail=buffers[index][-16384:]
                    if b'G3-CONSOLE-READY' in tail:ready[index].set()
                    if index==1 and not answered and b'G3-INT-READY' in tail:answered=True;p.stdin.write(b'\x03');p.stdin.flush()
            t=threading.Thread(target=read,args=(i,p));t.start();ts.append(t)
        need(all(ev.wait(35) for ev in ready),'workers not both ready');k,h=handle(ps[0]);
        try:need(k.TerminateProcess(h,73),'terminate our own worker');need(k.WaitForSingleObject(h,10000)==0,'target worker still active')
        finally:k.CloseHandle(h)
        a=ps[0].wait(20);need(a==73 and ps[1].poll() is None,'did not isolate failure');ps[1].stdin.write(b'console-roundtrip\n');ps[1].stdin.flush();b=ps[1].wait(30);[t.join(5) for t in ts];text=buffers[1].decode('utf8','replace').replace('\r','');need(b==0 and 'G3-GUEST PASS' in text and 'G3-BLOCK lower=virtio-blk-ro upper=ext4 boots=1' in text and 'G3-INT foreground=SIGINT' in text and sha(file)==base,'peer or base damaged');log=e/'survivor.log';log.write_text('\n'.join(l for l in text.splitlines() if l.startswith(('G3-','[devices]','[broker]')))+'\n');(e/'report.json').write_text(json.dumps(dict(time=datetime.datetime.now(datetime.timezone.utc).isoformat(),inputs=pins(),crashedExit=a,survivingExit=b,survivingDiskVerified=True,logSha256=sha(log)),indent=2)+'\n');verify(e);print('Evidence:',e)
    finally:
        for p in ps:
            if p.poll() is None:p.terminate();p.wait(15)
            p.stdin.close()
        for t in ts:t.join(5)
if __name__=='__main__':
    try:run() if sys.argv[1:] == ['run'] else verify(Path(sys.argv[2]) if len(sys.argv)>2 else D) if sys.argv[1:2]==['verify'] else sys.exit('run | verify [evidence]')
    except (ValueError,OSError,subprocess.SubprocessError) as ex:sys.exit('FAIL: '+str(ex))
