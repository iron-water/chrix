"""Offline Windows device/broker acceptance. Fresh owned disks/shares; all host listeners are loopback."""
import argparse,datetime,hashlib,json,os,re,shutil,socket,subprocess,sys,threading,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BIN=ROOT/'.work/product';IM=ROOT/'.work/g1/images';CASES=['device-ro','device-rw','offline','network'];SHA=lambda p: hashlib.file_digest(p.open('rb'),'sha256').hexdigest()
def need(ok,why):
    if not ok:raise ValueError(why)
def inputs():
    inp=[BIN/'chrix.exe',BIN/'chrix.dll',BIN/'chrix-job.dll',BIN/'virtio.cpio',*[BIN/'worker'/s for s in ['Chrix.Worker.exe','Chrix.Worker.dll','Chrix.Worker.runtimeconfig.json','chrix-kernel.dll','chrix-device-shim.dll','chrix-net.exe','build-inputs.txt','kernel.config']],*[IM/s for s in ['ubuntu.squashfs','blank-overlay.ext4']]];return {p.relative_to(ROOT).as_posix():SHA(p) for p in inp}
def recipe():
    h=hashlib.sha256();files=[*(ROOT/'native/g3').rglob('*'),*(ROOT/'native/x64').glob('Engine*.cs'),*(ROOT/'product').glob('*'),Path(__file__).resolve(),*(ROOT/'tools'/s for s in ('chrix-kernel.sh','chrix-guest.sh','chrix-build.ps1','chrix-initramfs.py'))];
    for p in sorted(set(files)):
        if p.is_file() and not {'obj','bin','__pycache__'}.intersection(p.parts):h.update(p.relative_to(ROOT).as_posix().encode()+b'\0'+p.read_bytes().replace(b'\r\n',b'\n')+b'\0')
    return h.hexdigest()

def check(name,text):
    broker=re.search(r'^\[broker\] appContainer=true capabilities=0 jobLimit=1 calls=(\d+) denied=(\d+) exit=0$',text,re.M);need(broker is not None and int(broker[1])>0 and int(broker[2])>0,'no verified broker/token denial')
    line=re.findall(r'^\[devices\] (.*)$',text,re.M);need(len(line)==1,'missing summary');j=json.loads(line[0]);need(j['rc']==0 and j['mmio']>0 and j['retired']>0 and j['handoffs']>0 and all(d['Rejects']==0 for d in j['devices']),'device errors');devs=j['devices'];con=devs[0];need(con['Id']==3 and con['tx']>0 and con['Resets']>0,'missing console')
    if name.startswith('device-'):
        ro=name=='device-ro';need(all(s in text for s in ['virtio_console','G3-SIZE 80x24','G3-VSOCK cid=2 port=4040','denied=4041',f'G3-BLOCK lower=virtio-blk-ro upper=ext4 boots={1 if ro else 2}', 'G3-9P read=ok write='+('denied' if ro else 'ok'),'G3-CONSOLE-RX ok','G3-GUEST PASS']),'missing guest result');need(con['rx']>=18 and [d['Id'] for d in devs]==[3,2,2,19,9] and devs[1]['writes']==0 and devs[1]['reads']>0 and devs[2]['writes']>0 and devs[2]['flush']>0,'block or RX evidence')
    else:
        need('G3-NET PASS' in text,'no guest networking verdict');ids=[d['Id'] for d in devs]
        if name=='offline':need(1 not in ids and 'offline=no-adapter' in text,'offline adapter exposed')
        else:need(1 in ids and devs[-1]['Completions']>0 and all(x in text for x in ['dns=host.chrix.internal:192.168.127.254','outbound=tcp,udp host-loopback=ok','inbound=tcp host-published=ok']),'network guest checks failed')

def guest(args,log,action=None,timeout=75):
    p=subprocess.Popen([BIN/'chrix.exe',*args],cwd=BIN,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW);err=[]
    with log.open('wb') as f:
        def consume():
            try:
                buf=b'';called=False;interrupt=False
                while chunk:=p.stdout.read1(65536):
                    f.write(chunk);f.flush();buf=(buf+chunk)[-8192:]
                    if action and not called and action[0] in buf:called=True;action[1](p)
                    if not interrupt and b'G3-INT-READY' in buf:interrupt=True;p.stdin.write(b'\x03');p.stdin.flush()
            except Exception as ex:err.append(str(ex))
        t=threading.Thread(target=consume);t.start()
        try:rc=p.wait(timeout)
        except subprocess.TimeoutExpired:p.kill();p.wait();rc=124
        finally:t.join(10);p.stdin.close();p.stdout.close()
    need(rc==0 and not err,f'exit={rc} {err}: see {log}');return log.read_bytes().decode('utf8','replace').replace('\r','')
def record(name,s,e):
    check(name,s);lines=[l for l in s.splitlines() if l.startswith(('G3-','[devices]','[broker]','[chrix]')) or 'virtio_blk virtio' in l or 'initramfs sentinel' in l or 'Run /' in l];p=e/(name+'.log');p.write_bytes(('\n'.join(lines)+'\n').encode());check(name,p.read_text());return SHA(p)
def run():
    need(sys.platform=='win32','Windows only');pins=inputs();rh=recipe();d=BIN/('accept-'+uuid.uuid4().hex[:12]);e=d/'evidence';e.mkdir(parents=True);print('RUN',d,flush=True);rows={};f=BIN/'virtio.cpio';disk=IM/'ubuntu.squashfs';ov=d/'overlay.ext4';shutil.copyfile(IM/'blank-overlay.ext4',ov)
    def args(init,mode='interp'):return ['boot',f,SHA(f),f'console=hvc0 rdinit=/{init}','256',mode]
    for i,name in enumerate(CASES[:2]):
        share=d/name;share.mkdir();(share/'hello.txt').write_bytes(b'host-to-guest\n');a=args('device-probe','interp' if i==0 else 'jit');a[3]+=' g3burst=1 g3share='+('ro' if i==0 else 'rw');a+=['--lower',disk,SHA(disk),'--upper',ov,'--share-'+('ro' if i==0 else 'rw'),share,'--offline','--timeout','60'];print(name,flush=True)
        def send(p):p.stdin.write(b'console-roundtrip\n');p.stdin.flush()
        s=guest(a,d/(name+'.raw'),(b'G3-CONSOLE-READY',send));need('G3-INT foreground=SIGINT' in s and f'G3-LARGE bytes=8388608 flush=ok direct-read=ok boot={i+1}' in s,'missing foreground SIGINT or large split I/O');rows[name]=record(name,s,e);need((share/'result.txt').read_bytes()==b'guest-to-host\n' if i else not (share/'result.txt').exists(),'host file verification')
    a=args('net-probe');a[3]+=' netcase=offline';rows['offline']=record('offline',guest([*a,'--offline','--timeout','45'],d/'offline.raw'),e)
    with socket.socket() as tcp,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
        tcp.bind(('127.0.0.1',0));tcp.listen(1);tcp.settimeout(30);udp.bind(('127.0.0.1',0));udp.settimeout(30);observed=[]
        def tc():
            with tcp.accept()[0] as c:data=c.recv(64);c.sendall(data);observed.append(('tcp',data))
        def ud():data,addr=udp.recvfrom(64);udp.sendto(data,addr);observed.append(('udp',data))
        ts=[threading.Thread(target=x,daemon=True) for x in (tc,ud)];[t.start() for t in ts]
        with socket.socket() as temp:temp.bind(('127.0.0.1',0));hp=temp.getsockname()[1]
        def inbound(_):
            with socket.create_connection(('127.0.0.1',hp),timeout=7) as c:c.sendall(b'PING');observed.append(('pub',c.recv(4)))
        a=args('net-probe');a[3]+=f' tcpport={tcp.getsockname()[1]} udpport={udp.getsockname()[1]}';a+=['--forward',f'127.0.0.1:{hp}=19090','--timeout','55'];print('network',flush=True)
        s=guest(a,d/'network.raw',(b'G3-NET-INBOUND-READY',inbound));[t.join(5) for t in ts];need(dict(observed)=={'tcp':b'g3-echo','udp':b'g3-echo','pub':b'PONG'},'host echo mismatch');rows['network']=record('network',s,e)
    def command(*args):return subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=25,creationflags=subprocess.CREATE_NO_WINDOW)
    v=command(BIN/'worker/Chrix.Worker.exe','--selftest');need(v.returncode==0 and b'nine negative chains/registers=9' in v.stdout,'transport unit');(e/'transport.log').write_bytes(v.stdout.replace(b'\r\n',b'\n'))
    bad=command(BIN/'worker/Chrix.Worker.exe','--direct');need(bad.returncode!=0,'direct worker allowed');bad=command(BIN/'chrix.exe','boot',f,'0'*64,'console=hvc0','256','interp','--offline');need(bad.returncode!=0 and b'initramfs digest mismatch' in bad.stdout,'bad initrd not rejected');bad=command(BIN/'chrix.exe',*args('device-probe'),'--lower',disk,'0'*64,'--offline');need(bad.returncode!=0 and b'root image digest mismatch' in bad.stdout,'bad lower not rejected')
    need(pins==inputs() and rh==recipe(),'inputs changed');rep=dict(schema=2,time=datetime.datetime.now(datetime.timezone.utc).isoformat(),recipe=rh,inputs=pins,checks=rows,transport=SHA(e/'transport.log'),refusals=['direct-worker','initrd-digest','root-digest'],raw={n:SHA(d/(n+'.raw')) for n in CASES});(e/'report.json').write_text(json.dumps(rep,indent=2)+'\n');verify(e);print('Evidence:',e)
def verify(e):
    rep=json.loads((e/'report.json').read_text());need(rep['schema']==2 and rep['recipe']==recipe() and rep['inputs']==inputs() and set(rep['checks'])==set(CASES) and rep['transport']==SHA(e/'transport.log') and rep['refusals']==['direct-worker','initrd-digest','root-digest'],'archive inputs mismatch');
    for n,h in rep['checks'].items():p=e/(n+'.log');need(SHA(p)==h,'log changed');check(n,p.read_text(encoding='utf8'))
    print('PASS real Linux virtio-console/blk/vsock/9p/net, zero-capability AppContainer, resource broker, two disk boots, local TCP/UDP/DNS and inbound, offline denial')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('task',choices=['run','verify']);p.add_argument('--evidence',type=Path,default=ROOT/'docs/evidence/product-dev/devices');a=p.parse_args()
    try:run() if a.task=='run' else verify(a.evidence)
    except (OSError,ValueError,subprocess.SubprocessError) as ex:sys.exit('FAIL: '+str(ex))
