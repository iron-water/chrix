"""Explicit guest HTTP-proxy acceptance, entirely local. Does not inspect or alter the system proxy.
The fixture proxy answers locally; it NEVER forwards to a real Internet host.
"""
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import argparse,datetime,hashlib,json,os,socket,subprocess,sys,threading,time,uuid
R=Path(__file__).resolve().parents[1];B=R/'.work/product';DEFAULT=R/'docs/evidence/product-dev/proxy'
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def pins(bundle):return {f:sha(bundle/f) for f in ['chrix.exe','worker/chrix-net.exe','assets/manifest.json','worker/Chrix.Worker.exe','worker/chrix-kernel.dll']}
def check(e,b):
    j=json.loads((e/'report.json').read_text());assert j['artifacts']==pins(b) and j['script']==sha(Path(__file__)) and j['allow']==200 and j['refuse']==502 and j['afterNetworkRevoke']=='not-delivered' and j['publishedUdp']=='PONG' and len(j['observed'])==2;print('PASS Ubuntu HTTP proxy 200/502 and revocation; actual host-to-guest UDP published on loopback')
def run(b):
    root=B/('proxy-'+uuid.uuid4().hex[:12]);e=root/'evidence';e.mkdir(parents=True);env={**os.environ,'CHRIX_HOME':str(root/'envs'),'CHRIX_RUNTIME':str(b/'worker'),'CHRIX_ASSETS':str(b/'assets/manifest.json')};print('RUN',root,flush=True);exe=b/'chrix.exe';calls=[]
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append(self.path);self.send_response(200 if self.path.endswith('/allow') else 502);self.send_header('Connection','close');self.end_headers();self.wfile.write(b'chrix-local-proxy\n')
        def log_message(self,*args):pass
    def cli(*args,timeout=145):return subprocess.run([exe,*args],env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout,creationflags=subprocess.CREATE_NO_WINDOW)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    assert cli('create','proxytest','trusted','--forward',f'udp:127.0.0.1:{port}=19831').returncode==0
    with ThreadingHTTPServer(('127.0.0.1',0),Handler) as proxy,(root/'boot.raw').open('wb') as log:
        thread=threading.Thread(target=proxy.serve_forever,daemon=True);thread.start();broker=subprocess.Popen([exe,'start','proxytest'],env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            end=time.monotonic()+330
            while time.monotonic()<end and broker.poll() is None:
                r=cli('exec','proxytest','printf OK','--timeout','4',timeout=20)
                if r.returncode==0 and r.stdout==b'OK':break
                time.sleep(.5)
            else:raise RuntimeError('agent readiness deadline')
            def get(path):
                url='http://127.0.0.1:9/'+path
                cmd=f"http_proxy=http://host.chrix.internal:{proxy.server_port} no_proxy='' python3 - '{url}' <<'PY'\nimport sys,urllib.request,urllib.error\ntry:\n with urllib.request.urlopen(sys.argv[1],timeout=3) as f:print(f.status, f.read().decode().strip())\nexcept urllib.error.HTTPError as e:print(e.code)\nexcept OSError:print('DISCONNECTED')\nPY"
                r=cli('exec','proxytest',cmd);assert r.returncode==0,r.stdout;return r.stdout.strip()
            assert get('allow')==b'200 chrix-local-proxy' and get('refuse')==b'502'
            udp="python3 - <<'PY'\nimport socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('',19831));s.settimeout(25);open('/run/chrix-udp-ready','x').close();data,peer=s.recvfrom(32);assert data==b'PING';s.sendto(b'PONG',peer)\nPY"
            listener=subprocess.Popen([exe,'exec','proxytest',udp],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW)
            try:
                end=time.monotonic()+60
                while time.monotonic()<end and listener.poll() is None:
                    if cli('exec','proxytest','test -f /run/chrix-udp-ready').returncode==0:break
                    time.sleep(.4)
                else:raise RuntimeError('guest UDP bind failed')
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udpClient:udpClient.settimeout(12);udpClient.sendto(b'PING',('127.0.0.1',port));assert udpClient.recv(4)==b'PONG'
                assert listener.wait(25)==0
            finally:
                if listener.poll() is None:listener.terminate();listener.wait(10)
            assert cli('revoke','proxytest','network').returncode==0;assert get('revoked')==b'DISCONNECTED';assert calls==['http://127.0.0.1:9/allow','http://127.0.0.1:9/refuse'];assert cli('stop','proxytest',timeout=225).returncode==0 and broker.wait(20)==0
        finally:
            if broker.poll() is None:broker.terminate();broker.wait(15)
            proxy.shutdown();thread.join(5)
    j=dict(time=datetime.datetime.now(datetime.timezone.utc).isoformat(),artifacts=pins(b),script=sha(Path(__file__)),allow=200,refuse=502,publishedUdp='PONG',afterNetworkRevoke='not-delivered',observed=calls,rawSha=sha(root/'boot.raw'));(e/'report.json').write_text(json.dumps(j,indent=2)+'\n');check(e,b);print('Evidence:',e)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('task',choices=['run','verify']);p.add_argument('--bundle',required=True,type=Path);p.add_argument('--evidence',type=Path,default=DEFAULT);a=p.parse_args();run(a.bundle.resolve()) if a.task=='run' else check(a.evidence,a.bundle.resolve())
