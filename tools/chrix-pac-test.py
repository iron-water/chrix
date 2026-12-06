"""Locally served synthetic PAC, resolved by actual WinHTTP. No external DNS, WPAD or system edits."""
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import argparse,datetime,hashlib,json,os,runpy,subprocess,sys,threading,time,uuid
R=Path(__file__).resolve().parents[1];B=R/'.work/product';T=R/'tools/chrix-host-proxy.py';D=R/'docs/evidence/product-dev/pac'
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def pins(bin):return {s:sha(bin/s) for s in ['chrix.exe','worker/chrix-net.exe','worker/Chrix.Worker.exe','worker/chrix-kernel.dll','assets/manifest.json']}
def check(b,e):
    j=json.loads((e/'report.json').read_bytes());assert j['artifacts']==pins(b) and j['adapter']==sha(T) and j['test']==sha(Path(__file__)) and j['direct'] and j['guestProxy200'] and j['missingPacFailed'] and j['targetRequests']==1;print('PASS WinHTTP local PAC PROXY/DIRECT, actual Ubuntu request via broker, missing PAC denies with no direct fallback')
def run(bin):
    d=B/('pac-'+uuid.uuid4().hex[:12]);e=d/'evidence';e.mkdir(parents=True);print('RUN',d,flush=True);env={**os.environ,'CHRIX_HOME':str(d/'envs'),'CHRIX_ASSETS':str(bin/'assets/manifest.json'),'CHRIX_RUNTIME':str(bin/'worker')};exe=bin/'chrix.exe';seen=[];dispatch=runpy.run_path(str(T))['resolve'];target='http://fixture.invalid/probe'
    class Fixture(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            if self.path=='/policy.pac':content=f'function FindProxyForURL(url,host) {{ return host == "fixture.invalid" ? "PROXY 127.0.0.1:{self.server.server_port}" : "DIRECT"; }}'.encode();typ='application/x-ns-proxy-autoconfig'
            elif self.path==target:content=b'CHRIX-PAC-FROM-GUEST';typ='text/plain'
            else:self.send_error(404);return
            self.send_response(200);self.send_header('Content-Type',typ);self.send_header('Content-Length',str(len(content)));self.end_headers();self.wfile.write(content)
        def log_message(self,*args):pass
    def cli(*cmd,t=150):return subprocess.run([exe,*cmd],env=env,capture_output=True,stdin=subprocess.DEVNULL,timeout=t,creationflags=subprocess.CREATE_NO_WINDOW)
    with ThreadingHTTPServer(('127.0.0.1',0),Fixture) as s,(d/'boot.raw').open('wb') as log:
        listener=threading.Thread(target=s.serve_forever,daemon=True);listener.start();u=f'http://127.0.0.1:{s.server_port}';pac=u+'/policy.pac';p=None
        try:
            assert dispatch('http://other.invalid/',pac)=='DIRECT';assert dispatch(target,pac)==f'http://host.chrix.internal:{s.server_port}';assert cli('create','pac','trusted').returncode==0;p=subprocess.Popen([exe,'start','pac'],env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW);end=time.monotonic()+330
            while time.monotonic()<end and p.poll() is None:
                r=cli('exec','pac','printf READY','--timeout','4',t=20)
                if r.returncode==0 and r.stdout==b'READY':break
                time.sleep(.5)
            else:raise RuntimeError('guest did not start')
            def get(source):return subprocess.run([sys.executable,T,'get',target,'--pac',source,'--environment','pac','--bin',bin],env=env,capture_output=True,timeout=145)
            r=get(pac);assert r.returncode==0 and r.stdout==b'CHRIX-PAC-FROM-GUEST',(r.returncode,r.stdout,r.stderr);bad=get(u+'/missing.pac');assert bad.returncode!=0 and seen.count(target)==1,(bad.returncode,seen);assert cli('stop','pac',t=230).returncode==0 and p.wait(20)==0
        finally:
            if p and p.poll() is None:p.terminate();p.wait(20)
            s.shutdown();listener.join(5)
    j=dict(time=datetime.datetime.now(datetime.timezone.utc).isoformat(),artifacts=pins(bin),adapter=sha(T),test=sha(Path(__file__)),direct=True,guestProxy200=True,missingPacFailed=True,targetRequests=seen.count(target),rawSha=sha(d/'boot.raw'));(e/'report.json').write_text(json.dumps(j,indent=2)+'\n');check(bin,e);print('Evidence:',e)
if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('task',choices=['run','verify']);a.add_argument('--bundle',required=True,type=Path);a.add_argument('--evidence',default=D,type=Path);o=a.parse_args();run(o.bundle.resolve()) if o.task=='run' else check(o.bundle.resolve(),o.evidence)
