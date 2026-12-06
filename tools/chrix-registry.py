"""Locked, loopback-only npm tarball fixture. Never runs npm scripts and never proxies a request.
For Linux-x64/glibc tests, downloaded bytes must match every SHA-512 in the existing lock.
"""
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import urlsplit
from urllib.request import urlopen,Request
from concurrent.futures import ThreadPoolExecutor
import argparse,base64,hashlib,json,os,shutil,sys,tempfile
R=Path(__file__).resolve().parents[1];P=R/'tests/npm-install';CACHE=R/'.work/npm-fixture'
def accept(items,want):return not items or ('!'+want not in items and (want in items or all(v.startswith('!') for v in items)))
def entries():
    lock=json.loads((P/'package-lock.json').read_text());assert lock['lockfileVersion']==3;rows={}
    for name,rec in lock['packages'].items():
        if not name:continue
        if not all(accept(rec.get(k),v) for k,v in [('os','linux'),('cpu','x64'),('libc','glibc')]):continue
        url=urlsplit(rec['resolved']);sri=rec['integrity'].split('-');assert url.scheme=='https' and url.netloc=='registry.npmjs.org' and not url.query and not url.fragment and url.path.endswith('.tgz') and '..' not in url.path and len(sri)==2 and sri[0]=='sha512';digest=base64.b64decode(sri[1],validate=True).hex();assert len(digest)==128
        assert url.path not in rows or rows[url.path]==(url.geturl(),digest);rows[url.path]=(url.geturl(),digest)
    assert len(rows)>20;return rows
def main(a):
    items=entries();cache=a.cache.resolve();manifest=hashlib.sha256((P/'package-lock.json').read_bytes()).hexdigest();print(f'Linux x64/glibc: {len(items)} locked tarballs, lock sha256={manifest}',flush=True)
    if a.task=='list':return
    def ensure(v):
        url,hexd=v;path=cache/hexd
        if not path.is_file():
            if a.task!='prepare':raise ValueError('missing preverified tarball for '+url)
            cache.mkdir(parents=True,exist_ok=True);fd,tmp=tempfile.mkstemp(dir=cache,suffix='.part');tmp=Path(tmp)
            try:
                with os.fdopen(fd,'wb') as f,urlopen(Request(url,headers={'User-Agent':'chrix-locked-fixture/1'}),timeout=35) as src:shutil.copyfileobj(src,f,1024*1024)
                with tmp.open('rb') as f:assert hashlib.file_digest(f,'sha512').hexdigest()==hexd,url
                os.replace(tmp,path)
            finally:tmp.unlink(missing_ok=True)
        with path.open('rb') as f:assert hashlib.file_digest(f,'sha512').hexdigest()==hexd,url
    with ThreadPoolExecutor(max_workers=4) as pool:list(pool.map(ensure,items.values()))
    if a.task!='serve':print('PASS locked registry fixture; no dependency code executed');return
    class Handler(BaseHTTPRequestHandler):
        def send(self,body):
            item=items.get(self.path)
            if item is None:self.send_error(404);return
            path=cache/item[1];self.send_response(200);self.send_header('Content-Type','application/octet-stream');self.send_header('Content-Length',str(path.stat().st_size));self.end_headers()
            if body:
                with path.open('rb') as f:shutil.copyfileobj(f,self.wfile)
        def do_GET(self):self.send(True)
        def do_HEAD(self):self.send(False)
    with ThreadingHTTPServer(('127.0.0.1',a.port),Handler) as s:print('Local read-only registry on',s.server_address,flush=True);s.serve_forever()
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('task',choices=['list','prepare','verify','serve']);p.add_argument('--cache',type=Path,default=CACHE);p.add_argument('--port',type=int,default=18219);main(p.parse_args())
