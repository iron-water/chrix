# SPDX-License-Identifier: GPL-2.0-or-later
"""Assemble or serve a local browser runtime. Only immutable static asset GET/HEAD routes; no execution API."""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import mimetypes
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit

ROOT=Path(__file__).resolve().parents[1];SOURCE=ROOT/'sdk/browser';FILES=('index.html','screen.css','screen.mjs','chrix.mjs','worker.mjs','opfs.mjs','control.mjs','media.mjs','routes.mjs');ALPINE='2826402c876e22d1ac0fa07d9324eb66273234aaaf8e81b8b8521db517e3c395';G1='7389e9b2f875cb982578573e0f59f07e4f7ad5d58c76d66899b7c489e0466d1d'
DEBIAN='3287d779063081d036e1e616ef0b41c601736ad46ad778ad048644a26eaa7450'
FILES+=('guest-http.mjs','files.mjs')
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def need(ok,why):
    if not ok:raise ValueError(why)
def prepare(a):
    dest=a.out.resolve();need(not dest.exists(),'new output directory required');need(sha(a.kernel)==a.kernel_pin and sha(a.root)==ALPINE and sha(a.base)==G1,'kernel, Alpine root or base initramfs digest mismatch');need(shutil.which('mke2fs'),'run prepare in a Linux builder with e2fsprogs')
    perf=runpy.run_path(str(ROOT/'tools/chrix-arm64-perf.py'));append=runpy.run_path(str(ROOT/'tools/chrix-initramfs.py'))['append'];dest.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent,prefix='.browser-stage-') as work:
        w=Path(work);out=w/'static';out.mkdir();cli=perf['reference'](a.archive.resolve(strict=True),w);pkg=cli.parents[1];need(perf['tree_digest'](pkg)==perf['RELEASE_TREE'],'unexpected host SDK tree');dist=pkg/'dist'
        for n in FILES:shutil.copyfile(SOURCE/n,out/n)
        for p in [dist/'web.mjs',dist/'node.mjs',*(dist/'_chunks').rglob('*.mjs')]:
            q=out/'vendor'/p.relative_to(dist);q.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(p,q)
        need(not list((out/'vendor').rglob('*.wasm')),'reference kernel must never be present in this runtime')
        boot=ROOT/'native/web';items=[('chrix-web-init',0o100755,(boot/'terminal-init.sh').read_bytes()),('web-terminal',0o100755,(boot/'terminal-session.sh').read_bytes())]
        need(subprocess.check_output([a.zig,'version'],text=True).strip()=='0.16.0','pinned Zig 0.16.0 required');agent=w/'web-agent';subprocess.run([a.zig,'cc','-target','aarch64-linux-musl','-mcpu=generic','-static','-Os','-s','-Wall','-Wextra','-Werror',SOURCE/'guest-agent.c','-o',agent],check=True);items.append(('chrix-web-agent',0o100755,agent.read_bytes()))
        relay=w/'relay';subprocess.run([a.zig,'cc','-target','aarch64-linux-musl','-mcpu=generic','-static','-Os','-s','-Wall','-Wextra','-Werror',boot/'loopback-http.c','-o',relay],check=True);items.append(('chrix-guest-http',0o100755,relay.read_bytes()))
        if a.smp:
            need(a.smp_pin and sha(a.smp)==a.smp_pin,'SMP kernel digest mismatch');shutil.copyfile(a.smp,out/'chrix-web-smp.wasm');probe=w/'parallel';subprocess.run([a.zig,'cc','-target','aarch64-linux-musl','-mcpu=generic','-static','-O2','-s','-Wall','-Wextra','-Werror',ROOT/'native/web/parallel-check.c','-o',probe],check=True);items.append(('chrix-parallel-check',0o100755,probe.read_bytes()))
        (out/'init.cpio').write_bytes(append(a.base.read_bytes(),items));shutil.copyfile(a.root,out/'alpine.erofs');shutil.copyfile(a.kernel,out/'chrix-web.wasm')
        disk=out/'blank.ext4'
        with disk.open('xb') as f:f.truncate(16<<20)
        subprocess.run(['mke2fs','-q','-F','-t','ext4','-m','0','-L','chrix-web','-E','lazy_itable_init=0,nodiscard',disk],check=True)
        m={'version':1,'backend':'chrix-web-up','source':'a406e9d3a6c491bafad70b48596d3ee6f66aee0e','hostSdk':perf['RELEASE']}
        for key,n in [('kernel','chrix-web.wasm'),('initrd','init.cpio'),('root','alpine.erofs'),('blank','blank.ext4')]:m[key]={'name':n,'size':(out/n).stat().st_size,'sha256':sha(out/n)}
        if a.smp:m['smp']={'name':'chrix-web-smp.wasm','size':a.smp.stat().st_size,'sha256':a.smp_pin}
        if a.debian:
            need(a.debian.stat().st_size==77791232 and sha(a.debian)==DEBIAN,'wrong pinned Debian EROFS');shutil.copyfile(a.debian,out/'debian.erofs');need(sha(out/'debian.erofs')==DEBIAN,'Debian image changed during copy');m['debian']={'name':'debian.erofs','size':77791232,'sha256':DEBIAN}
        (out/'manifest.json').write_text(json.dumps(m,indent=2)+'\n');(out/'local-inventory.json').write_text(json.dumps({p.relative_to(out).as_posix():sha(p) for p in sorted(out.rglob('*')) if p.is_file()},indent=2)+'\n');out.rename(dest)
    print('Local static runtime:',dest,'; inventory SHA-256:',sha(dest/'local-inventory.json'))

def server(directory,port,pin):
    base=directory.resolve(strict=True);index=base/'local-inventory.json';need(sha(index)==pin,'runtime inventory pin mismatch');listed=json.loads(index.read_bytes());files={}
    for n,h in listed.items():
        p=(base/n).resolve(strict=True);need(p.is_relative_to(base) and p.is_file() and sha(p)==h,'static asset mismatch: '+n);files['/'+n]=p
    files['/']=files['/index.html'];need('/chrix-web.wasm' in files and '/vendor/unkernel.wasm' not in files,'unexpected engine')
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*_):pass
        def reply(self,body):
            if self.headers.get('Host') not in (f'127.0.0.1:{self.server.server_port}',f'localhost:{self.server.server_port}'):self.send_error(400);return
            f=files.get(urlsplit(self.path).path)
            if f is None:self.send_error(404);return
            mime={'.mjs':'text/javascript','.wasm':'application/wasm','.cpio':'application/octet-stream','.erofs':'application/octet-stream','.ext4':'application/octet-stream'}.get(f.suffix,mimetypes.guess_type(f.name)[0] or 'application/octet-stream')
            self.send_response(200);self.send_header('Content-Type',mime);self.send_header('Content-Length',str(f.stat().st_size));self.send_header('Cache-Control','no-cache');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Cross-Origin-Opener-Policy','same-origin');self.send_header('Cross-Origin-Embedder-Policy','require-corp');self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'self' blob:; object-src 'none'; base-uri 'none'");self.end_headers()
            if body:
                try:
                    with f.open('rb') as src:shutil.copyfileobj(src,self.wfile)
                except (BrokenPipeError,ConnectionResetError):pass
        def do_GET(self):self.reply(True)
        def do_HEAD(self):self.reply(False)
    return ThreadingHTTPServer(('127.0.0.1',port),Handler)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='cmd',required=True);q=s.add_parser('prepare')
    for n in ('out','kernel','root','base','archive'):q.add_argument('--'+n,type=Path,required=True)
    q.add_argument('--kernel-pin',required=True);q.add_argument('--smp',type=Path);q.add_argument('--smp-pin');q.add_argument('--debian',type=Path);q.add_argument('--zig',default='zig');v=s.add_parser('serve');v.add_argument('directory',type=Path);v.add_argument('--pin',required=True);v.add_argument('--port',type=int,default=8765);a=p.parse_args()
    if a.cmd=='prepare':prepare(a)
    else:
        with server(a.directory,a.port,a.pin) as http:print(f'http://127.0.0.1:{http.server_port}/',flush=True);http.serve_forever()
