# SPDX-License-Identifier: GPL-2.0-or-later
"""Run the local integration in a disposable headless Chromium or Firefox profile, never the user's profile."""
import argparse
import json
from pathlib import Path
import queue
import runpy
import secrets
import subprocess
import sys
import tempfile
import threading
from urllib.parse import urlsplit

ROOT=Path(__file__).resolve().parents[2]

def main(a):
    site=runpy.run_path(str(ROOT/'tools/chrix-browser.py'));base=a.runtime.resolve(strict=True);http=site['server'](base,0,a.pin);addr=f'http://127.0.0.1:{http.server_port}';token=secrets.token_hex(16);receipt=queue.Queue();src=Path(__file__).with_name('local.mjs').read_bytes();page=b'<!doctype html><meta charset=utf-8><title>Chrix local integration</title><script type=module src="/test.mjs"></script>'
    if a.ui:
        src=Path(__file__).with_name('ui.mjs').read_bytes();page=(base/'index.html').read_bytes().replace(b'</body>',b'<script type="module" src="/test.mjs"></script></body>')
    if a.media:src=Path(__file__).with_name('media.mjs').read_bytes()
    if a.routes:src=Path(__file__).with_name('routes.mjs').read_bytes()
    apk=None
    if a.routes:
        if not a.httpd_apk or site['sha'](a.httpd_apk)!='6584ad4f15c6f760d858420d029dcd288f9646407eeec04d7505fd5f7cb77e4d':raise ValueError('expected Alpine v3.24/main aarch64 darkhttpd-1.17-r0.apk (test-only local input)')
        apk=a.httpd_apk.read_bytes()
    class Test(http.RequestHandlerClass):
        def do_GET(self):
            n=urlsplit(self.path).path
            if apk and n=='/fixture/'+token+'.apk':self.send_response(200);self.send_header('Content-Length',str(len(apk)));self.end_headers();self.wfile.write(apk);return
            if n not in ('/test','/test.mjs'):return super().do_GET()
            data=page if n=='/test' else src;self.send_response(200);self.send_header('Content-Type','text/html' if n=='/test' else 'text/javascript');self.send_header('Content-Length',str(len(data)));self.send_header('Cross-Origin-Opener-Policy','same-origin');self.send_header('Cross-Origin-Embedder-Policy','require-corp');self.end_headers();self.wfile.write(data)
        def do_POST(self):
            if self.path!='/receipt/'+token or self.headers.get('Origin')!=addr:self.send_error(404);return
            n=int(self.headers.get('Content-Length','-1'))
            if not 0<n<=16384:self.send_error(413);return
            result=json.loads(self.rfile.read(n));receipt.put(result);self.send_response(204);self.end_headers()
    http.RequestHandlerClass=Test;a.out_parent.mkdir(parents=True,exist_ok=True);d=Path(tempfile.mkdtemp(prefix='browser-',dir=a.out_parent.resolve()));print('Evidence:',d,flush=True);t=threading.Thread(target=http.serve_forever,daemon=True);t.start();reports=[];success=False
    try:
        with (d/'browser.log').open('xb') as log:
            url=addr+'/test?id='+token+'&cpus='+str(a.cpus)+'&distro='+a.distro;profile=d/'profile';browser=a.browser.resolve(strict=True)
            if browser.stem.lower()=='firefox':
                profile.mkdir();(profile/'user.js').write_text('user_pref("browser.shell.checkDefaultBrowser",false);\nuser_pref("datareporting.healthreport.uploadEnabled",false);\nuser_pref("app.update.auto",false);\n');flags=['-headless','-no-remote','-new-instance','-profile',str(profile)]
            else:flags=['--headless=new','--no-first-run','--disable-default-apps','--disable-extensions','--disable-background-networking','--no-default-browser-check','--user-data-dir='+str(profile)]
            proc=subprocess.Popen([browser,*flags,url],stdin=subprocess.DEVNULL,stdout=log,stderr=log,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
            try:
                count=1 if a.media or a.routes else 4
                for phase in range(count):
                    row=receipt.get(timeout=180);reports.append(row);print('phase',phase,'ok',row.get('ok'),row.get('error',''),flush=True)
                    if not row.get('ok') or row.get('phase')!=phase:break
                success=len(reports)==count and all(x['ok'] for x in reports)
            finally:
                if proc.poll() is None:proc.terminate();proc.wait(15)
    except queue.Empty:reports.append({'ok':False,'error':'renderer did not post receipt before the deadline'});
    finally:http.shutdown();http.server_close();t.join();(d/'report.json').write_text(json.dumps({'passed':success,'ui':a.ui,'media':a.media,'routes':a.routes,'cpus':a.cpus,'distro':a.distro,'browser':a.browser.name,'staticRuntimeSha256':a.pin,'phases':reports},indent=2)+'\n',encoding='utf8')
    return 0 if success else 1
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--browser',type=Path,required=True);p.add_argument('--runtime',type=Path,required=True);p.add_argument('--pin',required=True);p.add_argument('--cpus',type=int,choices=(1,2,4),default=1);p.add_argument('--distro',choices=('alpine','debian'),default='alpine');mode=p.add_mutually_exclusive_group();mode.add_argument('--ui',action='store_true');mode.add_argument('--media',action='store_true');mode.add_argument('--routes',action='store_true');p.add_argument('--httpd-apk',type=Path,help='pinned local darkhttpd package for --routes');p.add_argument('--out-parent',type=Path,required=True);a=p.parse_args()
    if a.distro!='alpine' and (a.ui or a.media or a.routes):p.error('these presentation fixtures qualify Alpine only')
    sys.exit(main(a))
