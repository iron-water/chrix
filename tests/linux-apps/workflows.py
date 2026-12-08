# SPDX-License-Identifier: GPL-2.0-or-later
"""Ordinary, unmodified Ubuntu programs. Run in a disposable, offline ARM64 guest."""
import hashlib
import http.server
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading

os.environ.update(LC_ALL='C', TZ='UTC', PATH='/usr/bin:/bin')
PAYLOAD = bytes(range(256)) * 8 + b'\0end\n'


def need(ok, why):
    if not ok:
        raise ValueError(why)


def run(*argv, expected=0, data=None):
    p = subprocess.run(argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=75)
    need(p.returncode == expected, f'{argv[0]}: exit {p.returncode} (expected {expected}): {p.stderr[-400:]!r}')
    return p.stdout


def stream():
    text=b'apple 2\npear 8\napple 5\npear 1\nbanana 3\n'
    cmd="/usr/bin/mawk '{a[$1]+=$2} END {for (k in a) print k, a[k]}' | /usr/bin/sort | /usr/bin/sed 's/ /=/'"
    output=run('/usr/bin/bash','--noprofile','--norc','-o','pipefail','-c',cmd,data=text)
    need(output==b'apple=7\nbanana=3\npear=9\n','pipeline contents')
    need(run('/usr/bin/grep','-Fx','apple=7',data=output)==b'apple=7\n','grep match')
    need(not run('/usr/bin/grep','-F','plum',data=output,expected=1),'grep no-match')
    return {'text':output.decode(), 'noMatchExit':1}


def archive():
    Path('src').mkdir();Path('src/log.txt').write_text('original\n');Path('src/bytes.bin').write_bytes(PAYLOAD)
    run('/usr/bin/tar','-czf','backup.tgz','-C','src','log.txt','bytes.bin');run('/usr/bin/gzip','-t','backup.tgz')
    need(run('/usr/bin/tar','-tzf','backup.tgz')==b'log.txt\nbytes.bin\n','archive member names')
    Path('unpacked').mkdir();run('/usr/bin/tar','-xzf','backup.tgz','-C','unpacked')
    need(Path('unpacked/bytes.bin').read_bytes()==PAYLOAD and Path('unpacked/log.txt').read_bytes()==b'original\n','archive round-trip')
    boot=Path('backup.tgz').read_bytes();Path('truncated.gz').write_bytes(boot[:-6]);run('/usr/bin/gzip','-t','truncated.gz',expected=1)
    return {'members':['log.txt','bytes.bin'],'sha256':hashlib.sha256(PAYLOAD).hexdigest(),'truncatedExit':1}


def database():
    con=sqlite3.connect('records.sqlite')
    with con:
        con.execute('create table ledger (item text primary key, n integer not null)');con.executemany('insert into ledger values (?,?)',[('tea',4),('rice',7)])
    try:
        with con:
            con.execute('update ledger set n=99');con.execute("insert into ledger values ('tea',1)")
    except sqlite3.IntegrityError:pass
    else:raise ValueError('duplicate not rejected')
    con.close()
    query="import sqlite3; c=sqlite3.connect('file:records.sqlite?mode=ro',uri=True); print(c.execute('select sum(n) from ledger').fetchone()[0],c.execute('pragma integrity_check').fetchone()[0]); c.close()"
    need(run('/usr/bin/python3','-I','-B','-c',query)==b'11 ok\n','cross-process database reopen/rollback')
    return {'rows':2,'sum':11,'rollback':True,'integrity':'ok','sqliteVersion':sqlite3.sqlite_version}


def http_client():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path!='/fixture':self.send_error(404);return
            self.send_response(200);self.send_header('Content-Length',str(len(PAYLOAD)));self.end_headers();self.wfile.write(PAYLOAD)
        def log_message(self,*args):pass
    with http.server.HTTPServer(('127.0.0.1',0),Handler) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            root=f'http://127.0.0.1:{server.server_port}';args=['/usr/bin/curl','--disable','--noproxy','*','--proto','=http','--max-time','15','--fail','--silent']
            need(run(*args,root+'/fixture')==PAYLOAD,'curl binary response');run(*args,root+'/missing',expected=22)
        finally:server.shutdown();thread.join(8)
    return {'bodySha256':hashlib.sha256(PAYLOAD).hexdigest(),'http404Exit':22}


def edit():
    p=Path('note.txt');p.write_bytes(b'one\ntwo\n');run('/usr/bin/sed','-i','s/^two$/three/',str(p))
    need(p.read_bytes()==b'one\nthree\n','saved wrong bytes');Path('other.txt').write_text('one\ntwo\n')
    diff=run('/usr/bin/diff','-u','--label','before','--label','after','other.txt','note.txt',expected=1)
    need(b'-two\n+three\n' in diff,'diff did not see saved edit');run('/usr/bin/diff','note.txt','note.txt')
    return {'saved':p.read_text(),'differentExit':1,'equalExit':0}


CASES={'text':stream,'archive':archive,'sqlite':database,'http':http_client,'edit':edit}
TOOLS=('bash','mawk','sort','sed','grep','gzip','tar','python3','curl','diff','dpkg-query')


def identity():
    need(os.uname().machine=='aarch64' and 'VERSION_ID="26.04"' in Path('/etc/os-release').read_text(),'Ubuntu ARM64 required')
    tools={}
    for n in TOOLS:
        p=Path('/usr/bin')/n
        with p.open('rb') as f:
            h=f.read(64);need(h[:6]==b'\x7fELF\x02\x01' and int.from_bytes(h[18:20],'little')==183,n+' is not an ARM64 ELF')
            start=struct.unpack_from('<Q',h,32)[0];size,count=struct.unpack_from('<HH',h,54);interp=None
            for i in range(count):
                f.seek(start+i*size);ph=f.read(size)
                if struct.unpack_from('<I',ph)[0]==3:
                    off=struct.unpack_from('<Q',ph,8)[0];nbytes=struct.unpack_from('<Q',ph,32)[0];need(0<nbytes<=4096,'PT_INTERP length');f.seek(off);interp=f.read(nbytes).rstrip(b'\0').decode();break
        need(p.resolve().name!='busybox',n+' is not the distribution program');tools[n]={'file':str(p.resolve()),'interpreter':interp}
    versions=run('/usr/bin/dpkg-query','-W','-f=${binary:Package} ${Version}\n','bash','mawk','tar','gzip','curl','python3','sed','grep','diffutils','coreutils').decode().strip().splitlines()
    need(len(versions)==10 and tools['bash']['interpreter'] and tools['python3']['interpreter'],'incomplete Ubuntu binary identity')
    return {'arch':os.uname().machine,'release':'26.04','tools':tools,'packages':versions}


def main(cases):
    for name in cases:
        if name=='identity':value=identity()
        else:
            with tempfile.TemporaryDirectory(prefix='linux-app-') as d:
                old=os.getcwd();os.chdir(d)
                try:value=CASES[name]()
                finally:os.chdir(old)
        print('LINUX-APP '+json.dumps({'case':name,'result':value},sort_keys=True,separators=(',',':')),flush=True)


if __name__=='__main__':
    main(['identity',*CASES] if sys.argv[1:]==['all'] else sys.argv[1:])
