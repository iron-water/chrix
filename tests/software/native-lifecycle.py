# SPDX-License-Identifier: GPL-2.0-or-later
"""Native Ubuntu x64 lifecycle, literal program/PTY control, persistence and guest-only authorization."""
import argparse,contextlib,json,os,subprocess,sys,tempfile,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'tests/storage-refs'));import guest_session as gs
def main(a):
    b=a.bundle.resolve();pin=gs.verify_package(b,a.pin);a.out.mkdir(exist_ok=True,parents=True);d=Path(tempfile.mkdtemp(prefix='env-',dir=a.out.resolve()));home=d/'home';exe=b/'chrix.exe';env={**os.environ,'CHRIX_HOME':str(home)}
    for key in ('CHRIX_ASSETS','CHRIX_RUNTIME'):env.pop(key,None)
    report={'bundleSha256':pin,'boots':[]};print('Evidence:',d,flush=True)
    def cli(*args,ok=True,deadline=60,stdin=None,extra=None):
        p=subprocess.run([exe,*args],cwd=d,env={**env,**(extra or {})},input=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=deadline,creationflags=subprocess.CREATE_NO_WINDOW)
        if ok:gs.need(p.returncode==0,f'{args[0]}={p.returncode}: {p.stderr[-350:]!r} {p.stdout[-350:]!r}')
        return p
    @contextlib.contextmanager
    def boot(n):
        log=d/(str(len(report['boots'])+1)+'-'+n+'.log');entry={'name':n};report['boots'].append(entry)
        with log.open('xb') as f,subprocess.Popen([exe,'start',n,'jit'],cwd=d,env=env,stdin=subprocess.PIPE,stdout=f,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW) as p:
            try:
                until=time.monotonic()+120
                while time.monotonic()<until and p.poll() is None:
                    r=cli('run',n,'--timeout','3','--','/usr/bin/uname','-m',ok=False,deadline=9)
                    if r.returncode==0 and r.stdout==b'x86_64\n':break
                else:raise ValueError('no native x86_64 guest agent')
                yield
            finally:
                if p.poll() is None:
                    try:cli('stop',n,deadline=120);p.wait(25)
                    finally:
                        if p.poll() is None:p.terminate();p.wait(15)
                raw=log.read_bytes();entry.update(workerExit=p.returncode,logSha256=gs.sha(log));gs.need(p.returncode==0 and b'guest=amd64' in raw and b'hostMath":true' in raw and b'[chrix-init] synced; poweroff' in raw,'unclean native guest')
    try:
        n='native';gs.need(cli('create','mismatch','restricted','--arch','amd64','--offline',extra={'CHRIX_ASSETS':str(b/'assets/manifest.json')},ok=False).returncode!=0 and not(home/'mismatch').exists(),'ARM64 root accepted as native amd64');cli('create',n,'restricted','--arch','amd64','--offline');
        data=bytes(range(255))*1553;src=d/'bytes';src.write_bytes(data)
        with boot(n):
            gs.need(cli('run',n,'--','/usr/bin/getconf','GNU_LIBC_VERSION').stdout==b'glibc 2.43\n','libc identity')
            r=cli('run',n,'--stdin','--','/bin/sh','-c','cat; printf "%s" "$1" >&2; exit 37','sh','literal $1 *',stdin=b'\0\xff\n',ok=False);gs.need((r.returncode,r.stdout,r.stderr)==(37,b'\0\xff\n',b'literal $1 *'),'literal argv, byte streams or status')
            cli('exec',n,'test ! -e /sys/class/net/eth0; test -d /proc/1; test ! -e /opt/chrix/abi');cli('upload',n,src,'/root/native-witness');cli('download',n,'/root/native-witness',d/'readback');gs.need((d/'readback').read_bytes()==data,'transfer changed')
            cli('service',n,'define','job','--','/bin/sh','-c','echo guest-service; exit 23');cli('service',n,'start','job');time.sleep(.2);gs.need(json.loads(cli('service',n,'status','job').stdout)['exit']==23 and cli('service',n,'logs','job').stdout==b'guest-service\n','service lifecycle')
        cli('snapshot',n,'checkpoint');cli('restore',n,'checkpoint','restored');cli('fork',n,'forked');archive=d/'checkpoint.zip';cli('export',n,'checkpoint',archive);gs.need(cli('import',archive,'bad',extra={'CHRIX_ASSETS':str(b/'assets/manifest.json')},ok=False).returncode!=0 and not(home/'bad').exists(),'cross architecture import');cli('import',archive,'portable');
        for name in ('restored','forked','portable'):
            meta=json.loads((home/name/'environment.json').read_bytes());gs.need(meta['Architecture']=='amd64' and meta['Profile']=='restricted' and not meta['Network'],'lost ISA or inherited grants')
        with boot('restored'):gs.need(cli('run','restored','--','/usr/bin/sha256sum','/root/native-witness').stdout.decode().split()[0]==gs.sha(src),'restored wrong disk')
        gs.verify_package(b,a.pin);report.update(passed=True,bytes=len(data),sha256=gs.sha(src),explicitIsa=True,archMismatchRejected=True,importRebound=True)
    except Exception as e:report.update(passed=False,error=str(e))
    (d/'report.json').write_text(json.dumps(report,indent=2)+'\n');print(report,flush=True);return int(not report['passed'])
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--pin',type=gs.inventory_pin,required=True);p.add_argument('--out',type=Path,required=True);sys.exit(main(p.parse_args()))
