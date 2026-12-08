# SPDX-License-Identifier: GPL-2.0-or-later
"""Native Ubuntu amd64 9P host share (RO/RW/revoke) and trusted IPv4 loopback network/DNS/forward/revoke."""
import argparse,contextlib,json,os,socket,subprocess,sys,tempfile,threading,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'tests/storage-refs'));import guest_session as gs

def main(a):
    b=a.bundle.resolve();pin=gs.verify_package(b,a.pin);a.out.mkdir(exist_ok=True,parents=True)
    d=Path(tempfile.mkdtemp(prefix='grants64-',dir=a.out.resolve()));home=d/'home';exe=b/'chrix.exe'
    env={**os.environ,'CHRIX_HOME':str(home)}
    for k in ('CHRIX_ASSETS','CHRIX_RUNTIME'):env.pop(k,None)
    report={'bundleSha256':pin,'boots':[]};print('Evidence:',d,flush=True)
    def cli(*args,ok=True,deadline=60):
        p=subprocess.run([exe,*args],cwd=d,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=deadline,creationflags=subprocess.CREATE_NO_WINDOW)
        if ok:gs.need(p.returncode==0,f'{args[0]}={p.returncode}: {p.stderr[-350:]!r} {p.stdout[-350:]!r}')
        return p
    @contextlib.contextmanager
    def boot(n):
        log=d/f'{len(report["boots"])+1}-{n}.log';entry={'name':n};report['boots'].append(entry)
        with log.open('xb') as f,subprocess.Popen([exe,'start',n,'jit'],cwd=d,env=env,stdin=subprocess.PIPE,stdout=f,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW) as p:
            try:
                until=time.monotonic()+120
                while time.monotonic()<until and p.poll() is None:
                    r=cli('run',n,'--timeout','4','--','/usr/bin/uname','-m',ok=False,deadline=10)
                    if r.returncode==0 and r.stdout==b'x86_64\n':break
                    time.sleep(0.5)
                else:raise ValueError('native amd64 agent did not start')
                yield
            finally:
                if p.poll() is None:
                    try:cli('stop',n,deadline=120);p.wait(25)
                    finally:
                        if p.poll() is None:p.terminate();p.wait(15)
                raw=log.read_bytes();entry.update(workerExit=p.returncode,logSha256=gs.sha(log))
                gs.need(p.returncode==0 and b'guest=amd64' in raw and b'hostMath":true' in raw and b'[chrix-init] synced; poweroff' in raw,'unclean native amd64 boot')
    try:
        slot=Path(d).drive[0].lower();mount=f'/mnt/{slot}'
        # 1. Read-only share: read succeeds, write denied.
        ro_dir=d/'share-ro';ro_dir.mkdir();(ro_dir/'seed.txt').write_bytes(b'from-windows-ro\n')
        cli('create','ro64','restricted','--arch','amd64','--offline','--share-ro',ro_dir)
        with boot('ro64'):
            gs.need(cli('run','ro64','--','/bin/cat',f'{mount}/seed.txt').stdout==b'from-windows-ro\n','RO read failed')
            w=cli('run','ro64','--','/bin/sh','-c',f'echo x > {mount}/deny.txt',ok=False)
            gs.need(w.returncode!=0 and not (ro_dir/'deny.txt').exists(),'RO write was not denied')
            gs.need(cli('run','ro64','--','/bin/sh','-c','test ! -e /sys/class/net/eth0').returncode==0,'offline exposed eth0')
        # 2. Trusted RW share + IPv4 loopback DNS/outbound/inbound + live revoke.
        rw_dir=d/'share-rw';rw_dir.mkdir();(rw_dir/'edit.txt').write_bytes(b'alpha\nbeta\n')
        with socket.socket() as tcp:
            tcp.bind(('127.0.0.1',0));tcp.listen(4);tcp.settimeout(30);host_tcp=tcp.getsockname()[1]
            seen=[]
            stop_srv=threading.Event()
            def echo():
                while not stop_srv.is_set():
                    try:c,_=tcp.accept()
                    except socket.timeout:continue
                    except OSError:break
                    with c:
                        data=c.recv(64)
                        if data:seen.append(data);c.sendall(b'ECHO:'+data)
            srv=threading.Thread(target=echo,daemon=True);srv.start()
            with socket.socket() as tmp:tmp.bind(('127.0.0.1',0));pub_port=tmp.getsockname()[1]
            cli('create','net64','trusted','--arch','amd64','--share-rw',rw_dir,'--forward',f'127.0.0.1:{pub_port}=19091')
            try:
                with boot('net64'):
                    # RW share + atomic sed -i edit + revoke share
                    cli('run','net64','--','/bin/sed','-i','s/beta/gamma/',f'{mount}/edit.txt')
                    gs.need((rw_dir/'edit.txt').read_bytes()==b'alpha\ngamma\n','RW sed save mismatch')
                    cli('revoke','net64','share')
                    after_share=cli('run','net64','--','/bin/sh','-c',f'cat {mount}/edit.txt',ok=False)
                    gs.need(after_share.returncode!=0,'share revoke did not block read')
                    # DNS + outbound TCP to host.chrix.internal + inbound forwarded port
                    dns=cli('run','net64','--','/usr/bin/python3','-c',
                        f"import socket; ip=socket.gethostbyname('host.chrix.internal'); s=socket.create_connection((ip,{host_tcp}),timeout=10); s.sendall(b'native64'); r=s.recv(64); s.close(); print(ip,r.decode())").stdout.decode().strip()
                    gs.need(dns=='192.168.127.254 ECHO:native64',f'DNS/outbound mismatch: {dns!r}')
                    cli('service','net64','define','pong','--','/usr/bin/python3','-c',
                        "import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',19091)); s.listen(1); c,_=s.accept(); d=c.recv(16); c.sendall(b'PONG:'+d); c.close(); s.close()")
                    cli('service','net64','start','pong')
                    reply=b''
                    for _ in range(30):
                        try:
                            with socket.create_connection(('127.0.0.1',pub_port),timeout=2) as c:
                                c.sendall(b'PING');reply=c.recv(16)
                            if reply:break
                        except OSError:time.sleep(0.3)
                    gs.need(reply==b'PONG:PING',f'inbound forward mismatch: {reply!r}')
                    # Live network revoke
                    cli('revoke','net64','network')
                    after_net=cli('run','net64','--timeout','20','--','/usr/bin/curl','--silent','--max-time','3',f'http://192.168.127.254:{host_tcp}/',ok=False,deadline=35)
                    gs.need(after_net.returncode!=0,'network revoke did not block outbound TCP')
                    report.update(dnsOutbound=dns,inboundReply=reply.decode(),shareRevoked=True,networkRevoked=True)
            finally:
                stop_srv.set();tcp.close();srv.join(2)
        gs.verify_package(b,a.pin);report['passed']=True
    except Exception as e:
        report.update(passed=False,error=str(e))
    (d/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(report,indent=2),flush=True)
    return int(not report['passed'])

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bundle',type=Path,required=True);p.add_argument('--pin',type=gs.inventory_pin,required=True)
    p.add_argument('--out',type=Path,required=True)
    sys.exit(main(p.parse_args()))
