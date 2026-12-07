# SPDX-License-Identifier: GPL-2.0-or-later
"""Only inside an isolated, disposable Linux test guest. A local Unix socket is the only API."""
import argparse,http.client,io,json,os,socket,subprocess,tarfile,tempfile,time
from pathlib import Path

class Unix(http.client.HTTPConnection):
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(self.timeout);self.sock.connect(str(sock))
def api(method,path,body=None,kind='application/json',allowed=(200,),timeout=180):
    c=Unix('localhost',timeout=timeout)
    try:
        c.request(method,path,body,{'Content-Type':kind});r=c.getresponse();data=r.read(2<<20)
        if r.status not in allowed:raise RuntimeError(f'{method} {path}: HTTP {r.status}: {data[:1000]!r}')
        return data
    finally:c.close()
def daemon():
    p=subprocess.Popen(['/usr/bin/dockerd','--config-file',str(cfg)],stdout=log,stderr=log,stdin=subprocess.DEVNULL)
    try:
        limit=time.monotonic()+320
        while p.poll() is None and time.monotonic()<limit:
            try:
                v=json.loads(api('GET','/version',timeout=6));assert v['Arch']=='arm64';print('DKR2 DAEMON',v['Version'],v['ApiVersion'],flush=True);return p
            except (FileNotFoundError,ConnectionRefusedError,ConnectionResetError,http.client.RemoteDisconnected,TimeoutError):time.sleep(1)
        raise RuntimeError('dockerd did not become ready: '+str(p.poll()))
    except BaseException:stop(p);raise
def stop(p):
    if p.poll() is None:p.terminate()
    try:p.wait(45)
    except subprocess.TimeoutExpired:p.kill();p.wait(10);raise
def start_containerd():
    # Dockerd's built-in managed-child startup deadline is short on a software CPU. Use its
    # supported external Unix endpoint, but run both daemons *in this same guest*. A rootless
    # host socket or a host container API must never satisfy the fixture.
    addr=str(control/'containerd.sock')
    p=subprocess.Popen(['/usr/bin/containerd','--address',addr,'--root',str(storage/'containerd'),
                        '--state',str(control/'containerd')],stdin=subprocess.DEVNULL,stdout=log,stderr=log)
    try:
        limit=time.monotonic()+260
        while p.poll() is None and time.monotonic()<limit:
            if Path(addr).is_socket():
                check=subprocess.run(['/usr/bin/ctr','--address',addr,'--timeout','10s','version'],capture_output=True,timeout=100)
                if check.returncode==0 and b'Server:' in check.stdout:
                    print('DKR2 CONTAINERD ready',flush=True);return p
            time.sleep(1)
        raise RuntimeError('in-guest containerd did not answer a version request: '+str(p.poll()))
    except BaseException:stop(p);raise
def container(label,mode=None):
    host={'NetworkMode':'none'}
    if mode in ('write','read'):host['Mounts']=[{'Type':'volume','Source':'chrix-fixture-volume','Target':'/volume'}]
    if mode=='pids':host['PidsLimit']=2
    if mode=='memory':host.update(Memory=24<<20,MemorySwap=24<<20)
    if mode=='cpu':host.update(CpuPeriod=100000,CpuQuota=10000)
    data=json.dumps({'Image':'chrix-oci-witness:local','Cmd':['/probe']+([mode] if mode else []),'HostConfig':host}).encode()
    ident=json.loads(api('POST','/containers/create?name='+label,data,allowed=(201,)))['Id']
    try:
        api('POST','/containers/'+ident+'/start',allowed=(204,));status=json.loads(api('POST','/containers/'+ident+'/wait'))
        stdout=api('GET','/containers/'+ident+'/logs?stdout=1&stderr=1')
        if mode=='memory':
            state=json.loads(api('GET','/containers/'+ident+'/json'))['State']
            assert state['OOMKilled'] is True and state['ExitCode']==status['StatusCode']==137,(state,status)
            print('DKR3 MEMORY-OOM-ENFORCED',flush=True);return
        assert status['StatusCode']==37 and b'DKR2 CONTAINER pid=1\n' in stdout,(status,stdout[-300:]);print('DKR2 RUN',label,37,flush=True)
        if mode:
            expected={'write':b'LAYER-WROTE\n','read':b'BASE-AND-VOLUME-OK\n','pids':b'PIDS-LIMIT-ENFORCED\n','cpu':b'CPU-QUOTA-ENFORCED\n'}[mode]
            assert expected in stdout,stdout[-400:];print('DKR3',expected.decode().strip(),flush=True)
    finally:api('DELETE','/containers/'+ident+'?force=1',allowed=(204,))

if __name__=='__main__':
    if not __debug__ or '-chrix-g3' not in os.uname().release:raise SystemExit('requires an unoptimized Python inside the disposable Chrix ARM64 guest')
    ap=argparse.ArgumentParser();ap.add_argument('--storage',action='store_true');ap.add_argument('--resources',action='store_true');a=ap.parse_args()
    if a.resources and not a.storage:ap.error('resources requires the separate test filesystem')
    assert os.getpid()!=1 and not Path('/sys/class/net/eth0').exists() and ' 9p ' not in Path('/proc/mounts').read_text()
    control=Path(tempfile.mkdtemp(prefix='engine-',dir='/run'));storage=Path(tempfile.mkdtemp(prefix='engine-',dir='/var/lib'));sock=control/'local.sock';cfg=control/'daemon.json'
    mountpoint=None
    if a.storage:
        img=storage/'fixture.ext4';mountpoint=storage/'mounted';mountpoint.mkdir()
        with img.open('xb') as f:f.truncate(160<<20)
        subprocess.run(['mke2fs','-q','-t','ext4','-F',str(img)],check=True,timeout=120)
        subprocess.run(['mount','-t','ext4','-o','loop,nodev,nosuid',str(img),str(mountpoint)],check=True,timeout=120)
        assert any(str(mountpoint) in l and ' - ext4 ' in l for l in Path('/proc/self/mountinfo').read_text().splitlines());storage=mountpoint
    cfg.write_text(json.dumps({'hosts':['unix://'+str(sock)],'data-root':str(storage/'docker'),'exec-root':str(control/'exec'),'pidfile':str(control/'pid'),'containerd':str(control/'containerd.sock'),
        'storage-driver':'overlay2' if a.storage else 'vfs','features':{'containerd-snapshotter':False},'bridge':'none','iptables':False,'ip6tables':False,
        'ip-forward':False,'ip-masq':False,'userland-proxy':False,'default-cgroupns-mode':'host'}))
    image=io.BytesIO();exe=Path('/run/chrix-storage-probe' if a.storage else '/usr/local/lib/chrix-oci/engine-probe')
    with tarfile.open(fileobj=image,mode='w') as t:
        h=tarfile.TarInfo('probe');h.mode=0o755;h.size=exe.stat().st_size;h.mtime=0
        with exe.open('rb') as bin:t.addfile(h,bin)
        for n,raw in [('lower.txt',b'base'),('erase.txt',b'original')]:
            entry=tarfile.TarInfo(n);entry.size=len(raw);entry.mode=0o644;t.addfile(entry,io.BytesIO(raw))
        entry=tarfile.TarInfo('volume');entry.type=tarfile.DIRTYPE;entry.mode=0o755;t.addfile(entry)
    with (control/'daemon.log').open('wb') as log:
        service=None
        try:
            service=start_containerd()
            for epoch in ('first','after-restart'):
                p=daemon()
                try:
                    if epoch=='first':
                        buf=api('POST','/images/create?fromSrc=-&repo=chrix-oci-witness&tag=local',image.getvalue(),'application/x-tar');rows=[json.loads(x) for x in buf.splitlines() if x];assert rows and all('error' not in row for row in rows),rows;print('DKR2 IMPORT',flush=True)
                    api('GET','/images/chrix-oci-witness:local/json');container(epoch)
                    if a.storage:
                        info=json.loads(api('GET','/info'));assert info['Driver']=='overlay2',info['Driver'];print('DKR3 DRIVER',info['Driver'],'ext4',flush=True)
                        if epoch=='first':
                            api('POST','/volumes/create',b'{"Name":"chrix-fixture-volume"}',allowed=(201,));container('layer-write','write')
                        else:
                            container('layer-read','read');api('DELETE','/volumes/chrix-fixture-volume',allowed=(204,));print('DKR3 STORAGE PASS',flush=True)
                            container('limited-processes','pids')
                            print('DKR3 available-controllers:',Path('/sys/fs/cgroup/cgroup.controllers').read_text().strip(),flush=True)
                            if a.resources:container('limited-cpu','cpu');container('limited-memory','memory')
                finally:stop(p)
        except BaseException:
            log.flush();print('DKR2 DAEMON LOG TAIL', (control/'daemon.log').read_bytes()[-4800:].decode(errors='replace'),flush=True);raise
        finally:
            if service is not None:stop(service)
            if mountpoint is not None:subprocess.run(['umount',str(mountpoint)],check=True,timeout=90)
    if a.storage:print('DKR3 PASS overlay2 on separate ext4; whiteout and layer isolation; persisted named volume; real pids limit')
    if a.resources:print('DKR3 PASS CPU throttling and bounded memory OOM')
    print('DKR2 PASS local Unix engine; offline image; two runs exited 37 across daemon restart; containers removed')
