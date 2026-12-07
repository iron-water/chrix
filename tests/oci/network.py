# SPDX-License-Identifier: GPL-2.0-or-later
"""Offline-image Docker bridge and port publishing in a Chrix guest; never connect to the Internet."""
import io
import importlib.util
import json
import os
from pathlib import Path
import socket
import tarfile
import tempfile
import threading
import time

# Isolated Python (-I) deliberately excludes the script directory from module search.
spec=importlib.util.spec_from_file_location('fixture_engine',Path(__file__).with_name('chrix-net-engine.py'))
engine=importlib.util.module_from_spec(spec);spec.loader.exec_module(engine)


def need(ok, why):
    if not ok: raise RuntimeError(why)


def post(path, data, status):
    return json.loads(engine.api('POST', path, json.dumps(data).encode(), allowed=(status,)))


def run():
    image = io.BytesIO()
    exe = Path('/run/chrix-net-probe')
    with tarfile.open(fileobj=image, mode='w') as archive:
        entry = tarfile.TarInfo('probe'); entry.mode = 0o755; entry.size = exe.stat().st_size
        with exe.open('rb') as f: archive.addfile(entry, f)
    result = engine.api('POST','/images/create?fromSrc=-&repo=chrix-net-test&tag=local',image.getvalue(),'application/x-tar')
    rows = [json.loads(x) for x in result.splitlines() if x]
    need(rows and all('error' not in x for x in rows), str(rows))
    # Use Docker's own bridge, static addresses to avoid assuming DNS works, no Internet NAT.
    net = 'chrix-test'; ids = []
    n = post('/networks/create',{'Name':net,'Driver':'bridge','IPAM':{'Config':[{'Subnet':'172.28.77.0/24','Gateway':'172.28.77.1'}]},
             'Options':{'com.docker.network.bridge.enable_ip_masquerade':'false'}},201)['Id']
    try:
        def create(mode, address):
            cfg = {'Image':'chrix-net-test:local','Cmd':['/probe', mode],'HostConfig':{'NetworkMode':net},
                   'NetworkingConfig':{'EndpointsConfig':{net:{'IPAMConfig':{'IPv4Address':address}}}}}
            if mode=='listen':
                cfg['ExposedPorts']={'19090/tcp':{}}
                cfg['HostConfig']['PortBindings']={'19090/tcp':[{'HostIp':'192.168.127.2','HostPort':'19092'}]}
            cid = post('/containers/create',cfg,201)['Id'];ids.append(cid)
            engine.api('POST','/containers/'+cid+'/start',allowed=(204,));return cid
        server=create('listen','172.28.77.3')
        for _ in range(25):
            if b'DKR3 LISTENING\n' in engine.api('GET','/containers/'+server+'/logs?stdout=1'):break
            time.sleep(.5)
        else:raise RuntimeError('container server not listening')
        def client(mode,address,marker):
            cid=create(mode,address);result=json.loads(engine.api('POST','/containers/'+cid+'/wait'))
            need(result['StatusCode']==37 and marker+b'\n' in engine.api('GET','/containers/'+cid+'/logs?stdout=1'),str(result))
            print(marker.decode(),flush=True)
        client('peer','172.28.77.4',b'DKR3 PEER-OK')
        # Controlled egress leaves the container namespace for an Ubuntu listener on the bridge gateway.
        with socket.socket() as dest:
            dest.bind(('172.28.77.1',19091));dest.listen(1);dest.settimeout(80);observed=[]
            def serve():
                with dest.accept()[0] as conn:
                    conn.settimeout(8);msg=conn.recv(4,socket.MSG_WAITALL);observed.append(msg);conn.sendall(b'pair')
            thread=threading.Thread(target=serve,daemon=True);thread.start()
            client('outer','172.28.77.5',b'DKR3 OUTBOUND-OK');thread.join(8);need(observed==[b'PAIR'],'wrong gateway service')
        # The host checks a fresh challenge, retires its own broker grant, verifies a fresh
        # admission is denied, then acknowledges over vsock (not over the retired network).
        Path('/run/chrix-port-ready').write_text('ready');end=time.monotonic()+90
        while not Path('/run/chrix-port-checked').exists() and time.monotonic()<end:time.sleep(.25)
        need(Path('/run/chrix-port-checked').read_bytes()==b'checked','no verified Windows probe')
        # Revoking the *outer* network did not destroy Docker's own inner network.
        client('peer','172.28.77.6',b'DKR3 PEER-OK')
    finally:
        for cid in reversed(ids): engine.api('DELETE','/containers/'+cid+'?force=1',allowed=(204,))
        engine.api('DELETE','/networks/'+n,allowed=(204,))


if __name__=='__main__':
    need(__debug__ and os.uname().machine=='aarch64' and '-chrix-g3' in os.uname().release and Path('/sys/class/net/eth0').exists() and ' 9p ' not in Path('/proc/mounts').read_text(),'not the designated unshared Chrix guest')
    d=engine.control=Path(tempfile.mkdtemp(dir='/run'));data=engine.storage=Path(tempfile.mkdtemp(dir='/var/lib'))
    engine.cfg=d/'daemon.json';engine.sock=d/'docker.sock'
    engine.cfg.write_text(json.dumps({'hosts':['unix://'+str(engine.sock)],'data-root':str(data/'docker'),'exec-root':str(d/'exec'),
        'pidfile':str(d/'pid'),'containerd':str(d/'containerd.sock'),'storage-driver':'vfs','features':{'containerd-snapshotter':False},
        'bridge':'none','iptables':False,'ip6tables':False,'ip-forward':False,'ip-masq':False,'userland-proxy':True,'default-cgroupns-mode':'host'}))
    with (d/'daemon.log').open('wb') as engine.log:
        try:
            service=engine.start_containerd()
            try:
                daemon=engine.daemon()
                try:run()
                finally:engine.stop(daemon)
            finally:engine.stop(service)
        except BaseException:
            engine.log.flush();print((d/'daemon.log').read_bytes()[-3500:].decode(errors='replace'),flush=True);raise
    print('DKR3 PASS bridge peers, controlled guest egress, Docker and Windows loopback publish, revoke')
