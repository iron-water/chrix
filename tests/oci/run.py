# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise pinned ARM64 runc or Docker Engine entirely inside one offline, unshared Chrix guest."""
import argparse, hashlib, json, os, socket, sys, time
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'tests/storage-refs'))
import guest_session as gs


def main(a):
    bundle=a.bundle.resolve(strict=True);assets=a.assets.resolve(strict=True)
    pin=gs.verify_package(bundle,a.expected_inventory_sha256)
    raw=assets.read_bytes();gs.need(hashlib.sha256(raw).hexdigest()==a.expected_assets_sha256,'OCI input manifest digest mismatch')
    manifest=json.loads(raw);platform=json.loads((bundle/'assets/manifest.json').read_bytes())
    for key in ('Blank','Initrd','Root'):
        gs.need(gs.sha(assets.parent/manifest[key])==manifest[key+'Sha'],key+' digest')
    gs.need(all(manifest[k+'Sha']==platform[k+'Sha'] for k in ('Root','Initrd')),'fixture must use the candidate root and initrd')
    # The prepared ext4 bytes (including runc) are already content-checked on the host.
    # Hashing the entire Go executable inside the guest would turn setup into a CPU benchmark.
    provenance=json.loads((assets.parent/'provenance.json').read_bytes())
    gs.need(provenance['architecture']=='arm64' and provenance['packageSha256']=='5a89a8b31dbc92ab0c977ac3348ee9fe7a7c884d0ec5b81912d9901d8d898661','unexpected OCI fixture')
    if a.storage_probe:gs.need(a.engine,'--storage-probe requires --engine')
    if a.resources:gs.need(a.storage_probe,'--resources requires --storage-probe')
    if a.network_probe:gs.need(a.engine and not a.storage_probe,'--network-probe requires --engine and is separate from storage/resources')
    if a.scratch_root:gs.PRIVATE=a.scratch_root.resolve()
    def exercise(s):
        s.env['CHRIX_ASSETS']=str(assets);name='dkrone'
        s.report.update(expectedInventorySha256=pin,assetsSha256=a.expected_assets_sha256,provenance=provenance)
        if a.network_probe:
            with socket.socket() as tmp:tmp.bind(('127.0.0.1',0));port=tmp.getsockname()[1]
            s.cli('create',name,'trusted','--forward',f'127.0.0.1:{port}=19092')
        else:s.cli('create',name,'restricted','--offline')
        with s.boot(name):
            proof=s.command(name,'test -x /usr/bin/runc && sha256sum /usr/local/lib/chrix-oci/witness',seconds=90).stdout.decode().split()
            gs.need(proof[0]==provenance['witnessSha256'],'guest fixture bytes')
            # A long-lived transient service rather than increasing global RPC timeouts. The
            # exit marker is written after, not before, the real guest process finishes.
            prog='/run/chrix-oci.py';budget=960 if a.engine else 360
            src=Path(__file__).with_name('network.py' if a.network_probe else 'engine.py' if a.engine else 'guest.py');s.cli('put',name,src,prog)
            s.report['harnessSha256']=gs.sha(src)
            gs.need(s.command(name,'sha256sum '+prog).stdout.decode().split()[0]==s.report['harnessSha256'],'guest harness identity')
            if a.storage_probe or a.network_probe:
                probe=(a.storage_probe or a.network_probe).resolve(strict=True);gs.need(probe.stat().st_size<=65536,'probe exceeds control frame');elf=probe.read_bytes();gs.need(elf[:6]==b'\x7fELF\x02\x01' and int.from_bytes(elf[18:20],'little')==183,'expected a small ARM64 probe')
                path='/run/chrix-net-probe' if a.network_probe else '/run/chrix-storage-probe'
                s.report['probeSha256']=gs.sha(probe);s.cli('put',name,probe,path);gs.need(s.command(name,f'chmod 755 {path} && sha256sum {path}').stdout.decode().split()[0]==s.report['probeSha256'],'probe digest');budget=1600
            if a.network_probe:
                helper=Path(__file__).with_name('engine.py');s.cli('put',name,helper,'/run/chrix-net-engine.py');s.report['engineSha256']=gs.sha(helper)
                gs.need(s.command(name,'sha256sum /run/chrix-net-engine.py').stdout.decode().split()[0]==s.report['engineSha256'],'engine harness digest')
            opt=(' --storage' if a.storage_probe else '')+(' --resources' if a.resources else '')
            c=f"systemd-run --no-block --unit=chrix-oci --property=RuntimeMaxSec={budget}s /bin/sh -c 'python3 -I -B -u {prog}{opt} > /run/oci.log 2>&1; echo $? > /run/oci.exit'"
            s.command(name,c);limit=time.monotonic()+budget+30;rc=None
            while time.monotonic()<limit:
                time.sleep(3);result=s.command(name,'if test -f /run/oci.exit; then cat /run/oci.exit; elif test -f /run/chrix-port-ready; then printf PORT; fi',seconds=8,check=False)
                if result.returncode==0 and result.stdout.strip().isdigit():rc=int(result.stdout.strip());break
                if a.network_probe and result.stdout==b'PORT' and not s.report.get('outerRevoked'):
                    challenge=os.urandom(4)
                    with socket.create_connection(('127.0.0.1',port),timeout=8) as c:
                        c.sendall(challenge);response=b''
                        while len(response)<4:
                            part=c.recv(4-len(response));gs.need(part,'early EOF on published port');response+=part
                    gs.need(response==bytes(x^0x20 for x in challenge),'published port answered with wrong bytes');s.report['doublePublish']=True
                    s.cli('revoke',name,'network')
                    try:c=socket.create_connection(('127.0.0.1',port),timeout=4)
                    except (ConnectionRefusedError,TimeoutError):pass
                    else:c.close();raise RuntimeError('revoked Windows port accepted a fresh connection')
                    s.command(name,'set -C; printf checked > /run/chrix-port-checked');s.report['outerRevoked']=True
            if rc is None:s.command(name,'systemctl --no-block stop chrix-oci.service',check=False)
            data=s.command(name,'tail -c 8192 /run/oci.log',seconds=30).stdout
            (s.dir/'oci.log').write_bytes(data);print(data.decode(errors='replace'),flush=True)
            marker=b'DKR2 PASS local Unix engine; offline image; two runs exited 37 across daemon restart; containers removed' if a.engine else b'DKR1 PASS nested PID1; private mount; exit=37; no residual state'
            if a.storage_probe:marker=b'DKR3 PASS overlay2 on separate ext4; whiteout and layer isolation; persisted named volume; real pids limit'
            if a.resources:marker=b'DKR3 PASS CPU throttling and bounded memory OOM'
            if a.network_probe:marker=b'DKR3 PASS bridge peers, controlled guest egress, Docker and Windows loopback publish, revoke'
            s.report.update(gate='DKR.3-network' if a.network_probe else 'DKR.3-storage-resources' if a.resources else 'DKR.3-storage-pids' if a.storage_probe else 'DKR.2' if a.engine else 'DKR.1',workloadExit=rc,guestLogSha256=gs.sha(s.dir/'oci.log'),containerPassed=rc==0 and marker in data)
            if a.storage_probe:s.report['observed']={k:v in data.splitlines() for k,v in {'layersAndVolume':b'DKR3 STORAGE PASS','pids':b'DKR3 PIDS-LIMIT-ENFORCED','memory':b'DKR3 MEMORY-OOM-ENFORCED','cpu':b'DKR3 CPU-QUOTA-ENFORCED'}.items()}
        gs.need(s.report.get('containerPassed'),'container gate failed (see oci.log)')
        return 'pass'
    return gs.run('oci',bundle,exercise,expected_inventory_sha256=pin)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--assets',type=Path,required=True);p.add_argument('--expected-assets-sha256',type=gs.inventory_pin,required=True);p.add_argument('--expected-inventory-sha256',type=gs.inventory_pin,required=True);p.add_argument('--scratch-root',type=Path);p.add_argument('--engine',action='store_true');p.add_argument('--storage-probe',type=Path,help='prebuilt engine-probe.c ARM64 ELF; enable the separate ext4/overlay2, volume and pids gates');p.add_argument('--resources',action='store_true',help='also require real CPU bandwidth throttling and kernel memory OOM enforcement');p.add_argument('--network-probe',type=Path,help='prebuilt net-probe.c ARM64 ELF; use a separate trusted guest with explicit Windows loopback publication');sys.exit(main(p.parse_args()))
