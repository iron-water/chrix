"""Verify the offline product evidence. Prints VERIFIED, never 'G3/G4/G5 passed'."""
from pathlib import Path
import argparse,hashlib,json,subprocess,sys
R=Path(__file__).resolve().parents[1];E=R/'docs/evidence/product-dev'
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--bundle',type=Path,default=R/'.work/chrix-windows-x64');ap.add_argument('--kit',type=Path,default=R/'.work/chrix-windows-devkit');a=ap.parse_args();b=a.bundle.resolve();kit=a.kit.resolve()
    def test(name,*args):subprocess.run([sys.executable,R/'tools'/name,*args],check=True)
    test('verify.py','docs');test('chrix-accept.py','verify');test('chrix-isolation.py','verify');test('chrix-x64.py','verify');test('chrix-x64-steps.py','verify');test('chrix-bundle.py','verify',b);test('chrix-lifecycle.py','verify','--bundle',b);test('chrix-proxy-test.py','verify','--bundle',b);test('chrix-bundle.py','verify',kit)
    assert read(b/'inventory.json')==read(E/'bundle/inventory.json') and read(kit/'inventory.json')==read(E/'devkit/package-inventory.json');assert read(b/'notices/components.json')==read(E/'bundle/components.json')
    kernel=sha(b/'worker/chrix-kernel.dll');assert sha(b/'x64/chrix-kernel.dll')==sha(R/'.work/product/x64/chrix-kernel.dll');assert sha(kit/'worker/chrix-kernel.dll')==kernel
    for root in [b,kit]:
        assets=read(root/'assets/manifest.json')
        for key in ('Root','Initrd','Blank'):assert sha(root/'assets'/assets[key])==assets[key+'Sha']
    assert read(E/'lifecycle/report.json')['assets']=={k:read(b/'assets/manifest.json')[k] for k in ('RootSha','InitrdSha','BlankSha')}
    test('chrix-pac-test.py','verify','--bundle',b)
    trial=read(E/'devkit/workloads-120s.json');assert trial['rootSha256']==read(kit/'assets/manifest.json')['RootSha'] and trial['kernelSha256']==kernel and sha(E/'devkit/packages.tsv')==trial['packagesSha256'];f=sha(R/'tests/workloads/smoke.sh');assert trial['fixtureSha256']==f==read(E/'lifecycle/workloads.json')['fixtureSha256']
    for row in trial['checks']:assert (row['status']=='pass')==(row['exit']==0 and 'PASS '+row['language']+' result=42' in row['output'])
    # Earlier workload runs are evidence for their recorded binary only. Preserve its inventory
    # rather than rebadging that result as a run on the later block-geometry fix.
    workerHashes={sha(b/'worker/Chrix.Worker.exe'),read(E/'prior/before-block-limits/bundle/inventory.json')['worker/Chrix.Worker.exe']}
    for path in sorted((E/'devkit').glob('long-*.json')):
        r=read(path);assert r['workerSha256'] in workerHashes and r['rootSha256']==trial['rootSha256'] and r['fixtureSha256']==f and r['passed']==(r['exit']==0 and 'PASS '+r['language']+' result=42' in r['output'])
        if r.get('standardLibrarySeed'):assert r['blankSha256']==read(E/'devkit/go-stdlib/manifest.json')['BlankSha']
    assert 'reject queue 2' in (E/'block-limits/before.log').read_text() and 'G3-LARGE bytes=8388608 flush=ok direct-read=ok boot=2' in (E/'devices/device-rw.log').read_text()
    stop=read(E/'block-limits/go-stop-after-fix.json');assert stop['workerSha256']==sha(b/'worker/Chrix.Worker.exe') and stop['guestExit']==0 and stop['workloadVerdict']=='incomplete' and all(x['Rejects']==0 for x in stop['block']) and any(x['flush']>0 for x in stop['block'])
    test('chrix-registry.py','verify');test('chrix-compare.py','--selftest');print('VERIFIED stored evidence and package identities; performance, independent security review and release are NOT certified.')
if __name__=='__main__':main()
