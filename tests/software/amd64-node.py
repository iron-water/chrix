# SPDX-License-Identifier: GPL-2.0-or-later
"""Run an actual Linux x64 Node/npm project in the ARM64 guest, never Windows Node or a host npm cache."""
import argparse
import json
from pathlib import Path
import sys
import time

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'tests/storage-refs'));import guest_session as gs
def main(a):
    mf=a.assets.resolve(strict=True);gs.need(gs.sha(mf)==a.assets_pin,'asset digest');m=json.loads(mf.read_bytes());base=json.loads((a.bundle/'assets/manifest.json').read_bytes());gs.need(m.get('ForeignAbis') and all(m[k+'Sha']==base[k+'Sha'] for k in ('Root','Initrd')) and gs.sha(mf.parent/m['Blank'])==m['BlankSha'],'kit mismatch');gs.PRIVATE=a.scratch.resolve()
    def exercise(s):
        s.env['CHRIX_ASSETS']=str(mf);n='x64-node';s.cli('create',n,'restricted','--offline');s.report.update(route='Windows native ARM64 worker + guest QEMU linux-user',assets=a.assets_pin)
        with s.boot(n,'jit'):
            pre='/opt/chrix/abi/amd64/root/pkg';s.command(n,'test ! -e /sys/class/net/eth0 && mkdir -p '+pre+'/vendor/math');files={
                'vendor/math/package.json':'{"name":"local-math","version":"1.0.0","main":"index.js"}\n',
                'vendor/math/index.js':'exports.answer=(x)=>x*7;\n',
                'package.json':'{"name":"chrix-work","version":"1.0.0","dependencies":{"local-math":"file:./vendor/math"}}\n',
                'main.js':"const assert=require('node:assert/strict');assert.equal(process.arch,'x64');assert.equal(process.platform,'linux');assert.equal(require('local-math').answer(6),42);console.log(`GUEST-NODE ${process.version} ${process.platform}-${process.arch} result=42`);\n",
                'task.sh':'''set -eu
export HOME=/root npm_config_cache=/root/pkg/cache npm_config_offline=true npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false
mkdir "$npm_config_cache";test -z "$(ls -A "$npm_config_cache")"
/usr/bin/node -p '"GUEST-ENGINE " + process.version + " " + process.arch'
/usr/bin/node /usr/lib/node_modules/npm/bin/npm-cli.js install --offline --ignore-scripts --no-audit --no-fund
test -s package-lock.json; /usr/bin/node main.js
'''}
            for i,(path,body) in enumerate(files.items()):
                f=s.dir/f'input-{i}';f.write_bytes(body.encode());s.cli('put',n,f,pre+'/'+path)
            s.cli('service',n,'define','nodejob','--','/usr/local/lib/chrix/compat-run','amd64','/root/pkg','/bin/dash','/root/pkg/task.sh');s.cli('service',n,'start','nodejob');t=time.monotonic();log=b''
            while time.monotonic()-t<a.seconds:
                state=json.loads(s.cli('service',n,'status','nodejob').stdout);cur=s.cli('service',n,'logs','nodejob').stdout
                if cur!=log:log=cur;(s.dir/'node.log').write_bytes(log);print(log[-512:].decode(errors='replace'),flush=True)
                if state['state']=='exited':break
                time.sleep(4)
            s.report.update(service=state,elapsedSec=round(time.monotonic()-t,2));gs.need(state['state']=='exited' and state['exit']==0 and b'GUEST-ENGINE v26.14.0 x64' in log and b'GUEST-NODE v26.14.0 linux-x64 result=42' in log,'x64 npm job did not complete; see guest output');s.command(n,'test -s '+pre+'/package-lock.json')
    return gs.run('amd64-node',a.bundle,exercise,expected_inventory_sha256=a.bundle_pin)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('bundle','assets','scratch'):p.add_argument('--'+k,type=Path,required=True)
    for k in ('bundle-pin','assets-pin'):p.add_argument('--'+k,type=gs.inventory_pin,required=True)
    p.add_argument('--seconds',type=int,default=3600,choices=range(120,10801),metavar='120..10800');sys.exit(main(p.parse_args()))
