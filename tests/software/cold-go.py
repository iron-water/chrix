# SPDX-License-Identifier: GPL-2.0-or-later
"""Build and test a real Go project from a new, empty cache, with no guest/host network."""
import argparse
import json
from pathlib import Path
import sys
import time

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'tests/storage-refs'));import guest_session as gs
PROGRAM='''package main
import "fmt"
func answer(x int) int { return x*7 }
func main() { fmt.Printf("software-result=%d\\n", answer(6)) }
'''
TEST='''package main
import "testing"
func TestAnswer(t *testing.T) { if answer(6)!=42 || answer(0)!=0 { t.Fatal("wrong result") } }
'''
SCRIPT='''set -eu
umask 077
export PATH=/usr/lib/go-1.26/bin:/usr/bin:/bin GOENV=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOMAXPROCS=1 GOCACHE=/root/cold-case/cache GOMODCACHE=/root/cold-case/modules HOME=/root/cold-case/home
mkdir "$GOCACHE" "$GOMODCACHE" "$HOME"
test -z "$(ls -A "$GOCACHE")";test -z "$(ls -A "$GOMODCACHE")"; test ! -e /sys/class/net/eth0
printf 'EMPTY-CACHE\\n';go version
go build -p=1 -trimpath -v -o sample ./; output=$(./sample); test "$output" = software-result=42; echo "$output"
go test -p=1 -trimpath -count=1 -v ./
echo 'COLD-GO-BUILD-TEST-PASS'
'''
def main(a):
    m=a.assets.resolve(strict=True);gs.need(gs.sha(m)==a.assets_pin,'Go inputs');j=json.loads(m.read_bytes());base=json.loads((a.bundle/'assets/manifest.json').read_bytes());gs.need(all(j[k+'Sha']==base[k+'Sha'] for k in ('Root','Initrd')),'mixed toolchain/runtime');gs.need(gs.sha(m.parent/j['Blank'])==j['BlankSha'],'disk changed');gs.PRIVATE=a.scratch.resolve()
    def go(s):
        s.env['CHRIX_ASSETS']=str(m);n='cold-go';s.cli('create',n,'restricted','--offline');s.report.update(goAssetsSha256=a.assets_pin,seeded=False)
        with s.boot(n,'jit'):
            s.command(n,'mkdir -m 700 /root/cold-case')
            for name,raw in [('go.mod','module chrix.invalid/software\n\ngo 1.26\n'),('main.go',PROGRAM),('main_test.go',TEST),('task.sh',SCRIPT)]:
                f=s.dir/name;f.write_text(raw,encoding='utf8',newline='\n');s.cli('put',n,f,'/root/cold-case/'+name)
            s.cli('service',n,'define','compile','--cwd','/root/cold-case','--','/bin/sh','/root/cold-case/task.sh');s.cli('service',n,'start','compile');start=time.monotonic();limit=start+a.seconds;prev=b''
            while time.monotonic()<limit:
                state=json.loads(s.cli('service',n,'status','compile').stdout);log=s.cli('service',n,'logs','compile').stdout
                (s.dir/'go.log').write_bytes(log)
                if log!=prev:print('Go:',log.splitlines()[-1:] or ['starting'],flush=True);prev=log
                if state['state']=='exited':break
                time.sleep(12)
            s.report.update(elapsedSec=round(time.monotonic()-start,2),service=state,logSha256=gs.sha(s.dir/'go.log'))
            if state['state']!='exited':s.cli('service',n,'stop','compile')
            gs.need(state['state']=='exited' and state['exit']==0 and b'software-result=42' in log and b'--- PASS: TestAnswer' in log and b'COLD-GO-BUILD-TEST-PASS' in log,'real cold compile/test not finished; see go.log')
            result=s.cli('run',n,'--','/root/cold-case/sample');gs.need(result.stdout==b'software-result=42\n','compiled binary wrong')
    return gs.run('cold-go',a.bundle,go,expected_inventory_sha256=a.bundle_pin)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--bundle-pin',type=gs.inventory_pin,required=True);p.add_argument('--assets',type=Path,required=True);p.add_argument('--assets-pin',type=gs.inventory_pin,required=True);p.add_argument('--scratch',type=Path,required=True);p.add_argument('--seconds',type=int,default=14400,choices=range(120,21601),metavar='120..21600');sys.exit(main(p.parse_args()))
