# SPDX-License-Identifier: GPL-2.0-or-later
"""Run unmodified 64- and 32-bit Ubuntu executables *inside* the restricted ARM64 Chrix guest."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'tests/storage-refs'));import guest_session as gs
HELLO='60b072b7e8664d7995897e2d5226b93462397924b217b7e7df36209d5d1eb911'

def main(a):
    gs.PRIVATE=a.scratch.resolve();manifest=a.assets.resolve(strict=True);gs.need(gs.sha(manifest)==a.asset_pin,'compat asset digest')
    spec=json.loads(manifest.read_bytes());base=json.loads((a.bundle/'assets/manifest.json').read_bytes())
    for key in ('Root','Initrd','Blank'):gs.need(gs.sha(manifest.parent/spec[key])==spec[key+'Sha'],'asset '+key)
    gs.need(all(spec[k+'Sha']==base[k+'Sha'] for k in ('Initrd','Root')),'incompatible bundle');gs.need(gs.sha(a.hello)==HELLO,'not the frozen G5 child')
    def exercise(s):
        s.env['CHRIX_ASSETS']=str(manifest);name='multilib';s.cli('create',name,'restricted','--offline');s.report.update(assetsSha256=a.asset_pin,route='arm64 guest Linux-user (not native G5)',cases={})
        with s.boot(name,'jit'):
            gs.need(s.command(name,'test ! -e /sys/class/net/eth0 && ! grep -q " 9p " /proc/mounts && uname -m').stdout.strip()==b'aarch64','expected offline ARM64 guest')
            gs.need(s.command(name,'sha256sum /opt/chrix/abi/amd64/lib64/ld-linux-x86-64.so.2 /opt/chrix/abi/amd64/usr/lib/x86_64-linux-gnu/libc.so.6').stdout.decode().split()[::2]==['c0b20d6e1ced12abfe0b1ef2b5b68017950beaaea3df69eb6949d73e0ecf7b40','9941dc28e68bc5fd788d9cd024c69e68c791d63799e7538a97b6040dd9f50fb6'],'different amd64 loader/libc')
            s.cli('put',name,a.hello,'/opt/chrix/abi/amd64/root/hello');s.command(name,'chmod 0755 /opt/chrix/abi/amd64/root/hello')
            if spec.get('ForeignAbis'):
                s.cli('put',name,a.hello,'/root/transparent-hello');s.command(name,'chmod 0755 /root/transparent-hello');p=s.cli('run',name,'--','/root/transparent-hello',check=False)
                gs.need(p.returncode==37 and p.stdout==b'G5-DYNAMIC libc write\n','transparent foreign glibc exec');s.report['transparentAmd64']=True
                p=s.cli('run',name,'--','/opt/chrix/abi/i386/usr/bin/dash','-c','printf "transparent:%s" "$1"; exit 19','sh','i386',check=False);gs.need((p.returncode,p.stdout)==(19,b'transparent:i386'),'transparent i386 exec');s.report['transparentI386']=True
            def call(isa,tag,path,args,expected,out,stdin=b''):
                options=['--abi',isa,'--cwd','/root','--stdin','--timeout','120','--',path,*args] if not a.wrapper else ['--stdin','--timeout','120','--','/usr/local/lib/chrix/compat-run',isa,'/root',path,*args]
                p=subprocess.run([s.exe,'run',name,*options],env=s.env,cwd=s.dir,input=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=155,creationflags=subprocess.CREATE_NO_WINDOW)
                s.report['cases'][isa+'-'+tag]={'exit':p.returncode,'stdout':p.stdout.decode(errors='replace')[-1200:],'stderr':p.stderr.decode(errors='replace')[-1200:]};print(isa,tag,p.returncode,p.stdout[-280:],p.stderr[-450:],flush=True)
                gs.need((p.returncode,p.stdout)==(expected,out),isa+' '+tag+' did not satisfy process and output oracle')
            call('amd64','original-glibc','/root/hello',[],37,b'G5-DYNAMIC libc write\n')
            for isa in ('i386','amd64'):
                call(isa,'dash','/bin/dash',['-c','printf "%s\\n" "$1"; exit 23','sh',"literal '$HOME' *"],23,b"literal '$HOME' *\n")
                call(isa,'stdin','/usr/bin/mawk',['{s+=$2} END {print s}'],0,b'17\n',b'egg 7\ntea 10\n')
            for isa in ('amd64','i386'):
                script="set -e; /usr/bin/mawk '{s+=$2} END {print s}' orders.tsv | /usr/bin/grep -x 17 > result; /bin/cat result"
                data=s.dir/(isa+'.tsv');data.write_bytes(b'egg 7\ntea 10\n');s.cli('put',name,data,'/opt/chrix/abi/'+isa+'/root/orders.tsv')
                if a.wrapper:call(isa,'pipeline','/usr/bin/bash',['--noprofile','--norc','-o','pipefail','-c',script],0,b'17\n')
                else:
                    svc='pipe-'+isa;s.cli('service',name,'define',svc,'--','/usr/local/lib/chrix/compat-run',isa,'/root','/usr/bin/bash','--noprofile','--norc','-o','pipefail','-c',script)
                    s.cli('service',name,'start',svc);begin=time.monotonic();deadline=begin+420;status={}
                    while time.monotonic()<deadline:
                        status=json.loads(s.cli('service',name,'status',svc).stdout)
                        if status['state']=='exited':break
                        time.sleep(2)
                    log=s.cli('service',name,'logs',svc).stdout;s.report['cases'][isa+'-pipeline']={'status':status,'log':log.decode(errors='replace'),'elapsedSec':round(time.monotonic()-begin,2)}
                    print(isa,'pipeline',status,log[-300:],flush=True);gs.need(status['state']=='exited' and status['exit']==0 and log==b'17\n','foreground children did not run correctly on '+isa)
                call(isa,'persisted','/usr/bin/grep',['-Fx','17','result'],0,b'17\n');call(isa,'missing','/does-not-exist',[],127,b'')
        return 'pass'
    return gs.run('compat',a.bundle,exercise,expected_inventory_sha256=a.bundle_pin)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--bundle-pin',type=gs.inventory_pin,required=True);p.add_argument('--assets',type=Path,required=True);p.add_argument('--asset-pin',type=gs.inventory_pin,required=True);p.add_argument('--hello',type=Path,required=True);p.add_argument('--scratch',type=Path,required=True);p.add_argument('--wrapper',action='store_true',help='exercise the guest component directly, without the new CLI option');sys.exit(main(p.parse_args()))
