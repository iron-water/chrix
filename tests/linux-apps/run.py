# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify stock Ubuntu programs in an actual packaged environment, including a cold restart."""
import argparse
import json
from pathlib import Path
import sys
import subprocess
import threading

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'storage-refs'))
import guest_session as gs
sys.path.insert(0,str(HERE.parents[1]/'sdk/python'))
from chrix import Runtime,Cancelled

CASES=('identity','text','archive','sqlite','http','edit')


def result(data,expected):
    lines=[json.loads(x.removeprefix(b'LINUX-APP ')) for x in data.splitlines() if x.startswith(b'LINUX-APP ')]
    gs.need([row['case'] for row in lines]==list(expected),'unexpected case markers')
    return {row['case']:row['result'] for row in lines}


def exercise(s):
    name='ordinary';guest='/root/chrix-app-workflows.py';src=HERE/'workflows.py'
    s.report['assetRootSha256']=json.loads((s.bundle/'assets/manifest.json').read_bytes())['RootSha'];s.report['scriptSha256']=gs.sha(src)
    s.cli('create',name,'restricted','--offline')
    with s.boot(name):
        gs.need(s.command(name,'readlink /proc/1/exe').stdout.strip()==b'/usr/lib/systemd/systemd','not booted Ubuntu')
        gs.need(s.command(name,"test ! -e /sys/class/net/eth0 && ! grep -q ' 9p ' /proc/mounts").returncode==0,'not the restricted offline fixture')
        def direct(*args,data=b''):
            return subprocess.run([s.exe,'run',name,*args],input=data,capture_output=True,env=s.env,cwd=s.dir,timeout=155,creationflags=subprocess.CREATE_NO_WINDOW)
        argv=['',"space $HOME ; * ' \"",'中文','--timeout'];binary=bytes(range(256))*192
        code="import os,sys,json; sys.stderr.write(json.dumps([os.getcwd(),sys.argv[1:]],ensure_ascii=False)); sys.stdout.buffer.write(sys.stdin.buffer.read()); sys.exit(17)"
        r=direct('--cwd','/tmp','--stdin','--','/usr/bin/python3','-I','-c',code,*argv,data=binary)
        gs.need((r.returncode,r.stdout)==(17,binary) and json.loads(r.stderr)==['/tmp',argv],f'literal argv/stdin/stderr: {r.returncode} {r.stderr[-240:]!r}')
        gs.need(direct('--','/no-such-chrix-program').returncode==127 and direct('--cwd','/missing-chrix-directory','--','/bin/pwd').returncode==126,'launch errors')
        gs.need(direct('--timeout','1','--','/bin/sleep','30').returncode==124,'program timeout')
        gs.need(direct('--stdin','--','/bin/cat',data=binary+b'X').returncode!=0,'over-limit input accepted')
        capped=direct('--','/usr/bin/python3','-I','-c','import sys; sys.stdout.buffer.write(bytes(70000))');gs.need(capped.returncode==75 and len(capped.stdout)<=65532,'output cap')
        rt=Runtime(s.bundle,s.home,s.report['expectedInventorySha256'])
        with rt.connect(name) as env:
            gs.need(env.run('/bin/cat',stdin=b'\x00\xff')==(0,b'\x00\xff',b''),'SDK byte streams')
            ev=threading.Event();timer=threading.Timer(1,ev.set);timer.start()
            try:
                try:env.run('/bin/sleep',['30'],cancel=ev);raise ValueError('cancel failed')
                except Cancelled:pass
            finally:timer.join()
            gs.need(env.run('/bin/pwd',cwd='/tmp')==(0,b'/tmp\n',b''),'session after cancellation')
        s.report['structuredRun']={'literalArgv':argv,'stdinBytes':len(binary),'exit':17,'separateStderr':True,'timeoutExit':124,'missingExit':127,'cwdExit':126,'outputLimitExit':75,'sdkCancelled':True}
        s.cli('put',name,src,guest);gs.need(s.command(name,'sha256sum '+guest).stdout.split()[0].decode()==gs.sha(src),'fixture changed')
        s.report['apps']={}
        for case in CASES:
            r=s.command(name,f'/usr/bin/python3 -I -B {guest} {case}',seconds=120,check=False);(s.dir/(case+'.log')).write_bytes(r.stdout+r.stderr)
            gs.need(r.returncode==0,f'{case} exit {r.returncode}: {r.stdout[-450:]!r}');s.report['apps'].update(result(r.stdout,[case]));print('PASS',case,flush=True)
        s.command(name,"/usr/bin/python3 -I -B -c \"import sqlite3; c=sqlite3.connect('/root/app-restart.db'); c.execute('create table note(t)'); c.execute('insert into note values (?)',('from first boot',)); c.commit(); c.close()\"",seconds=120)
    with s.boot(name):
        opened=s.command(name,"/usr/bin/python3 -I -B -c \"import sqlite3; c=sqlite3.connect('file:/root/app-restart.db?mode=ro',uri=True); print(c.execute('select t from note').fetchone()[0]); c.close()\"",seconds=120)
        gs.need(opened.stdout==b'from first boot\n','database not persisted across real cold boot');s.report['coldReopen']=True


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--bundle-pin',type=gs.inventory_pin,required=True);p.add_argument('--out-parent',type=Path);a=p.parse_args()
    if a.out_parent:gs.PRIVATE=a.out_parent.resolve()
    sys.exit(gs.run('linux-apps',a.bundle,exercise,expected_inventory_sha256=a.bundle_pin))
