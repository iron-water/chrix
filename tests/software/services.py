# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the shipped service manager with an actual guest process and a cold restart."""
import argparse
import json
from pathlib import Path
import sys
import time

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'tests/storage-refs'));import guest_session as gs

def main(a):
    gs.PRIVATE=a.scratch.resolve()
    def exercise(s):
        n='service-test';s.cli('distro','add',a.distro,a.images/(a.distro+'.erofs'));s.cli('create',n,'restricted','--offline','--distro',a.distro)
        def ctl(*args):return s.cli('service',n,*args).stdout
        def state(id):return json.loads(ctl('status',id))
        def logs(id,word):
            until=time.monotonic()+40
            while time.monotonic()<until:
                msg=ctl('logs',id)
                if word in msg:return msg
                time.sleep(.2)
            raise ValueError('service log not ready: '+id)
        with s.boot(n,'jit',root_kind='erofs'):
            command="printf 'START:%s:%s\\n' \"$PWD\" \"$1\"; trap 'exit 0' TERM; while :;do sleep 1;done"
            ctl('define','witness','--cwd','/tmp','--autostart','--','/bin/sh','-c',command,'sh',"literal '$HOME' *")
            gs.need(state('witness')['state']=='stopped','define started a service implicitly');ctl('start','witness');expected=b"START:/tmp:literal '$HOME' *\n";logs('witness',expected)
            gs.need(s.cli('service',n,'remove','witness',check=False).returncode!=0,'removed an active definition');ctl('restart','witness');logs('witness',expected);gs.need(state('witness')['generation']==2,'restart did not create a fresh generation')
            ctl('define','oneshot','--','/bin/sh','-c','printf service-error >&2; exit 37');ctl('start','oneshot');logs('oneshot',b'service-error');gs.need(state('oneshot')['exit']==37,'nonzero program exit not preserved')
            ctl('stop','witness');gs.need(state('witness')['state']=='stopped','stop did not retire process');ctl('remove','oneshot');gs.need([x['name'] for x in json.loads(ctl('list'))]==['witness'],'unexpected persistent services')
            gs.need(s.cli('service',n,'define','bad/path','--','/bin/true',check=False).returncode!=0 and s.cli('service',n,'define','witness','--','/bin/true',check=False).returncode!=0,'invalid/duplicate name accepted')
        with s.boot(n,'jit',root_kind='erofs'):
            logs('witness',expected);gs.need(state('witness')['generation']==1 and state('witness')['autostart'],'service did not start after cold boot');ctl('stop','witness');ctl('remove','witness');gs.need(json.loads(ctl('list'))==[],'definition not removed')
        s.report.update(cwdAndArgv=True,manualRestart=True,guestExit=37,logs=True,autostartAfterColdBoot=True)
    return gs.run('services',a.bundle,exercise,expected_inventory_sha256=a.bundle_pin)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--bundle-pin',type=gs.inventory_pin,required=True);p.add_argument('--distro',choices=('alpine','debian'),required=True);p.add_argument('--images',type=Path,required=True);p.add_argument('--scratch',type=Path,required=True);sys.exit(main(p.parse_args()))
