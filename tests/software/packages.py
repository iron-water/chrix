# SPDX-License-Identifier: GPL-2.0-or-later
"""Install and run a signed distribution's local .deb or .apk without a guest NIC."""
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'tests/storage-refs'));import guest_session as gs
def main(a):
    tree=a.tree.resolve(strict=True);alpine=a.distro=='alpine';gs.need(gs.sha(tree)==('c418246d31557331f188b8bb01201323ad08d4466dbd8636ceba07c701f2776d' if alpine else '169ed4e53893dc134dc848d98124240d56fe659181449e05a588a695f518ed11'),'wrong tree package');gs.PRIVATE=a.scratch.resolve()
    def exercise(s):
        n='pkg';kind='erofs' if alpine else 'ubuntu'
        if alpine:gs.need(a.image,'Alpine EROFS is required');s.cli('distro','add','alpine',a.image.resolve(strict=True))
        s.cli('create',n,'restricted','--offline','--distro','alpine' if alpine else 'default')
        with s.boot(n,'jit',root_kind=kind):
            s.command(n,'test ! -e /sys/class/net/eth0');s.command(n,'! apk --no-network info -e tree && test "$(readlink /usr/bin/tree)" = /bin/busybox' if alpine else 'test ! -x /usr/bin/tree');s.cli('pkg',n,'install-local',tree,timeout=240)
            if alpine:s.command(n,'test ! -L /usr/bin/tree')
            s.command(n,'mkdir -p /root/pkg-test/one; printf yes > /root/pkg-test/one/two');r=s.cli('run',n,'--','/usr/bin/tree','-J','--noreport','/root/pkg-test')
            data=json.loads(r.stdout);gs.need(data[0]['contents'][0]['contents'][0]['name']=='two','wrong directory tree');s.report['installed']=s.command(n,'apk --no-network info -W /usr/bin/tree && apk --print-arch' if alpine else "dpkg-query -W -f='${Version} ${Architecture}' tree").stdout.decode();gs.need(('tree-2.3.2-r0' in s.report['installed'] and 'aarch64' in s.report['installed']) if alpine else s.report['installed']=='2.3.1-1 arm64','wrong installed package: '+s.report['installed'])
            broken=s.dir/('broken'+tree.suffix);broken.write_bytes(b'not a package');gs.need(s.cli('pkg',n,'install-local',broken,check=False).returncode!=0,'invalid package accepted');gs.need(s.command(n,'test -z "$(find /tmp -maxdepth 1 -name .chrix-pkg-\\*)"').returncode==0,'guest staging leaked')
        with s.boot(n,'jit',root_kind=kind):gs.need(b'two' in s.cli('run',n,'--','/usr/bin/tree','-i','--noreport','/root/pkg-test').stdout,'package not available after restart')
        s.report['offlineRestart']=True
    return gs.run('packages',a.bundle,exercise,expected_inventory_sha256=a.bundle_pin)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--bundle-pin',type=gs.inventory_pin,required=True);p.add_argument('--tree',type=Path,required=True);p.add_argument('--distro',choices=('ubuntu','alpine'),default='ubuntu');p.add_argument('--image',type=Path);p.add_argument('--scratch',type=Path,required=True);sys.exit(main(p.parse_args()))
