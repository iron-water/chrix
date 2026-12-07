# SPDX-License-Identifier: GPL-2.0-or-later
"""Real, session-scoped SDK acceptance; no optional pip packages, external services, or user files."""
from pathlib import Path
import argparse, json, sys, tempfile, threading, time
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'sdk/python'))
from chrix import Runtime, Cancelled, ChrixError

def main(a):
    with tempfile.TemporaryDirectory(prefix='chrix-sdk-') as t:
        d=Path(t);runtime=Runtime(a.bundle,d/'home',a.expected_inventory_sha256);vm=runtime.create('sdk-test')
        with vm.start(d/'first.log'):
            assert vm.execute('printf from-guest; exit 7')==(7,'from-guest')
            data=bytes(range(256))*256;vm.create_file('/root/sdk.bin',data);assert vm.read_file('/root/sdk.bin')==data
            try:vm.create_file('/root/sdk.bin',b'changed');raise AssertionError('replaced existing file')
            except ChrixError:pass
            cancel=threading.Event();timer=threading.Timer(1,cancel.set);timer.start()
            try:
                try:vm.execute('exec sleep 60',cancel=cancel);raise AssertionError('not cancelled')
                except Cancelled:pass
            finally:timer.join()
            assert vm.execute('printf alive')==(0,'alive')
        assert json.loads(runtime.cli('list').stdout)[0]['state']=='stopped'
        with vm.start(d/'second.log'):assert vm.read_file('/root/sdk.bin')==data
        print('PASS packaged SDK: real exit 7, 64 KiB exact/no overwrite, cancellation, channel reuse, normal stop and persistence on restart')
if __name__=='__main__':
    if not __debug__:raise SystemExit('test requires Python without -O')
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',required=True,type=Path);p.add_argument('--expected-inventory-sha256',required=True);main(p.parse_args())
