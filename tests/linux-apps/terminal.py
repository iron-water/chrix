# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the packaged, instance-bound guest devpts terminal; do not allocate a host GUI or grant networking."""
import argparse
from pathlib import Path
import sys
import time

ROOT=Path(__file__).resolve().parents[2];sys.path[:0]=[str(ROOT/'sdk/python'),str(ROOT/'tests/storage-refs')]
import guest_session as gs
from chrix import Runtime,ChrixError


def exchange(term,data=b'',until=None,want_exit=None):
    buf=bytearray();limit=time.monotonic()+70;rc=None
    while time.monotonic()<limit:
        n,out,rc=term.exchange(data);gs.need(0<=n<=len(data),'impossible PTY consumption');data=data[n:];buf.extend(out)
        if not data and (until is not None and until in buf or want_exit is not None and rc==want_exit):return bytes(buf)
        if rc is not None:break
    raise ValueError(f'PTY: wanted {until!r}/{want_exit!r}, exit={rc}, last bytes={bytes(buf[-300:])!r}')


def exercise(s):
    name='terminals';s.cli('create',name,'restricted','--offline')
    with s.boot(name,'jit'):
        with Runtime(s.bundle,s.home,s.report['expectedInventorySha256']).connect(name) as env:
            with env.terminal(80,24) as a,env.terminal(50,18) as b:
                # The complete markers never appear in terminal input (echo is enabled).
                v=exchange(a,b"export TERMTEST=first; printf 'PTY:%s\\n' \"$TERMTEST\"; tty; stty size\n",b'24 80\r\n')
                gs.need(b'PTY:first\r\n' in v and b'/dev/pts/' in v,'not a real Linux terminal')
                exchange(b,b"printf 'peer:%s\\n' \"${TERMTEST-unset}\"\n",b'peer:unset\r\n');a.resize(102,39);exchange(a,b'stty size\n',b'39 102\r\n')
                exchange(a,b"printf 'running:%s\\n' sleep; sleep 50\n",b'running:sleep\r\n');exchange(a,b"\x03printf 'interrupt:%s\\n' \"$?\"\n",b'interrupt:130\r\n')
                exchange(a,b'exit 37\n',want_exit=37);stale=a.handle
            try:env.call('guest_terminal',{'action':'io','handle':stale});raise ValueError('retired PTY accepted')
            except ChrixError:pass
            gs.need(env.run('/usr/bin/printf',['still running'])==(0,b'still running',b''),'guest lost after terminal closure')
        s.report.update(twoPtys=True,realDevpts=True,resize='102x39',foregroundSigintExit=130,shellExit=37,retiredHandleDenied=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--bundle-pin',type=gs.inventory_pin,required=True);p.add_argument('--out-parent',type=Path,required=True);a=p.parse_args();gs.PRIVATE=a.out_parent.resolve();sys.exit(gs.run('pty',a.bundle,exercise,expected_inventory_sha256=a.bundle_pin))
