# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise thread-owned CPU/device packets exported by the actual Windows shim; not an SMP guest test."""
import argparse
import ctypes as c
import hashlib
from pathlib import Path
import threading

def run(p,pin):
    p=p.resolve(strict=True)
    if hashlib.sha256(p.read_bytes()).hexdigest()!=pin:raise ValueError('shim digest mismatch')
    lib=c.WinDLL(str(p));lib.g2_packet.restype=c.c_void_p;lib.g3_io_packet.restype=c.c_void_p
    barrier=threading.Barrier(2,timeout=15);pairs=[None,None];errors=[]
    def worker(i):
        try:
            box=lib.g2_packet();io=lib.g3_io_packet();pairs[i]=(box,io);barrier.wait()
            if not box or not io or len(set(pairs[0]+pairs[1]))!=4:raise ValueError('CPU/device packets alias between native threads')
            for n in range(256):
                token=(i+1)*1000+n;c.c_uint64.from_address(box+120).value=token;c.c_uint32.from_address(io+24).value=token+5;barrier.wait()
                if c.c_uint64.from_address(box+120).value!=token or c.c_uint32.from_address(io+24).value!=token+5 or lib.g2_packet()!=box or lib.g3_io_packet()!=io:raise ValueError('packet ownership changed')
                barrier.wait()
            # Calls on a thread with no parked Fiber must fail, not resume the other thread.
            if lib.g3_io_resume(1,0,0)!=252 or lib.g2_resume(0,0,0,0,0,0)!=252:raise ValueError('accepted unowned resume')
        except BaseException as exc:errors.append(str(exc));barrier.abort()
    ts=[threading.Thread(target=worker,args=(n,)) for n in range(2)];[t.start() for t in ts];[t.join(25) for t in ts]
    if errors or any(t.is_alive() for t in ts):raise ValueError(str(errors) or 'thread still active')
    print('PASS actual Win64 shim: two threads, four separate packets, 512 interleaved updates and unowned resumes refused')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('shim',type=Path);p.add_argument('--pin',required=True);a=p.parse_args();run(a.shim,a.pin)
