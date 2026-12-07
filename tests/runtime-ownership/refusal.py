# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded owner protocol fixture: never scavenge foreign content, even with a leaked pipe writer."""
import argparse
import ctypes as C
import ctypes.wintypes as W
import json
import msvcrt
import os
from pathlib import Path
import subprocess
import sys
import uuid
from windows import ProcessRef, api, close, profile, registered, wait


def client(b):
    # This disposable subprocess joins only its own guardian's fresh job. No service or existing PID is targeted.
    g = subprocess.Popen([b/'chrix.exe', '--internal-runtime-owner', b/'worker', b/'assets/virtio.cpio', '183'],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW)
    join = api(str(b/'chrix-job.dll'), 'chrix_join_owner', C.c_size_t, W.HANDLE, C.c_size_t)
    h = join(int(g._handle), int(g.stdout.readline())); assert h
    g.stdin.write(f'{h}\n'.encode()); g.stdin.flush(); session = str(uuid.UUID(g.stdout.readline().decode().strip())).upper()
    stubborn = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
    print(json.dumps([g.pid, stubborn.pid, session, msvcrt.get_osfhandle(g.stdin.fileno())]), flush=True)
    sys.stdin.buffer.readline(); os._exit(0)  # owner must not depend on managed/native unwinding or stdin EOF


def check(b, root):
    if root.is_relative_to(b): raise ValueError('output inside input')
    root.mkdir(); env=dict(os.environ, TEMP=str(root), TMP=str(root))
    with subprocess.Popen([sys.executable, __file__, '--client', '--bundle', b], env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW) as p:
        pid, stuck, session, writer = json.loads(p.stdout.readline()); guard=ProcessRef(pid, b/'chrix.exe'); child=ProcessRef(stuck, Path(sys.executable))
        local=W.HANDLE(); duplicate=api('kernel32','DuplicateHandle',W.BOOL,W.HANDLE,W.HANDLE,W.HANDLE,C.POINTER(W.HANDLE),W.DWORD,W.BOOL,W.DWORD)
        try:
            assert duplicate(int(p._handle), writer, W.HANDLE(-1), C.byref(local), 0, False, 2)
            stage=root/('chrix-worker-'+session); unknown=stage/'not-owned'; unknown.write_bytes(b'preserve me')
            try:
                with (stage/'boot.cpio').open('r+b'): raise AssertionError('live staged image is writable')
            except PermissionError: pass
            key, folder = profile(session); assert registered(key) and folder.is_dir()
            p.stdin.write(b'exit\n'); p.stdin.flush(); assert p.wait(8)==0
            assert wait(guard.handle,20000)==0 and guard.code()==1  # incomplete retirement is not reported as success
            assert child.exited() and not registered(key) and not folder.exists()
            assert list(stage.iterdir())==[unknown] and unknown.read_bytes()==b'preserve me'
            print('PASS real broker handle signaled with extra writer still open; non-cooperative job child exited; unknown stage file preserved, retirement explicitly refused')
        finally:
            if local: close(local)
            guard.close(); child.close(); p.stdin.close()


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--bundle',type=Path,required=True);ap.add_argument('--out',type=Path);ap.add_argument('--client',action='store_true',help=argparse.SUPPRESS)
    a=ap.parse_args()
    if a.client: client(a.bundle.resolve())
    elif a.out: check(a.bundle.resolve(),a.out.resolve())
    else: ap.error('--out NEW_DIRECTORY is required')
