# SPDX-License-Identifier: GPL-2.0-or-later
"""Run only in the trusted guest, against a new file on its explicitly writable test mount."""
import os
import sys


def check(ok, step):
    if not ok:
        raise RuntimeError(step)


path = sys.argv[1]
with open(path, 'xb', buffering=0) as f:
    check(f.write(b'first-value') == 11, 'short write')
    os.fsync(f.fileno())
with open(path, 'r+b', buffering=0) as f:
    check(f.read() == b'first-value', 'reopen lost bytes')
    check(os.pwrite(f.fileno(), b'ok', 0) == 2, 'short pwrite')
    os.fsync(f.fileno())
    os.ftruncate(f.fileno(), 2)
    check(os.fstat(f.fileno()).st_size == 2, 'shrink')
    os.ftruncate(f.fileno(), 6)
    check(os.pread(f.fileno(), 6, 0) == b'ok\0\0\0\0', 'grow with zero fill')
    check(os.pwrite(f.fileno(), b'\xff', 4) == 1, 'edit after resize')
    os.fsync(f.fileno())
with open(path, 'rb', buffering=0) as f:
    check(f.read() == b'ok\0\0\xff\0', 'contents after resize')
print('PASS create/write/reopen, ftruncate shrink/grow, pwrite/fsync/close')
