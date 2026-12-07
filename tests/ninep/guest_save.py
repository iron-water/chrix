# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise Linux rename(2) directly. No copy/delete fallback on an errno."""
import errno
import os
from pathlib import Path
import sys

mode, mount = sys.argv[1:]
root = Path(mount)
temp, draft, witness = root / '.draft.tmp', root / 'io-check', root / 'witness'
edited = b'saved\0from Ubuntu\xff\n'


def check(ok, why):
    if not ok:
        raise RuntimeError(why)


def refused(source, target, want):
    try:
        os.replace(source, target)
    except OSError as e:
        check(e.errno == want, f'rename: {e.errno}, expected {want}')
    else:
        raise RuntimeError('unexpected successful rename')


if mode == 'conflict':
    with temp.open('xb', buffering=0) as f:
        check(f.write(edited) == len(edited), 'short temporary write')
        os.fsync(f.fileno())
    refused(temp, witness, errno.EACCES)  # Windows has made only this witness read-only.
    check(witness.read_bytes() == b'owner-granted\n' and temp.read_bytes() == edited, 'failed save changed a file')
elif mode == 'save':
    check(draft.read_bytes() == b'ok\0\0\xff\0', 'old draft')
    ino = temp.stat().st_ino
    os.replace(temp, draft)
    check(draft.read_bytes() == edited and draft.stat().st_ino == ino and not temp.exists(), 'reopen after save')
    check(set(os.listdir(root)) == {'MiXeD', 'io-check', 'witness'}, 'listing after save')
elif mode == 'ro':
    refused(witness, root / 'forbidden', errno.EROFS)
elif mode == 'revoked':
    refused(root / 'after-revoke', witness, errno.EACCES)
else:
    raise ValueError(mode)
print('PASS', mode)
