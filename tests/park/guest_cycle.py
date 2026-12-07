"""Trusted Linux guest fixture. One async kwpark request; never creates a snapshot."""
import errno
import json
import mmap
import os
from pathlib import Path
import sys
import time


PROC = '/proc/kwpark'
SIZE = mmap.PAGESIZE
SEED, PARENT, CHILD = (bytes([v]) * SIZE for v in (0x5c, 0x31, 0xa3))
CHALLENGE = b'\x5a'
ANSWER = b'\xf9'  # 0xa3 XOR 0x5a


def need(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def emit(phase, **data):
    line = 'CHRIX-PARK ' + json.dumps({'phase': phase, **data})
    print(line, flush=True)
    # Preserve the last completed phase in the private boot log even if the exec session dies.
    with open('/dev/console', 'w') as console:
        print(line, file=console, flush=True)


def workload(gate, ready):
    me = os.getpid()
    page = mmap.mmap(-1, SIZE, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    page[:] = SEED
    rx, tx = os.pipe()
    reply, ack = os.pipe()
    child = os.fork()
    if child == 0:
        for fd in (gate, ready, tx, reply):
            os.close(fd)
        try:
            need(page[:] == SEED, 'child inherited wrong page')
            page[:] = CHILD
            os.write(ack, b'R')
            byte = os.read(rx, 1)  # No byte is sent until AFTER the coordinator reads done/result.
            need(byte == CHALLENGE and page[:] == CHILD and os.getppid() == me, 'child state')
            os.write(ack, bytes([byte[0] ^ page[SIZE - 1]]))
            os._exit(23)
        except Exception as e:
            print('child:', e, flush=True)
            os._exit(81)
    os.close(rx)
    os.close(ack)
    need(page[:] == SEED, 'parent inherited wrong page')
    page[:] = PARENT
    need(os.read(reply, 1) == b'R' and page[:] == PARENT, 'COW before cycle')
    os.write(ready, f'{child}\n'.encode())
    os.close(ready)
    need(os.read(gate, 1) == b'G' and page[:] == PARENT, 'parent state')
    os.write(tx, CHALLENGE)
    os.close(tx)
    answer = os.read(reply, 1)
    pid, status = os.waitpid(child, 0)
    code = os.waitstatus_to_exitcode(status)
    emit('handshake', parent=me, child=pid, childExit=code, bytesSent=CHALLENGE.hex(),
         bytesReceived=answer.hex(), parentPageOK=page[:] == PARENT, pageBytes=SIZE)
    need(pid == child and code == 23 and answer == ANSWER and page[:] == PARENT, 'COW/IPC after cycle')
    return 17


def task(pid):
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    return {'pid': pid, 'state': fields[0], 'ppid': int(fields[1]), 'startTicks': int(fields[19])}


def sleepers(parent, child):
    end = time.monotonic() + 5
    while True:
        pair = [task(parent), task(child)]
        if all(t['state'] == 'S' for t in pair):
            need(pair[0]['ppid'] == os.getpid() and pair[1]['ppid'] == parent, 'parentage')
            return pair
        need(time.monotonic() < end, f'workload not waiting: {pair}')
        time.sleep(.02)


def counters():
    words = Path(PROC).read_text().strip().split()
    need(len(words) % 2 == 0, 'invalid kwpark record')
    row = dict(zip(words[::2], words[1::2]))
    need({'requests', 'done', 'result', 'users', 'kthreads', 'blocker'} <= row.keys(), 'kwpark fields')
    return {k: v if k == 'blocker' else int(v) for k, v in row.items()}


def cycle():
    try:
        before = counters()
        emit('before', counters=before)
        need(before['requests'] == before['done'], 'previous cycle pending')
        fd = os.open(PROC, os.O_WRONLY)  # Never use O_CREAT/O_TRUNC on procfs.
        try:
            need(os.write(fd, b'1') == 1, 'short kwpark write')
        finally:
            os.close(fd)
    except OSError as e:
        if e.errno in (errno.ENOENT, errno.ENODEV, errno.ENOSYS, errno.EOPNOTSUPP):
            emit('unavailable', errno=e.errno, reason=str(e))
            return 'unsupported'
        raise
    wanted = (before['requests'] + 1) & 0xffffffff
    end = time.monotonic() + 15
    while True:
        now = counters()
        if now['requests'] == now['done'] == wanted:
            break
        if time.monotonic() >= end:
            emit('deadline', counters=now)
            raise RuntimeError('no matching completion in 15s')
        time.sleep(.05)
    emit('after', counters=now)
    if now['result'] == -errno.EBUSY:
        return 'busy'
    if now['result'] == -errno.EOPNOTSUPP:
        return 'unsupported'
    need(now['result'] == 0 and now['users'] >= 2 and now['kthreads'] > 0, 'unsuccessful park cycle')
    return 'pass'


def main():
    gate, release = os.pipe()
    info, ready = os.pipe()
    parent = os.fork()
    if parent == 0:
        os.close(release)
        os.close(info)
        try:
            os._exit(workload(gate, ready))
        except Exception as e:
            print('parent:', e, flush=True)
            os._exit(82)
    os.close(gate)
    os.close(ready)
    try:
        with os.fdopen(info) as f:
            child = int(f.readline())
        pair = sleepers(parent, child)
        emit('waiting', tasks=pair)
        status = cycle()
        same = sleepers(parent, child)
        emit('stillWaiting', tasks=same)
        need(pair == same, 'different tasks resumed')
    finally:
        # Also let the original workload complete on EBUSY, unsupported or protocol error.
        try:
            os.write(release, b'G')
        finally:
            os.close(release)
            waited, rc = os.waitpid(parent, 0)
            code = os.waitstatus_to_exitcode(rc)
            emit('reaped', parent=waited, parentExit=code)
    need(waited == parent and code == 17, 'parent did not complete the handshake')
    emit('outcome', status=status)
    return 0 if status == 'pass' else 77


if __name__ == '__main__':
    sys.exit(main())
