"""Run one in-place Ubuntu parking cycle with two sleeping COW/pipe witnesses."""
import argparse
import gzip
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests/storage-refs'))
from guest_session import add_package_args, need, run, sha


def check(s):
    fixture = ROOT / 'tests/park/guest_cycle.py'
    s.report['fixtureSha256'] = sha(fixture)
    name, path = 'park', '/run/chrix-park-check.py'
    s.cli('create', name, 'restricted')
    with s.boot(name):
        def boot_id():
            return s.command(name, 'cat /proc/sys/kernel/random/boot_id').stdout.decode().strip()
        before = boot_id()
        need(before and s.command(name, 'readlink /proc/1/exe').stdout.strip() == b'/usr/lib/systemd/systemd',
             'expected Ubuntu systemd')
        # Parking is not a large-vsock-transfer test. Ship the same reviewed source in a small frame.
        packed = s.dir / 'fixture.py.gz'
        packed.write_bytes(gzip.compress(fixture.read_bytes(), mtime=0))
        s.report['transferBytes'] = packed.stat().st_size
        s.cli('put', name, packed, path + '.gz')
        verified = s.command(name, f'set -C; gzip -dc {path}.gz > {path} && sha256sum {path}')
        need(verified.stdout.decode().split()[0] == s.report['fixtureSha256'], 'guest fixture hash mismatch')
        r = s.command(name, f'exec python3 -I -B -u {path}', seconds=90, check=False)
        (s.dir / 'workload.log').write_bytes(r.stdout + r.stderr)
        rows = [json.loads(line[11:]) for line in r.stdout.splitlines() if line.startswith(b'CHRIX-PARK ')]
        s.report.update(events=rows, guestExit=r.returncode, bootIdBefore=before)
        e = {row['phase']: row for row in rows}
        need(r.returncode in (0, 77) and 'outcome' in e, f'incomplete workload: exit {r.returncode}; see workload.log and boot log')
        status = e['outcome']['status']
        after = s.report['bootIdAfter'] = boot_id()
        tasks = e['waiting']['tasks']
        h = e['handshake']
        need(before == after and len(tasks) == 2 and tasks == e['stillWaiting']['tasks'] and
             all(t['state'] == 'S' for t in tasks) and tasks[0]['pid'] == tasks[1]['ppid'] == h['parent'] and
             tasks[1]['pid'] == h['child'] and h['childExit'] == 23 and h['parentPageOK'] and h['pageBytes'] >= 4096 and
             (h['bytesSent'], h['bytesReceived']) == ('5a', 'f9') and e['reaped']['parent'] == h['parent'] and
             e['reaped']['parentExit'] == 17, 'same-instance COW/pipe/exit oracle failed')
        if 'after' in e:
            b, a = e['before']['counters'], e['after']['counters']
            need(b['requests'] == b['done'] and a['requests'] == a['done'] == (b['done'] + 1) % 2**32,
                 'not exactly one completed cycle')
            # These are Linux errno numbers, not the Windows host's errno constants.
            expected = {0: 'pass', -16: 'busy', -95: 'unsupported'}.get(a['result'])
            need(status == expected and (status != 'pass' or a['users'] >= 2 and a['kthreads'] > 0), 'result mismatch')
        else:
            need(status == 'unsupported' and 'unavailable' in e, 'missing kernel completion')
        need(r.returncode == (0 if status == 'pass' else 77), 'wrong guest exit')
    return status


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    add_package_args(parser)
    args = parser.parse_args()
    sys.exit(run('park', args.bundle, check, expected_inventory_sha256=args.expected_inventory_sha256))
