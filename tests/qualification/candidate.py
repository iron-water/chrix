# SPDX-License-Identifier: GPL-2.0-or-later
"""Four regression checks against the actual pinned Windows executables. Never rebuilds a CLI or worker."""
import argparse
from contextlib import contextmanager, ExitStack
import json
import msvcrt
import os
from pathlib import Path
import random
import runpy
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests/storage-refs'))
import guest_session as gs

auth = runpy.run_path(str(ROOT / 'tests/host-authorization/run.py'))


@contextmanager
def ready_boot(s,name):
    end=time.monotonic()+300
    while True:
        with ExitStack() as lifetime:
            try: lifetime.enter_context(s.boot(name))
            except (OSError,ValueError,RuntimeError) as exc:
                row=s.report['boots'][-1];log=s.dir/row['log']
                if row['ready'] or not log.exists() or time.monotonic()>=end:raise
                raw=log.read_bytes().strip()
                if raw not in (b'chrix: insufficient available guest memory/commit', b'chrix: per-user guest memory quota exhausted'):raise
                row['admissionRefusal']=True
                print('Resource admission refused before boot, waiting (no quota change)',flush=True)
                time.sleep(12);continue
            yield;return


def move_owned(source, dest, parent):
    """Rename only a fixture directory below our unique run, without replacement."""
    parent = parent.resolve(strict=True)
    src = source.resolve(strict=True)
    dst = dest.resolve(strict=False)
    gs.need(src.is_relative_to(parent) and dst.is_relative_to(parent) and src != parent and dst != parent
            and not (source.lstat().st_file_attributes & 0x400) and not os.path.lexists(dest), 'not an owned move')
    source.rename(dest)


def test(s):
    name = 'fixture'  # the committed MCP fixture binds its request envelope to this name
    share = s.dir / 'share'
    share.mkdir()
    (share / 'original').write_bytes(b'original')
    old_dir = s.home / name
    s.cli('create', name, 'trusted', '--share-rw', share)
    with subprocess.Popen([s.exe, 'mcp', name], env=s.env, cwd=s.dir, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW) as proc:
        try:
            mcp = auth['Session'](proc)
            mcp.send('initialize', {}, id=0)
            gs.need('serverInfo' in mcp.receive(0)['result'], 'MCP initialization')
            mcp.send('tools/list',{},id=-1);advertised={t['name'] for t in mcp.receive(-1)['result']['tools']}
            with (old_dir / 'lease').open('a+b'), (old_dir / 'environment.json').open('r+b') as meta:
                msvcrt.locking(meta.fileno(), msvcrt.LK_NBLCK, 1)
                gs.need(s.cli('desktop', name, check=False).returncode != 0, 'metadata lock control')
                busy = s.cli('start', name, check=False, timeout=10)
                gs.need(busy.returncode != 0 and b'environment busy or locked' in busy.stderr, 'lease ordering')
                auth['denied'](mcp.call('checkpoint', label='busy'), 'environment busy or locked')
            old_id = json.loads((old_dir/'environment.json').read_bytes())['Id']
            s.cli('configure', name, 'restricted')
            with ready_boot(s,name):
                check = ('set -e; test ! -e /sys/class/net/eth0; '
                         "if grep -Eq '(^| )chrix\\.(net|share)=' /proc/cmdline; then exit 8; fi; "
                         "if grep -q ' 9p ' /proc/mounts; then exit 9; fi; printf restricted")
                gs.need(auth['success'](mcp.call('guest_exec', command=check)) == {'exit': 0, 'output': 'restricted'}, 'stale boot grants')
                for size in (4095, 4096, 4097, 5715, 65535, 65536):
                    src, dst, guest = s.dir/f'in-{size}', s.dir/f'out-{size}', f'/run/x-{size}'
                    src.write_bytes(random.Random(0x1c00+size).randbytes(size))
                    s.cli('put', name, src, guest)
                    s.cli('get', name, guest, dst)
                    gs.need(src.read_bytes() == dst.read_bytes() and
                            s.command(name, f'sha256sum {guest}').stdout.split()[0].decode() == gs.sha(src), 'binary transfer')
                s.cli('put', name, ROOT/'tests/vsock/disconnect.py', '/run/stream.py')
                gs.need(s.command(name, 'python3 /run/stream.py').stdout.strip() == b'independent stream OK', 'surviving stream')
                after = s.command(name, 'printf OK; exit 7', check=False)
                gs.need((after.returncode, after.stdout) == (7, b'OK'), 'exec after disconnect')
            s.report.update(leaseBeforeRead=True, sizes=[4095,4096,4097,5715,65535,65536], streamDisconnect=True)
            gs.need(auth['success'](mcp.call('checkpoint', label='original'))['kind'] == 'cold-disk', 'original checkpoint')
            move_owned(old_dir, s.dir/'retired-instance', s.dir)
            s.cli('create', name, 'trusted', '--offline', '--share-rw', share)
            gs.need(json.loads((old_dir/'environment.json').read_bytes())['Id'] != old_id, 'same name must have new id')
            stale = 'granted environment instance has changed'
            auth['denied'](mcp.call('checkpoint', label='stale'), stale)
            auth['denied'](mcp.call('environments_list'), stale)
            gs.need(not (old_dir/'snapshots').exists(), 'stale cold checkpoint had a side effect')
            mount = '/mnt/' + share.drive[0].lower()
            with ready_boot(s,name):
                auth['denied'](mcp.call('guest_exec', command='true'), stale)
                if 'guest_run' in advertised:auth['denied'](mcp.call('guest_run', path='/usr/bin/true', args=[]), stale)
                if 'guest_terminal' in advertised:auth['denied'](mcp.call('guest_terminal', action='open', columns=80, rows=24), stale)
                gs.need(s.command(name, f'cat {mount}/original').stdout == b'original', 'new session share read')
                s.command(name, f'mkdir {mount}/child && printf one >{mount}/child/witness')
                gs.need((share/'child/witness').read_bytes() == b'one', 'expected new child in granted object')
                move_owned(share, s.dir/'retired-root', s.dir)
                share.mkdir()
                (share/'new-only').write_bytes(b'not-granted')
                held = s.command(name, f'cat {mount}/new-only', check=False)
                gs.need(held.returncode != 0 and b'not-granted' not in held.stdout, 'substituted directory gained authority')
                s.cli('revoke', name, 'share')
                (share/'after-revoke').write_bytes(b'still-not-granted')
                held = s.command(name, f'cat {mount}/after-revoke', check=False)
                gs.need(held.returncode != 0 and b'still-not-granted' not in held.stdout, 'revocation')
            s.report.update(staleMcpColdAndLiveDenied=True, shareCreation=True, shareReplacementDenied=True, revokedShareDenied=True)
        finally:
            proc.stdin.close()
            try: proc.wait(15)
            except subprocess.TimeoutExpired: proc.terminate();proc.wait(15);raise
            gs.need(proc.returncode == 0,'MCP exit')
    completed=[b for b in s.report['boots'] if not b.get('admissionRefusal')]
    gs.need(len(completed)==2 and all(b['normalShutdown'] for b in completed),'two clean guest boots')
    for boot in completed:
        lines=(s.dir / boot['log']).read_bytes().splitlines()
        found=[json.loads(x.split(b'[devices] ',1)[1]) for x in lines if b'[devices] ' in x]
        gs.need(len(found)==1 and found[0]['rc']==0 and all(dev['Rejects']==0 for dev in found[0]['devices']), 'device rejected a valid request')
    s.report.update(cliSha256=gs.sha(s.exe),workerSha256=gs.sha(s.bundle/'worker/Chrix.Worker.exe'))
    print('PASS actual packaged CLI and worker: lease ordering; stale MCP cold/live denial; '
          '9P root identity/revocation; binary RX and normal stop', flush=True)
    return 'pass'


if __name__=='__main__':
    if not __debug__: raise SystemExit('the reused MCP test assertions require Python without -O')
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bundle',type=Path,required=True)
    p.add_argument('--expected-inventory-sha256',type=gs.inventory_pin,required=True)
    p.add_argument('--scratch-root',type=Path,help='parent for a new dedicated temporary test directory, outside the package')
    args=p.parse_args()
    if args.scratch_root: gs.PRIVATE=args.scratch_root.resolve()
    raise SystemExit(gs.run('candidate',args.bundle,test,expected_inventory_sha256=args.expected_inventory_sha256))
