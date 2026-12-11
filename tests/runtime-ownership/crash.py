# SPDX-License-Identifier: GPL-2.0-or-later
"""Kill only the broker launched by this test (Popen's original handle). Keep both scratch disks."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import time
import uuid

from windows import ProcessRef, children, listener, profile, registered


def until(test, seconds, message):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = test()
        if value: return value
        time.sleep(.15)
    raise RuntimeError(message)


def run(bundle, dst, expected):
    if hashlib.sha256((bundle / 'inventory.json').read_bytes()).hexdigest() != expected:
        raise ValueError('wrong bundle inventory')
    if dst.is_relative_to(bundle): raise ValueError('output inside input')
    dst.mkdir()
    temp = dst / 'stages'; temp.mkdir()
    foreign = temp / ('chrix-worker-' + str(uuid.uuid4())); foreign.mkdir()
    sentinel = foreign / 'untouched'; sentinel.write_bytes(b'not an owner receipt')
    exe, home = bundle / 'chrix.exe', dst / 'environments'
    env = dict(os.environ, CHRIX_HOME=str(home), CHRIX_RUNTIME=str(bundle / 'worker'), CHRIX_ASSETS=str(bundle / 'assets/manifest.json'), TEMP=str(temp), TMP=str(temp))
    def cli(*args, check=True, timeout=150):
        p = subprocess.run([exe, *args], env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, creationflags=subprocess.CREATE_NO_WINDOW)
        if check and p.returncode: raise RuntimeError((args, p.returncode, p.stderr[-400:]))
        return p

    with ExitStack() as stack:
        def start(name):
            with socket.socket() as s:
                s.bind(('127.0.0.1', 0)); port = s.getsockname()[1]
            cli('create', name, 'trusted', '--forward', f'127.0.0.1:{port}=19931')
            log = dst / (name + '.log'); f = stack.enter_context(log.open('wb'))
            proc = subprocess.Popen([exe, 'start', name, 'jit'], env=env, stdin=subprocess.DEVNULL, stdout=f, stderr=f, creationflags=subprocess.CREATE_NO_WINDOW)
            def stop():
                if proc.poll() is None:
                    cli('stop', name, timeout=240)
                    assert proc.wait(25) == 0
            stack.callback(stop)
            def ready():
                if proc.poll() is not None: raise RuntimeError(f'{name} exited: {log.read_bytes()[-450:]!r}')
                r = cli('exec', name, 'printf READY', '--timeout', '4', check=False, timeout=20)
                return r.returncode == 0 and r.stdout == b'READY'
            until(ready, 350, name + ' readiness deadline')
            receipt = next(json.loads(l.split(b'[runtime-owner] ', 1)[1]) for l in log.read_bytes().splitlines() if l.startswith(b'[runtime-owner] '))
            ident = (home / name / 'environment.json').read_bytes()
            assert receipt['broker'] == proc.pid and receipt['instance'] == json.loads(ident)['Id']
            session = str(uuid.UUID(receipt['session'])).upper(); stage = temp / ('chrix-worker-' + session)
            reg, pf = profile(session); assert stage.is_dir() and registered(reg) and pf.is_dir()
            guardian_exe = (bundle / 'chrix-owner.exe') if (bundle / 'chrix-owner.exe').is_file() else exe
            kids = children(proc.pid); hp = kids['chrix-net.exe']; assert listener(port) == {hp} and kids[guardian_exe.name.lower()] == receipt['guardian']
            refs = []
            for pid, image in ((kids['chrix.worker.exe'], stage/'Chrix.Worker.exe'), (hp, bundle/'worker/chrix-net.exe'), (receipt['guardian'], guardian_exe)):
                ref = ProcessRef(pid, image); stack.callback(ref.close); refs.append(ref)
            print(f'READY {name}: instance, stage, registered profile, real worker and listening helper matched', flush=True)
            return proc, refs, stage, reg, pf, port, ident

        peer, pref, ps, pk, pp, pport, _ = start('peer')
        victim, refs, stage, key, pf, port, metadata = start('victim')
        disk = home / 'victim/overlay.ext4'; original_file = disk.stat().st_ino
        since = time.monotonic(); victim.terminate(); victim.wait(20)
        until(lambda: all(r.exited() for r in refs) and not stage.exists() and not registered(key) and not pf.exists() and not listener(port), 30,
              'victim process/port/stage/profile retirement deadline; see victim.log')
        assert refs[-1].code() == 0 and disk.stat().st_ino == original_file and (home/'victim/environment.json').read_bytes() == metadata
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1); s.bind(('127.0.0.1', port)); s.listen()
        elapsed = round(time.monotonic()-since, 2)
        assert peer.poll() is None and all(not r.exited() for r in pref) and ps.is_dir() and registered(pk) and pp.is_dir() and listener(pport)
        assert cli('exec', 'peer', 'printf SURVIVED').stdout == b'SURVIVED' and sentinel.read_bytes() == b'not an owner receipt'
        cli('stop', 'peer', timeout=240); assert peer.wait(25) == 0
        until(lambda: all(r.exited() for r in pref) and not ps.exists() and not registered(pk) and not pp.exists() and not listener(pport), 30, 'peer normal retirement')
        assert pref[-1].code() == 0
        result = dict(inventorySha256=expected, victimRetiredSeconds=elapsed, workerExited=True, helperExited=True,
                      exclusivePortRebind=True, stageRemoved=True, profileRegistrationAndFolderRemoved=True, diskRetained=True,
                      unrelatedStageRetained=True, peerExec='SURVIVED', peerExit=peer.returncode)
        (dst/'result.json').write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8'); print(json.dumps(result), flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bundle', type=Path, required=True); p.add_argument('--out', type=Path, required=True)
    p.add_argument('--expected-inventory-sha256', required=True)
    a = p.parse_args(); run(a.bundle.resolve(), a.out.resolve(), a.expected_inventory_sha256.lower())
