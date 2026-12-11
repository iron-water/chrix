# SPDX-License-Identifier: GPL-2.0-or-later
"""Live acceptance for the W2.4 desktop surface on one booted amd64 guest.

Covers, in one VM boot:
  * `--disk-size` + `chrix storage grow` (sparse extend, first-boot resize2fs),
  * `chrix ssh key|enable|config` with a real Windows ssh.exe connection,
  * `chrix mount` driverless Cloud Files workspace: Explorer namespace enumeration, lazy
    hydration, write-back, create, rename, delete and symlink hiding,
  * `chrix unmount` clean teardown, and a second unmount that reports "not mounted".
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time


def cli(exe: Path, env: dict, *args: str, timeout: int = 90) -> subprocess.CompletedProcess:
    return subprocess.run([str(exe), *args], env=env, stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, encoding='utf-8', errors='replace', timeout=timeout)


def ok(exe: Path, env: dict, *args: str, timeout: int = 90) -> dict:
    r = cli(exe, env, *args, timeout=timeout)
    if r.returncode != 0:
        raise AssertionError(f"{args} failed ({r.returncode}): {r.stdout}\n{r.stderr}")
    return json.loads(r.stdout)


def wait_ready(exe: Path, env: dict, name: str, proc: subprocess.Popen, seconds: float = 180.0) -> float:
    t0 = time.monotonic()
    while time.monotonic() - t0 < seconds:
        if proc.poll() is not None:
            raise RuntimeError(f'guest exited early with {proc.returncode}')
        r = cli(exe, env, 'exec', name, 'echo CHRIX_READY', '--timeout', '4', timeout=30)
        if r.returncode == 0 and 'CHRIX_READY' in r.stdout:
            return time.monotonic() - t0
        time.sleep(0.5)
    raise TimeoutError('guest never answered')


def until(predicate, seconds: float, what: str):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.3)
    raise AssertionError(f'timed out waiting for {what}')


def powershell(script: str, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(['powershell', '-NoProfile', '-Command', script], capture_output=True,
                          text=True, encoding='utf-8', errors='replace', timeout=timeout)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bundle', type=Path, default=Path('.work/w24-bundle'))
    ap.add_argument('--bridge', type=Path, default=Path('.work/cf-build/cfbridge.dll'))
    ap.add_argument('--arch', default='amd64', choices=('arm64', 'amd64'))
    ap.add_argument('--mode', default='jit', choices=('interp', 'jit'))
    ap.add_argument('--keep', action='store_true', help='keep the scratch directory for inspection')
    args = ap.parse_args()

    bundle = args.bundle.resolve(strict=True)
    bridge = args.bridge.resolve(strict=True)
    exe = (bundle / 'chrix.exe').resolve(strict=True)
    ssh_exe = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32/OpenSSH/ssh.exe'
    assert ssh_exe.is_file(), 'Windows OpenSSH client not found'

    run_id = f'w24-{int(time.time())}'
    scratch = Path(os.environ['LOCALAPPDATA']) / 'Chrix' / run_id
    home, mnt, exported = scratch / 'home', scratch / 'mnt', scratch / 'ssh-export'
    home.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, CHRIX_HOME=str(home), CHRIX_MOUNT_ROOT=str(mnt),
               CHRIX_RUNTIME=str(bundle / 'worker'),
               CHRIX_ASSETS=str(bundle / 'assets' / ('amd64/manifest.json' if args.arch == 'amd64' else 'manifest.json')),
               CHRIX_CLOUDFILES_BRIDGE=str(bridge))
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    name = 'deflive'
    vm = None
    try:
        created = ok(exe, env, 'create', name, 'trusted', '--arch', args.arch, '--forward', f'127.0.0.1:{port}=22',
                     '--disk-size', '1024M')
        assert created['diskMiB'] == 1024 and created['pendingResize'] is True, created
        print(f"[storage] created with a {created['diskMiB']} MiB sparse tool disk ({created['backend']})")
        grown = ok(exe, env, 'storage', 'grow', name, '--finish', timeout=900)
        if not grown['finished']['grown']:
            # First pass only cleans the journal; the second maintenance boot can grow it.
            grown = ok(exe, env, 'storage', 'grow', name, '--finish', timeout=900)
        assert grown['finished'] and grown['finished']['grown'] is True, grown
        print(f"[storage] guest filesystem grown by e2fsck+resize2fs to "
              f"{grown['finished']['filesystemBytes'] >> 20} MiB (device {grown['finished']['device']})")

        log = (scratch / 'vm.log').open('w', encoding='utf-8')
        vm = subprocess.Popen([str(exe), 'start', name, args.mode, '--ram', '256'], env=env,
                              stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT,
                              creationflags=subprocess.CREATE_NO_WINDOW)
        boot = wait_ready(exe, env, name, vm)
        print(f'[vm] ready in {boot:.2f}s ({args.arch}/{args.mode})')

        # --- capacity: the marker is cleared only after the guest grew the filesystem ----------
        status = ok(exe, env, 'storage', 'status', name)
        assert status['pendingResize'] is False, status
        assert status['diskMiB'] == 1024, status
        assert status['guestFilesystemBytes'] and status['guestFilesystemBytes'] >= 900 << 20, status
        print(f"[storage] guest filesystem is {status['guestFilesystemBytes'] >> 20} MiB after growth; marker cleared")

        setup = ('mkdir -p /root/workspace/nested /root/workspace/busy_mnt && '
                 "printf 'hello-from-linux-guest\\n' > /root/workspace/readme.txt && "
                 "printf 'nested-content-42\\n' > /root/workspace/nested/note.txt && "
                 "ln -s /etc/passwd /root/workspace/evil_link && "
                 "head -c 65536 /dev/zero | tr '\\0' 'G' > /root/workspace/guest-big.bin && "
                 'mount -t tmpfs tmpfs /root/workspace/busy_mnt')
        assert cli(exe, env, 'exec', name, setup).returncode == 0, 'guest setup failed'

        # --- ssh: managed key, guest sshd, pinned host key, real ssh.exe login ---------------
        enabled = ok(exe, env, 'ssh', 'enable', name, timeout=180)
        assert enabled['sshd'] == 'running' and enabled['hostKey'], enabled
        assert enabled['reachable'] is True, enabled
        conf = ok(exe, env, 'ssh', 'config', name, '--export', str(exported))
        stanza = conf['sshConfig']
        assert 'StrictHostKeyChecking yes' in stanza and '  User root\n' in stanza, stanza
        assert 'ask' not in stanza
        env_ssh = dict(env)
        login = subprocess.run([str(ssh_exe), '-o', 'BatchMode=yes', '-F', str(exported / 'ssh_config'),
                                f'chrix-{name}', 'uname -m && id -u'],
                               capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=90,
                               env=env_ssh)
        assert login.returncode == 0 and 'x86_64' in login.stdout, (login.stdout, login.stderr)
        print(f"[ssh] Windows ssh.exe logged in with the managed key through 127.0.0.1:{port}: "
              f"{login.stdout.strip().replace(chr(10), ' | ')}")

        # --- mount: driverless Explorer workspace --------------------------------------------
        sync_root = mnt / name
        mounted = ok(exe, env, 'mount', name, '--guest-root', '/root/workspace', timeout=180)
        assert mounted['mounted'] is True and Path(mounted['syncRoot']) == sync_root, mounted
        assert Path(mounted['workspace']).is_file(), mounted
        print(f'[mount] resident at {sync_root} (pid {mounted["Pid"]})')

        shell = powershell(
            '$sh = New-Object -ComObject Shell.Application; '
            f"$ns = $sh.NameSpace('{sync_root}'); "
            '$names = @($ns.Items() | ForEach-Object { $_.Name }) | Sort-Object; $names -join ","')
        assert shell.returncode == 0, shell.stderr
        assert shell.stdout.strip() == 'busy_mnt,guest-big.bin,nested,readme.txt', repr(shell.stdout)
        assert not (sync_root / 'evil_link').exists(), 'symlink leaked into Explorer'
        print(f'[explorer] namespace listing (symlink hidden): {shell.stdout.strip()!r}')

        nested = sync_root / 'nested' / 'note.txt'
        assert nested.read_text(encoding='utf-8').strip() == 'nested-content-42'
        big = (sync_root / 'guest-big.bin').read_bytes()
        assert big == b'G' * 65536, len(big)
        print(f'[hydrate] lazy reads: note.txt + guest-big.bin ({len(big)} bytes)')

        (sync_root / 'readme.txt').write_text('edited-on-windows\nline2\n', encoding='utf-8')
        (sync_root / 'from-windows.txt').write_text('created-on-windows', encoding='utf-8')
        until(lambda: cli(exe, env, 'exec', name,
                          'cat /root/workspace/readme.txt; cat /root/workspace/from-windows.txt').stdout.count('windows') >= 2,
              45, 'write-back')
        renamed = powershell(f"Move-Item '{sync_root / 'from-windows.txt'}' '{sync_root / 'nested' / 'moved.txt'}'")
        assert renamed.returncode == 0, renamed.stderr
        until(lambda: cli(exe, env, 'exec', name,
                          'test -f /root/workspace/nested/moved.txt && test ! -e /root/workspace/from-windows.txt && echo OK').stdout.strip() == 'OK',
              45, 'rename propagation')
        removed = powershell(f"Remove-Item '{sync_root / 'readme.txt'}'")
        assert removed.returncode == 0, removed.stderr
        until(lambda: cli(exe, env, 'exec', name, 'test ! -e /root/workspace/readme.txt && echo GONE').stdout.strip() == 'GONE',
              45, 'delete propagation')
        print('[write-back] edit, create, rename and delete all reached the guest')

        # A busy tmpfs mountpoint must be vetoed instead of producing split-brain state.
        veto = powershell(f"Remove-Item '{sync_root / 'busy_mnt'}' -Recurse -Force")
        assert veto.returncode != 0, 'busy guest mountpoint delete was not vetoed'
        assert (sync_root / 'busy_mnt').exists()
        assert cli(exe, env, 'exec', name, 'test -d /root/workspace/busy_mnt && echo STILL').stdout.strip() == 'STILL'
        print('[veto] deleting a busy guest mountpoint is refused on both sides')

        unmounted = ok(exe, env, 'unmount', name)
        assert unmounted['mounted'] is False and unmounted['stopped'] is True, unmounted
        again = ok(exe, env, 'unmount', name)
        assert again['mounted'] is False and again.get('note') == 'not mounted', again
        print('[unmount] resident bridge stopped, sync root unregistered and idempotent')
        return 0
    finally:
        try:
            cli(exe, env, 'unmount', name, timeout=30)
        except Exception:
            pass
        try:
            cli(exe, env, 'exec', name, 'umount /root/workspace/busy_mnt || true', timeout=20)
        except Exception:
            pass
        try:
            cli(exe, env, 'stop', name, timeout=60)
        except Exception:
            pass
        if vm is not None:
            try:
                vm.wait(timeout=20)
            except Exception:
                vm.kill()
        if not args.keep:
            shutil.rmtree(scratch, ignore_errors=True)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except AssertionError as error:
        print(f'FAIL: {error}', file=sys.stderr)
        raise SystemExit(1)
