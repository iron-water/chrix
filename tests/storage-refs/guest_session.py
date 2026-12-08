"""Shared by the cold-fork and park checks. No existing environment is opened."""
import argparse
import contextlib
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
PRIVATE = ROOT / '.work/review-state'
# Independently recorded inventory of the reviewed Windows x64 development package.
INVENTORY = '3215efa12e6a90901c3e65b218eb8b2835ac103c12e74eb3621d3341e6399a54'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def inventory_pin(value):
    if not re.fullmatch(r'[0-9a-fA-F]{64}', value):
        raise argparse.ArgumentTypeError('expected inventory SHA-256 must be exactly 64 hex digits')
    return value.lower()


def add_package_args(parser):
    parser.add_argument('--bundle', type=Path, required=True)
    parser.add_argument('--expected-inventory-sha256', type=inventory_pin, metavar='SHA256',
                        help='independently supplied inventory digest; default: pinned baseline')


def verify_package(bundle, expected_inventory_sha256=INVENTORY):
    pin = inventory_pin(expected_inventory_sha256)
    manifest = bundle / 'inventory.json'
    with manifest.open('rb') as f:
        # A wrong (possibly very large) inventory must not be loaded into memory or parsed.
        need(hashlib.file_digest(f, 'sha256').hexdigest() == pin, 'inventory SHA-256 does not match the expected digest')
        f.seek(0)
        raw = f.read()
    digest = hashlib.sha256(raw).hexdigest()
    need(digest == pin, 'inventory changed during verification')
    expected = json.loads(raw)  # Only parse the authenticated bytes.
    files = {p.relative_to(bundle).as_posix(): p for p in bundle.rglob('*') if p.is_file() and p != manifest}
    need(isinstance(expected, dict) and files.keys() == expected.keys(), 'package file set mismatch')
    for name, path in files.items():
        need(sha(path) == expected[name], f'package file hash mismatch: {name}')
    return digest


class Session:
    def __init__(self, bundle, kind, disk_parent):
        self.bundle = bundle.resolve(strict=True)
        private = PRIVATE.resolve()
        need(not private.is_relative_to(self.bundle), 'cannot write into the input package')
        if disk_parent is not None:
            disk_parent = disk_parent.resolve(strict=True)
            need(disk_parent.is_dir() and not disk_parent.is_relative_to(self.bundle),
                 'disk parent must be an existing directory outside the package')
        private.mkdir(parents=True, exist_ok=True)
        self.dir = Path(tempfile.mkdtemp(dir=private, prefix=kind + '-'))
        self.home = (self.dir / 'home' if disk_parent is None else
                     Path(tempfile.mkdtemp(dir=disk_parent, prefix='chrix-storage-')))
        self.home.mkdir(exist_ok=True)
        tmp = self.dir / 'tmp'
        tmp.mkdir()
        self.env = {**os.environ, 'CHRIX_HOME': str(self.home),
                    'CHRIX_ASSETS': str(self.bundle / 'assets/manifest.json'),
                    'CHRIX_RUNTIME': str(self.bundle / 'worker'), 'TMP': str(tmp), 'TEMP': str(tmp),
                    'DOTNET_BUNDLE_EXTRACT_BASE_DIR': str(tmp / 'dotnet')}
        self.exe = self.bundle / 'chrix.exe'
        self.report = {'test': kind, 'startedUtc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                       'diskHome': str(self.home), 'boots': []}

    def cli(self, *args, check=True, timeout=160):
        p = subprocess.run([self.exe, *args], env=self.env, cwd=self.dir, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=timeout, creationflags=subprocess.CREATE_NO_WINDOW)
        if check:
            need(p.returncode == 0, f'{args[0]}: exit {p.returncode}: {p.stderr[-400:]!r} {p.stdout[-400:]!r}')
        return p

    def command(self, name, cmd, seconds=30, check=True):
        return self.cli('exec', name, cmd, '--timeout', str(seconds), check=check, timeout=seconds + 18)

    @contextlib.contextmanager
    def boot(self, name, mode='interp', *, root_kind='ubuntu'):
        need(mode in ('interp','jit'), 'invalid CPU mode')
        need(root_kind in ('ubuntu','erofs'), 'unknown boot oracle')
        boot = {'name': name, 'ready': False, 'normalShutdown': False}
        self.report['boots'].append(boot)
        log = self.dir / f'{len(self.report["boots"])}-{name}.log'
        with log.open('xb') as out, subprocess.Popen(
            [self.exe, 'start', name, mode], cwd=self.dir, env=self.env, stdin=subprocess.PIPE,
            stdout=out, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW,
        ) as proc:
            boot.update(brokerPid=proc.pid, log=log.name)
            try:
                end = time.monotonic() + 330
                while time.monotonic() < end and proc.poll() is None:
                    r = self.command(name, 'printf chrix-ready', seconds=4, check=False)
                    if r.returncode == 0 and r.stdout == b'chrix-ready':
                        boot['ready'] = True
                        break
                    time.sleep(.5)
                need(boot['ready'], f'no guest agent; see {log.name} (broker exit={proc.poll()})')
                yield
            except Exception as e:
                boot['workloadError'] = str(e)
                raise
            finally:
                try:
                    if proc.poll() is None and boot['ready']:
                        boot['stopExit'] = self.cli('stop', name, timeout=230, check=False).returncode
                        need(boot['stopExit'] == 0, 'poweroff request failed')
                        boot['brokerExit'] = proc.wait(20)
                finally:
                    if proc.poll() is None:  # Only the exact broker created above; never a process-name kill.
                        boot['forced'] = True
                        proc.terminate()
                        proc.wait(15)
                    boot['brokerExit'] = proc.returncode
                    raw = log.read_bytes()
                    boot['logSha256'] = hashlib.sha256(raw).hexdigest()
                    boot['normalShutdown'] = (boot.get('stopExit') == 0 and proc.returncode == 0 and
                        ((b'G1-UBUNTU-ROOT overlay lower=ro upper=ext4' in raw) if root_kind=='ubuntu' else
                         (b'CHRIX-DISTRO-ROOT overlay lower=erofs,ro upper=ext4' in raw and b'[chrix-init] synced; poweroff' in raw)) and
                        re.search(rb'\[broker\] appContainer=true capabilities=0 jobLimit=1 calls=\d+ denied=\d+ exit=0', raw) is not None)
                if boot['ready']:
                    need(boot['normalShutdown'], f'no clean Ubuntu shutdown; see {log.name}')


def run(kind, bundle, check, disk_parent=None, *, expected_inventory_sha256=None):
    s = Session(bundle, kind, disk_parent)
    print('Evidence:', s.dir, flush=True)
    try:
        pin = INVENTORY if expected_inventory_sha256 is None else inventory_pin(expected_inventory_sha256)
        s.report.update(expectedInventorySha256=pin,
                        inventoryPinSource='baseline' if expected_inventory_sha256 is None else 'explicit')
        s.report['inventorySha256'] = verify_package(s.bundle, pin)
        status = check(s)  # A legitimate busy/unsupported result is not a passing park cycle.
        verify_package(s.bundle, pin)
        s.report['packageUnchanged'] = True
        s.report['status'] = status or 'pass'
    except Exception as e:
        s.report.update(status='fail', error=str(e))
    finally:
        (s.dir / 'report.json').write_text(json.dumps(s.report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(s.report['status'], s.report.get('error', ''), flush=True)
    return {'pass': 0, 'busy': 77, 'unsupported': 77}.get(s.report['status'], 1)
