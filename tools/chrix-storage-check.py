"""Exercise the packaged cold fork on independent guest disks. See tests/storage-refs/."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tests/storage-refs'))
from guest_session import add_package_args, need, run, sha


def filesystem(path):
    # Resolve the volume containing this directory (also works for mounted folders).
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    root = ctypes.create_unicode_buffer(32768)
    fs = ctypes.create_unicode_buffer(64)
    if not kernel.GetVolumePathNameW(str(path), root, len(root)) or not kernel.GetVolumeInformationW(
            root.value, None, 0, None, None, None, fs, len(fs)):
        raise ctypes.WinError(ctypes.get_last_error())
    return fs.value


def check(s):
    names = ('parent', 'child', 'sibling')
    disks = [s.home / n / 'overlay.ext4' for n in names]
    def hashes():
        return dict(zip(names, (sha(p) for p in disks)))

    def denied(args, why):
        reply = s.cli(*args, check=False)
        msg = reply.stderr.decode('utf-8', 'replace').strip()
        s.report[args[-1] + 'Refusal'] = {'exit': reply.returncode, 'message': msg}
        need(reply.returncode != 0 and why in msg, f'{args[0]} did not reject as expected: {msg}')

    s.report['filesystem'] = filesystem(s.home)
    s.cli('create', 'parent', 'restricted')
    marker = '/root/chrix-storage-witness'
    with s.boot('parent'):
        s.command('parent', f'set -C; printf parent > {marker} && sync')
        denied(('fork', 'parent', 'busy'), 'busy or locked')
        need(not (s.home / 'busy').exists(), 'rejected live fork published a target')

    cold = sha(disks[0])
    backends = {}
    for n in names[1:]:
        reply = json.loads(s.cli('fork', 'parent', n).stdout)
        backends[n] = reply['backend']
        need(reply['from'] == 'parent' and reply['name'] == n and
             backends[n] in ('copy', 'block-clone'), 'unexpected fork result')
    s.report['forkBackend'] = backends
    before = s.report['initialSha256'] = hashes()
    need(set(before.values()) == {cold}, 'shutdown forks differ from original')
    need(not any(os.path.samefile(a, b) for i, a in enumerate(disks) for b in disks[:i]),
         'two overlays name the same file')

    with s.boot('child'):
        need(s.command('child', f'cat {marker}').stdout == b'parent', 'missing parent payload')
        s.command('child', f'printf child > {marker} && sync')
        need(s.command('child', f'cat {marker}').stdout == b'child', 'child write not visible')
    after = s.report['afterChildShutdownSha256'] = hashes()
    need(after['child'] != cold and after['parent'] == after['sibling'] == cold,
         'child did not diverge alone')

    meta = s.home / 'child/environment.json'
    old = sha(meta)
    denied(('fork', 'parent', 'child'), 'destination already exists')
    need(hashes() == after and sha(meta) == old, 'rejected fork changed existing target')
    s.report['noOverwrite'] = True
    with s.boot('child'):
        need(s.command('child', f'cat {marker}').stdout == b'child', 'child bytes lost on cold boot')
    need(sha(disks[0]) == sha(disks[2]) == cold, 'parent or sibling changed on cold boot')
    s.report['childPersisted'] = True
    s.report['refsClone'] = ('not-tested' if s.report['filesystem'].lower() != 'refs' else
                             'pass' if set(backends.values()) == {'block-clone'} else 'copy-fallback')
    need(s.report['refsClone'] != 'copy-fallback', 'ReFS detected, but the product fell back to copy')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    add_package_args(parser)
    parser.add_argument('--refs-dir', type=Path, help='existing, explicitly authorized ReFS directory only')
    args = parser.parse_args()
    if args.refs_dir and (not args.refs_dir.is_dir() or filesystem(args.refs_dir.resolve()).lower() != 'refs'):
        parser.error('--refs-dir must already exist on ReFS')
    sys.exit(run('storage', args.bundle, check, args.refs_dir,
                 expected_inventory_sha256=args.expected_inventory_sha256))
