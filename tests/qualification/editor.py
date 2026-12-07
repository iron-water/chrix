# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the Ubuntu distribution's GNU sed save operation on a disposable NTFS share."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'storage-refs'))
import guest_session as gs


def exercise(s):
    before, after = b'old\nkeep\n', b'saved from Ubuntu\nkeep\n'
    for grant in ('rw', 'ro'):
        share = s.dir / ('share-' + grant)
        share.mkdir()
        target = share / 'draft.txt'
        target.write_bytes(before)
        mount = '/mnt/' + share.drive[0].lower()
        name = 'editor-' + grant
        s.cli('create', name, 'trusted', '--offline', '--share-' + grant, share)
        with s.boot(name):
            version = s.command(name, 'LC_ALL=C /usr/bin/sed --version').stdout.splitlines()[0]
            gs.need(b'GNU sed' in version, 'expected Ubuntu GNU sed')
            def save(filename):
                return s.command(name, f"LC_ALL=C /usr/bin/sed -i 's/^old$/saved from Ubuntu/' {mount}/{filename}", check=False)
            result = save(target.name)
            expected = after if grant == 'rw' else before
            s.report[grant] = dict(editor=version.decode(), saveExit=result.returncode,
                                   diagnostic=result.stderr.decode(errors='replace')[-500:])
            gs.need((result.returncode == 0) == (grant == 'rw'), f'{grant}: sed exit {result.returncode}: {result.stderr!r}')
            gs.need(target.read_bytes() == expected and s.command(name, f'cat {mount}/draft.txt').stdout == expected
                    and {p.name for p in share.iterdir()} == {target.name}, 'incorrect saved bytes or leftover temporary file')
            s.cli('revoke', name, 'share')
            fresh = share / 'after.txt'; fresh.write_bytes(before)
            denied = save(fresh.name)
            gs.need(denied.returncode != 0 and fresh.read_bytes() == before and target.read_bytes() == expected
                    and {p.name for p in share.iterdir()} == {fresh.name, target.name}, 'save after revocation')
            s.report[grant]['revokedExit'] = denied.returncode


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    gs.add_package_args(ap)
    args = ap.parse_args()
    sys.exit(gs.run('editor', args.bundle, exercise, expected_inventory_sha256=args.expected_inventory_sha256))
