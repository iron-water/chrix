# SPDX-License-Identifier: GPL-2.0-or-later
"""Small, deterministic fixtures; only the separate boot case uses a bootable upper disk."""
import hashlib
import json
from pathlib import Path
import subprocess
from unittest.mock import patch
import zipfile


def checks(f):
    assets = json.loads(f.assets.read_bytes())
    # Copy only a single page, including the actual Chrix ext4 label, into our own I/O fixture.
    with (f.assets.parent / assets['Blank']).open('rb') as src:
        page = src.read(4096)
    sha = lambda b: hashlib.sha256(b).hexdigest()
    blank = f.tmp / 'one-page.ext4'
    blank.write_bytes(page)
    manifest = f.tmp / 'fixture-assets.json'
    manifest.write_text(json.dumps(dict(assets, Blank=str(blank), BlankSha=sha(page))), encoding='utf-8')
    f.use(f.tmp / 'limits home', manifest)
    f.cli('create', 'original', 'restricted')
    f.cli('snapshot', 'original', 'base')
    orig = f.home / 'original'
    snap = orig / 'snapshots/base'
    header = (snap / 'snapshot.json').read_bytes()
    record = json.loads(header)
    meta = (orig / 'environment.json').read_bytes()
    archive = f.tmp / 'base.zip'
    f.cli('export', 'original', 'base', archive)
    original_archive = archive.read_bytes()

    def refuse(*args, reason, env=None):
        before = set(f.home.iterdir())
        r = f.cli(*args, check=False, env=env)
        assert r.returncode != 0 and reason.encode() in r.stderr, (args, r.returncode, r.stderr)
        assert set(f.home.iterdir()) == before and not list(f.home.glob('.creating-*')), args
        return r.stderr

    def zipped(name, rows):
        path = f.tmp / (name + '.zip')
        with zipfile.ZipFile(path, 'x', compression=zipfile.ZIP_DEFLATED) as z:
            for key, value in rows:
                z.writestr(key, value)
        return path

    def both(name, h, data, restore_reason, import_reason=None):
        # Input-only variants under our own disposable directory; leave the original checkpoint intact.
        d = orig / 'snapshots' / name
        d.mkdir()
        b = json.dumps(h).encode()
        (d / 'snapshot.json').write_bytes(b)
        (d / 'overlay.ext4').write_bytes(data)
        z = zipped(name, [('snapshot.json', b), ('overlay.ext4', data)])
        refuse('restore', 'original', name, 'rejected', reason=restore_reason)
        refuse('import', z, 'rejected', reason=import_reason or restore_reason)

    both('corrupt', record, page[:-1] + bytes([page[-1] ^ 1]), 'staged disk digest mismatch')
    both('short', record, page[:-512], 'snapshot disk length mismatch', 'disk entry and manifest length mismatch')
    both('wrong-root', dict(record, RootSha='0'*64), page, 'incompatible snapshot')
    both('too-large', dict(record, Bytes=(4 << 30) + 512), page, 'incompatible snapshot')
    both('not-upper', dict(record, UpperSha=sha(bytes(len(page)))), bytes(len(page)), 'not a Chrix ext4 upper')
    print('PASS restore/import: bad staged digest, length, base, expansion cap and non-Chrix upper rejected', flush=True)

    rows = [('snapshot.json', header), ('overlay.ext4', page)]
    refuse('import', zipped('extra', rows + [('extra.txt', b'fixture')]), 'rejected', reason='unexpected archive entries')
    refuse('import', zipped('wrong-entry', [rows[0], ('other.ext4', page)]), 'rejected', reason='no disk')
    refuse('import', zipped('large-manifest', [('snapshot.json', header.ljust(16385)), rows[1]]), 'rejected', reason='manifest size')
    comments = [zipfile.ZipInfo(name) for name, _ in rows]
    for entry in comments:
        entry.comment = b'd' * 32768
    refuse('import', zipped('wide-directory', list(zip(comments, (header, page)))), 'rejected', reason='ZIP directory size limit')
    truncated = f.tmp / 'truncated.zip'
    truncated.write_bytes(original_archive[:-1])
    refuse('import', truncated, 'rejected', reason='ZIP directory footer')
    refuse('import', archive, 'rejected', reason='archive size limit', env={'CHRIX_IMPORT_MAX_ARCHIVE_BYTES': str(len(original_archive)-1)})
    unsupported = f.tmp / 'unsupported-codec.zip'
    with zipfile.ZipFile(unsupported, 'x') as z:
        z.writestr('snapshot.json', header)
        z.writestr('overlay.ext4', page, compress_type=zipfile.ZIP_BZIP2)
    msg = refuse('import', unsupported, 'rejected', reason='', env={'CHRIX_COLD_SPACE_BUDGET_BYTES': '0'})
    assert b'insufficient cold-disk space' not in msg  # codec rejected before disk admission
    need = (16 << 20) + len(page)
    low = {'CHRIX_COLD_SPACE_BUDGET_BYTES': str(need-1)}
    refuse('import', archive, 'rejected', reason='insufficient cold-disk space', env=low)
    refuse('restore', 'original', 'base', 'rejected', reason='insufficient cold-disk space', env=low)
    f.cli('import', archive, 'exact-budget', env={'CHRIX_COLD_SPACE_BUDGET_BYTES': str(need),
                                                'CHRIX_IMPORT_MAX_ARCHIVE_BYTES': str(len(original_archive))})
    assert (f.home / 'exact-budget/overlay.ext4').read_bytes() == page
    # Emit ordinary ZIP64 records on a tiny file instead of creating gigabytes on the host.
    with patch.object(zipfile, 'ZIP64_LIMIT', 256):
        zip64 = zipped('small-zip64', [(zipfile.ZipInfo(k), v) for k, v in rows])
    assert b'PK\x06\x06' in zip64.read_bytes()
    f.cli('import', zip64, 'zip64')
    assert (f.home / 'zip64/overlay.ext4').read_bytes() == page
    print('PASS ZIP envelope, directory, entry and space limits; exact budget and small valid ZIP64 accepted', flush=True)

    refuse('restore', 'original', 'base', 'original', reason='destination already exists')
    refuse('import', archive, 'original', reason='destination already exists')
    if not f.delivered:
        subprocess.run(['pwsh', '-NoProfile', '-NonInteractive', '-File', Path(__file__).with_name('staged-write.ps1'),
                        f.exe.with_suffix('.dll'), snap], env=f.env, check=True, timeout=30)
    else:
        print('Source-only publisher fault-injection: not run against a single-file executable; run default --case limits separately.', flush=True)
    assert not list(f.home.glob('.creating-*')) and not (f.home / 'probe').exists()
    assert (orig / 'overlay.ext4').read_bytes() == (snap / 'overlay.ext4').read_bytes() == page
    assert (orig / 'environment.json').read_bytes() == meta and (snap / 'snapshot.json').read_bytes() == header
    assert archive.read_bytes() == original_archive
    print('PASS both same-name operations refused; original, checkpoint and input archive byte-identical', flush=True)
