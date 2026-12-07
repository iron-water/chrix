"""Build, never execute, the Chrix guest fixtures. Linux builder; local signed inputs only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[2]
HERE = ROOT/'tests/x64'
IMAGE = 'ubuntu-26.04-minimal-cloudimg-amd64-root.tar.xz'
PIN = '79af8c272dada800338396bfda6d3a4d8217dcd970735859c0507146aa8486f6'
LD = 'ld-linux-x86-64.so.2'
LD_SHA = 'c0b20d6e1ced12abfe0b1ef2b5b68017950beaaea3df69eb6949d73e0ecf7b40'


def sha(p):
    with p.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def build(out, cache):
    if os.uname().machine != 'x86_64' or not out.is_relative_to(ROOT/'.work'):
        raise ValueError('requires native x86_64 Linux builder and a new worktree .work/ output directory')
    out.mkdir(parents=True, exist_ok=False)
    signed = cache/'work/g1/dist-input'
    with (out/'signature.log').open('wb') as log:
        subprocess.run(['gpgv', '--keyring', '/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg', '--status-fd', '1',
                        signed/'SHA256SUMS.gpg', signed/'SHA256SUMS'], stdout=log, stderr=subprocess.STDOUT, check=True)
    image = cache/'work/g5/ubuntu-input'/IMAGE
    if f'{PIN} *{IMAGE}' not in (signed/'SHA256SUMS').read_text().splitlines() or sha(image) != PIN:
        raise ValueError('root image does not match signed, pinned release')
    files = {f'usr/lib/x86_64-linux-gnu/{name}': out/name for name in (LD, 'libc.so.6')}
    with tarfile.open(image, 'r|xz') as archive:
        for member in archive:
            name = member.name.removeprefix('./')
            if name in files and member.isfile():
                files.pop(name).write_bytes(archive.extractfile(member).read())
                if not files:
                    break
    if files or sha(out/LD) != LD_SHA:
        raise ValueError('missing matching libc or wrong interpreter')

    def cc(*args):
        subprocess.run(['cc', '-nostdlib', '-Wl,--build-id=none', *args], check=True)
    for name, define in [('context', 'CONTEXT'), ('signal', 'SIGNAL_FRAME'), ('alignment', 'ALIGN_SIGNAL')]:
        cc('-static', '-D'+define, HERE/'xmm-guest.S', '-o', out/name)
    cc('-static', '-DSUPERVISOR', HERE/'dynamic-guest.S', '-o', out/'supervisor')
    cc('-c', HERE/'dynamic-guest.S', '-o', out/'child.o')
    subprocess.run(['ld', '-m', 'elf_x86_64', '--build-id=none', '--dynamic-linker', '/lib64/'+LD,
                    '-rpath', '/lib/x86_64-linux-gnu', '-rpath-link', out, '-o', out/'dynamic-hello',
                    out/'child.o', out/'libc.so.6'], check=True)
    elf = subprocess.check_output(['readelf', '-Wld', out/'dynamic-hello'], text=True, env={**os.environ, 'LC_ALL':'C'})
    if ('Requesting program interpreter: /lib64/'+LD+']' not in elf or
            re.findall(r'Shared library: \[(.*?)\]', elf) != ['libc.so.6']):
        raise ValueError('dynamic child must request the original loader and libc')
    (out/'dynamic-elf.txt').write_text(elf)
    append = runpy.run_path(str(ROOT/'tools/chrix-initramfs.py'))['append']
    def file(name, source):
        return (name, 0o100755, (out/source).read_bytes())
    def directory(name):
        return (name, 0o40755, b'')
    for name in ('context', 'signal', 'alignment'):
        (out/(name+'.cpio')).write_bytes(append(b'', [directory('dev'), file('init',name)]))
    (out/'dynamic.cpio').write_bytes(append(b'', [directory(n) for n in ('dev','lib64','lib','lib/x86_64-linux-gnu')] +
        [file('init','supervisor'), file('dynamic-hello','dynamic-hello'), file('lib64/'+LD,LD),
         file('lib/x86_64-linux-gnu/libc.so.6','libc.so.6')]))
    names = ('context.cpio','signal.cpio','alignment.cpio','dynamic.cpio','context','signal','alignment','supervisor','dynamic-hello',LD,'libc.so.6')
    manifest = {'release':'20261124', 'rootTarSha256':PIN, 'sha256':{n:sha(out/n) for n in names}}
    (out/'fixtures.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print('Built signed-input fixtures (not executed):', out)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('out', type=Path)
    p.add_argument('--cache', type=Path, default=Path(os.environ.get('G01_WORK',Path.home()/'.local/share/chrix/g0.1-a406e9d')))
    args=p.parse_args();build(args.out.resolve(),args.cache)
