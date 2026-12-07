# SPDX-License-Identifier: GPL-2.0-or-later
"""Cross-compile a trusted freestanding input twice on Linux. Never boot a guest here."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()


def build(out, zig):
    version = subprocess.check_output([zig, 'version'], text=True).strip()
    if version != '0.16.0': raise ValueError('use the pinned Zig 0.16.0 compiler')
    out.mkdir(parents=True, exist_ok=False)
    append = runpy.run_path(str(ROOT/'tools/chrix-initramfs.py'))['append']
    manifest = {'zig': version, 'sources': {n: sha(HERE/n) for n in ('probe.c','init.c','entry.S','sys.h','build.py')}, 'targets': {}}
    for arch, target, machine in [('amd64','x86_64',62),('arm64','aarch64',183)]:
        d=out/arch;d.mkdir()
        for name in ('init','probe'):
            argv=[zig,'cc','-target',target+'-linux-musl',*(['-mcpu=generic'] if machine==183 else []),'-fno-stack-protector','-ffreestanding',
                  '-fno-builtin','-fno-pie','-static','-nostdlib','-s','-O2','-fno-vectorize','-fno-slp-vectorize',
                  '-fno-unroll-loops','-Wl,--build-id=none','-Wall','-Wextra','-Werror',HERE/'entry.S',HERE/(name+'.c'),'-o',d/name]
            subprocess.run(argv,check=True)
            raw=(d/name).read_bytes()
            if raw[:6]!=b'\x7fELF\x02\x01' or int.from_bytes(raw[18:20],'little')!=machine:raise ValueError('wrong ELF')
            desc=subprocess.check_output(['readelf','-Wl',d/name],text=True)
            if 'INTERP' in desc or 'DYNAMIC' in desc:raise ValueError('expected static ELF')
        (d/'initrd.cpio').write_bytes(append(b'',[('dev',0o40755,b''),*( (n,0o100755,(d/n).read_bytes()) for n in ('init','probe'))]))
        manifest['targets'][arch]={n:sha(d/n) for n in ('init','probe','initrd.cpio')}
    path=out/'inputs.json';path.write_text(json.dumps(manifest,indent=2)+'\n',encoding='utf8');print('Input manifest SHA-256:',sha(path))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,required=True);p.add_argument('--zig',default='zig');a=p.parse_args();build(a.out,a.zig)
