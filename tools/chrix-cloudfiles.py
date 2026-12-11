# SPDX-License-Identifier: GPL-2.0-or-later
"""Build the optional Cloud Files bridge DLL used by `chrix mount NAME`.

The bridge is *optional*: `chrix` is a plain .NET application and the portable bundle does
not ship a native Cloud Files component. Building it needs MSVC (desktop C++ workload) on the
same machine; this tool locates the toolset with vswhere, compiles native/cloudfiles/cfbridge.cpp
with warnings-as-errors and prints the resulting path + digest so the mount command can be
pointed at it (`CHRIX_CLOUDFILES_BRIDGE` or the default per-user bin directory).

No elevation, no signing, no driver: cldapi.dll / cldflt ship with Windows 10/11 and are used
exclusively under the current user's profile.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'native/cloudfiles/cfbridge.cpp'
DLL_NAME = 'cfbridge.dll'
# /guard:cf and /CETCOMPAT keep the trust boundary identical to the shipped worker components.
COMPILE = ('/nologo /LD /std:c++20 /W4 /WX /O2 /guard:cf /EHsc /permissive- '
           '/D_WIN32_WINNT=0x0A00').split()


def default_out() -> Path:
    base = os.environ.get('LOCALAPPDATA') or str(Path.home() / 'AppData/Local')
    return Path(base) / 'Chrix' / 'bin'


def find_vcvars() -> Path:
    vswhere = Path(os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)')) / 'Microsoft Visual Studio/Installer/vswhere.exe'
    if not vswhere.is_file():
        raise SystemExit('chrix-cloudfiles: vswhere.exe not found; install the Visual Studio C++ build tools')
    out = subprocess.run([str(vswhere), '-latest', '-products', '*', '-requires',
                          'Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
                          '-find', r'VC\Auxiliary\Build\vcvars64.bat'],
                         capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL)
    line = out.stdout.strip().splitlines()
    if out.returncode != 0 or not line:
        raise SystemExit('chrix-cloudfiles: no MSVC x64 toolset found via vswhere')
    return Path(line[0])


def build(out_dir: Path, keep_obj: bool) -> dict:
    if not SOURCE.is_file():
        raise SystemExit(f'chrix-cloudfiles: missing {SOURCE}')
    vcvars = find_vcvars()
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / DLL_NAME
    partial = out_dir / (DLL_NAME + '.partial')
    obj = out_dir / 'cfbridge.obj'
    cmd = (f'call "{vcvars}" >nul && cl {subprocess.list2cmdline(COMPILE)} '
           f'/Fo:"{obj}" "{SOURCE}" /link /DLL cldapi.lib /OUT:"{partial}"')
    # shell=True keeps cmd.exe's own quoting for the space-containing toolset path.
    r = subprocess.run(cmd, capture_output=True, text=True, errors='replace', shell=True,
                       stdin=subprocess.DEVNULL, cwd=str(ROOT))
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit(f'chrix-cloudfiles: build failed ({r.returncode})')
    if 'warning' in (r.stdout + r.stderr).lower():
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit('chrix-cloudfiles: warnings are errors for this component')
    partial.replace(target)
    if not keep_obj:
        obj.unlink(missing_ok=True)
    with target.open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    return {'path': str(target), 'bytes': target.stat().st_size, 'sha256': digest,
            'toolset': str(vcvars), 'source': str(SOURCE.relative_to(ROOT)).replace('\\', '/')}


def resolve(extra: str | None) -> Path:
    for candidate in (extra, os.environ.get('CHRIX_CLOUDFILES_BRIDGE'),
                      str(ROOT / DLL_NAME), str(default_out() / DLL_NAME),
                      str(Path(sys.executable).parent / DLL_NAME)):
        if candidate and Path(candidate).is_file():
            return Path(candidate).resolve()
    raise SystemExit('chrix-cloudfiles: cfbridge.dll not found; run '
                     '`python tools/chrix-cloudfiles.py build` or set CHRIX_CLOUDFILES_BRIDGE')


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest='action', required=True)
    b = sub.add_parser('build', help='compile native/cloudfiles/cfbridge.cpp with MSVC')
    b.add_argument('--out', type=Path, default=None, metavar='DIR', help=f'output directory (default {default_out()})')
    b.add_argument('--keep-obj', action='store_true')
    w = sub.add_parser('where', help='print the bridge DLL that `chrix mount` would load')
    w.add_argument('--path', default=None, metavar='DLL')
    args = ap.parse_args()
    if args.action == 'build':
        print(json.dumps(build((args.out or default_out()).resolve(), args.keep_obj), indent=2))
    else:
        print(json.dumps({'bridge': str(resolve(args.path))}, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
