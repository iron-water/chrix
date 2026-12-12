"""Offline checks for the Chrix planning workspace (Python 3.12+, no packages)."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]
LOCK = json.loads((ROOT / 'docs/evidence/baseline.json').read_text(encoding='utf-8'))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path, expected):
    with path.open('rb') as f:
        actual = hashlib.file_digest(f, 'sha256').hexdigest()
    require(actual == expected, f'{path.name}: SHA-256 mismatch ({actual})')


def docs():
    archive = ROOT / LOCK['input']['file']
    digest(archive, LOCK['input']['sha256'])
    pages = sorted({ROOT/'README.md', ROOT/'AGENTS.md', *(ROOT/'docs').rglob('*.md')} - {archive})
    checks = 0
    for page in pages:
        text = re.sub(r'^```.*?^```[^\n]*', '', page.read_text(encoding='utf-8'), flags=re.M | re.S)
        for ref in re.findall(r'\[[^\]\n]*\]\(([^)\s]+)\)', text):
            url = urlsplit(ref)
            if url.scheme or url.netloc or not url.path:
                continue
            target = (page.parent / unquote(url.path)).resolve()
            require(target.is_relative_to(ROOT) and target.exists(), f'{page.relative_to(ROOT)}: missing/invalid {ref}')
            checks += 1
    modules = re.findall(r'^\| M(\d+) \|', (ROOT/'docs/modules.md').read_text(encoding='utf-8'), re.M)
    require(Counter(map(int, modules)) == Counter(range(31)), 'module table must contain M0..M30 exactly once')
    stages = re.findall(r'^### G(\d+) ', (ROOT/'docs/roadmap.md').read_text(encoding='utf-8'), re.M)
    require(stages == list('012345'), 'roadmap must cover G0..G5 in order')
    print(f'PASS docs: {len(pages)} active pages, {checks} local links, original SHA-256, 31 modules, 6 gates')


def source():
    pin = LOCK['upstream']
    repo = ROOT / pin['checkout']
    def git(*args):
        return subprocess.check_output(['git', '-C', repo, *args], text=True, encoding='utf-8').strip()
    require(git('rev-parse', 'HEAD') == pin['commit'], 'reference checkout is not at the pinned commit')
    files = ['include/kw_emu.h', 'kernel/build.sh']
    git('diff', '--quiet', 'HEAD', '--', *files)
    header = git('show', 'HEAD:' + files[0])
    build = git('show', 'HEAD:' + files[1])
    require(re.search(rf"^#define KW_ABI_VERSION {pin['kwAbi']}$", header, re.M), 'ABI differs')
    require(re.search(rf"^LINUX_BASE={pin['linuxBase']}$", build, re.M), 'Linux base differs')
    print(f"PASS source: {pin['commit']} / kwemu ABI {pin['kwAbi']} / Linux {pin['linuxBase']}")


def g01(artifacts):
    """Check the two local binaries and the archived Linux run; do not boot a guest."""
    evidence = ROOT/'docs/evidence/g01'
    sums = (evidence/'SHA256SUMS').read_text(encoding='ascii').splitlines()
    expected = {'unkernel.wasm', 'base-test.cpio'}
    for line in sums:
        match = re.fullmatch(r'([a-f0-9]{64})  (\S+)', line)
        require(match and match[2] in expected, f'unexpected G0.1 manifest entry: {line!r}')
        expected.remove(match[2])
        digest(artifacts/match[2], match[1])
    require(not expected, 'incomplete G0.1 artifact manifest')
    env = (evidence/'environment.txt').read_text(encoding='utf-8').splitlines()
    pin = LOCK['upstream']
    for field in [f"unkernel={pin['commit']}", f"linux_base={pin['linuxBase']}", f"kwemu_abi={pin['kwAbi']}", 'KW_SMP=0']:
        require(field in env, f'G0.1 environment mismatch: {field}')
    config = (evidence/'kernel.config').read_text(encoding='utf-8').splitlines()
    require('CONFIG_WASM=y' in config and '# CONFIG_SMP is not set' in config, 'G0.1 requires the wasm UP config')
    steps = ['preflight', 'toolchain', 'kernel', 'datadisk', 'base', 'kwtest', 'abitest']
    require((evidence/'exits.tsv').read_text().splitlines() == [f'{step}\t0' for step in steps], 'failed/incomplete G0.1 run')
    for test in ('kwtest', 'abitest'):
        text = (evidence/f'{test}.log').read_text(encoding='utf-8')
        require(re.search(rf'(?m)^{test}: 0 failure\(s\)$', text), f'no passing {test} summary')
        require(f'Run /usr/bin/{test} as init process' in text and '[host] kernel exited: halt (code 0)' in text,
                f'missing PID 1 boot or clean shutdown: {test}')
    print('PASS G0.1 archive: both artifact digests, pinned source and UP run, kwtest/abitest logs and exit codes')


def smoke(package, ubuntu):
    release = LOCK['release']
    digest(package, release['sha256'])
    if ubuntu:
        digest(ubuntu, LOCK['ubuntu']['sha256'])
    # Extract only regular dist files from the pinned release, never into the checkout.
    with tempfile.TemporaryDirectory(prefix='chrix-smoke-') as work:
        with tarfile.open(package, 'r:gz') as tgz:
            members = [m for m in tgz if m.isfile() and m.name.startswith('package/dist/')]
            tgz.extractall(work, members=members, filter='data')
        dist = Path(work) / 'package/dist'
        digest(dist/'unkernel.wasm', release['bundleSha256'])
        argv = ['node', ROOT/'tools/upstream-smoke.mjs', dist/'node.mjs']
        if ubuntu:
            argv.append(ubuntu.resolve())
        subprocess.run(argv, cwd=work, check=True, timeout=240)
    print(f"PASS upstream release: {release['tag']} (not the native Chrix kernel)")


_CODE_NOISE = re.compile(
    r'"""[\s\S]*?"""|@"(?:""|[^"])*"|//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'',
)
_SKIP_PARTS = {'bin', 'obj', 'generated', '.work', 'unkernel', 'node_modules'}


def _iter_code(base_dirs, exts):
    for rel in base_dirs:
        base = ROOT / rel
        if not base.exists():
            continue
        for path in sorted(base.rglob('*')):
            if path.is_file() and path.suffix.lower() in exts and not (_SKIP_PARTS & set(path.parts)):
                yield path


def fast(build=False):
    """Run sub-second static boundary checks, and optionally build the two main Release projects."""
    csprojs = list(_iter_code(('product', 'native', 'tools'), {'.csproj'}))
    for proj in csprojs:
        text = proj.read_text(encoding='utf-8')
        require('<AllowUnsafeBlocks>true</AllowUnsafeBlocks>' not in text,
                f'{proj.relative_to(ROOT)}: AllowUnsafeBlocks=true is forbidden')
    for rel in ('product/Chrix.csproj', 'native/g3/managed/Chrix.Worker.csproj', 'native/g2/managed/Chrix.G2.csproj'):
        text = (ROOT / rel).read_text(encoding='utf-8')
        require('<AllowUnsafeBlocks>false</AllowUnsafeBlocks>' in text,
                f'{rel}: must explicitly keep AllowUnsafeBlocks=false')

    cs_files = list(_iter_code(('product', 'native'), {'.cs'}))
    for path in cs_files:
        stripped = _CODE_NOISE.sub(' ', path.read_text(encoding='utf-8'))
        for pat in (r'\bunsafe\b', r'\bSuppressUnmanagedCodeSecurity\b'):
            require(not re.search(pat, stripped),
                    f'{path.relative_to(ROOT)}: forbidden managed boundary pattern {pat}')

    native_files = list(_iter_code(('native', 'tools/aot'), {'.c', '.cpp', '.h', '.hpp'}))
    for path in native_files:
        stripped = _CODE_NOISE.sub(' ', path.read_text(encoding='utf-8'))
        for pat in (
            r'\b(?:DYN_)?PAGE_EXECUTE_READWRITE\b',
            r'\b(?:VirtualProtect(?:Ex)?|VirtualAlloc(?:Ex)?|g_dyn_vprotect)\s*\([^;)]*\b0x0*40\b',
        ):
            require(not re.search(pat, stripped),
                    f'{path.relative_to(ROOT)}: forbidden RWX allocation pattern {pat}')

    if build:
        for rel in ('product/Chrix.csproj', 'native/g3/managed/Chrix.Worker.csproj'):
            subprocess.run(['dotnet', 'build', str(ROOT / rel), '-c', 'Release', '--nologo'],
                           cwd=ROOT, check=True)
    mode = ' + 2 main Release builds' if build else ''
    print(f'PASS fast: {len(csprojs)} csprojs, {len(cs_files)} C# files, {len(native_files)} C/C++ files clean{mode}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    jobs = parser.add_subparsers(dest='job', required=True)
    jobs.add_parser('docs', help='check local Markdown file links, archive digest, module/gate coverage')
    f = jobs.add_parser('fast', help='sub-second static redline scan (plus optional --build of 2 main Release projects)')
    f.add_argument('--build', action='store_true', help='also build Chrix.csproj and Chrix.Worker.csproj in Release')
    jobs.add_parser('source', help='check the pinned source checkout and ABI/build inputs')
    g = jobs.add_parser('g01', help='verify G0.1 artifacts and archived results offline, without rebuilding or booting')
    g.add_argument('artifacts', nargs='?', type=Path, default=ROOT/'.work/g01/artifacts', help='directory containing unkernel.wasm and base-test.cpio')
    s = jobs.add_parser('smoke', help='run the pinned release locally; does not download anything')
    s.add_argument('package', type=Path, help='unkernel.tgz release asset')
    s.add_argument('--ubuntu', type=Path, help='also run the pinned arm64 Ubuntu Base userland in a guest chroot')
    args = parser.parse_args()
    if args.job == 'docs':
        docs()
    elif args.job == 'fast':
        fast(build=args.build)
    elif args.job == 'source':
        source()
    elif args.job == 'g01':
        g01(args.artifacts)
    else:
        smoke(args.package, args.ubuntu)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as err:
        sys.exit(f'FAIL: {err}')
