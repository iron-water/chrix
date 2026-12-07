"""Exercise only the committed public checkout and prepared, read-only external inputs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for flag in ('--inputs', '--nuget-packages', '--go-cache'):
        ap.add_argument(flag, type=Path, required=True)
    a = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='chrix-public-') as tmp:
        t = Path(tmp)
        src, out = t / 'source', t / 'new package'
        env = dict(os.environ, CHRIX_HOME=str(t / 'home'), NUGET_PACKAGES=str(a.nuget_packages.resolve()))

        def run(*cmd, cwd=src, success=True):
            result = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True)
            text = (result.stdout + result.stderr).decode('utf-8', errors='replace')
            if (result.returncode == 0) != success:
                raise RuntimeError(f'{cmd} returned {result.returncode}\n{text}')
            return text

        run('git', 'clone', '--quiet', '--no-hardlinks', '--no-checkout', ROOT, src, cwd=t)
        run('git', 'checkout', '--quiet', '--detach', run('git', 'rev-parse', 'HEAD', cwd=ROOT).strip())
        assert not (src / 'docs').exists() and not (src / 'unkernel').exists()
        run('dotnet', 'build', 'product/Chrix.csproj', '-c', 'Release', '--source', a.nuget_packages.resolve(),
            '-p:NuGetAudit=false', '--artifacts-path', t / 'cli-build', '-o', t / 'cli')
        assert 'chrix desktop NAME' in run(t / 'cli/chrix.exe', '--help')
        print('PASS public checkout: CLI build + --help')
        script = src / 'tools/chrix-bundle.py'
        opts = ['--nuget-packages', a.nuget_packages.resolve(), '--go-cache', a.go_cache.resolve()]
        empty = t / 'empty'
        empty.mkdir()
        error = run(sys.executable, script, 'assemble', out, '--inputs', empty, *opts, success=False)
        for missing in ('chrix-job.dll', 'virtio.cpio', 'ubuntu.squashfs', 'blank-overlay.ext4', 'upstream.txt', 'kernel.config'):
            assert missing in error, error
        assert not out.exists() and not list(t.glob('.chrix-bundle-*'))
        print('PASS missing inputs listed; no output package')
        run('pwsh', '-NoProfile', '-File', src / 'tools/chrix-bundle.ps1', '-Out', out, '-InputDir', a.inputs.resolve(),
            '-NugetPackages', a.nuget_packages.resolve(), '-GoCache', a.go_cache.resolve())
        print(run(sys.executable, script, 'verify', out).strip())
        assert (out / 'COPYING').read_bytes() == (src / 'COPYING').read_bytes()
        assert (out / 'notices/upstream.txt').read_bytes() == (a.inputs / 'notices/upstream.txt').read_bytes()
        assert not (out / 'notices/release-gates.txt').exists()
        assert 'chrix desktop NAME' in run(out / 'chrix.exe', '--help')
        inv = out / 'inventory.json'
        original = inv.read_bytes()
        def reject_pair(changes, reason):
            # Only mutate our freshly assembled scratch package. Give verify a matching *file*
            # inventory so only the kernel-to-record relationship can make this negative pass.
            saved = {n: (out / n).read_bytes() for n in changes}
            entries = json.loads(original)
            try:
                for n, data in changes.items():
                    (out / n).write_bytes(data)
                    entries[n] = hashlib.sha256(data).hexdigest()
                inv.write_text(json.dumps(entries), encoding='utf-8')
                bad_out = t / 'rejected'
                for cmd in [('assemble', bad_out, '--inputs', out, *opts), ('verify', out)]:
                    msg = run(sys.executable, '-O', script, *cmd, success=False)
                    assert reason in msg, msg
                assert not bad_out.exists() and not list(t.glob('.chrix-bundle-*'))
            finally:
                for n, data in saved.items():
                    (out / n).write_bytes(data)
                inv.write_bytes(original)

        arm, x64 = 'notices/worker/', 'notices/x64/'
        rec, conf = 'build-inputs.txt', 'kernel.config'
        def data(n): return (out / n).read_bytes()
        reject_pair({arm + rec: data(x64 + rec), x64 + rec: data(arm + rec)}, 'worker: build-inputs.txt digest mismatch: chrix-kernel.dll')
        reject_pair({x64 + rec: data(arm + rec)}, 'x64: build-inputs.txt digest mismatch: chrix-kernel.dll')
        for slot, dest, other in [('worker', arm, x64), ('x64', x64, arm)]:
            reject_pair({dest + conf: data(other + conf)}, slot + ': build-inputs.txt digest mismatch: .config')
        # Moving a complete consistent trio still cannot change the slot's guest ISA.
        reject_pair({arm + rec: data(x64 + rec), arm + conf: data(x64 + conf),
                     'worker/chrix-kernel.dll': data('x64/chrix-kernel.dll')}, 'worker: expected guest machine 183')
        print('PASS assemble + verify: matched kernels accepted; swapped records, both config mismatches and wrong guest slot rejected')
        entries = json.loads(original)
        entries['chrix.exe'] = '0' * 64
        inv.write_text(json.dumps(entries), encoding='utf-8')
        assert 'chrix.exe' in run(sys.executable, '-O', script, 'verify', out, success=False)
        inv.write_bytes(original)
        for required in ('COPYING', 'notices/upstream.txt'):
            (out / required).unlink()
            entries = json.loads(inv.read_bytes())
            del entries[required]
            inv.write_text(json.dumps(entries), encoding='utf-8')
            assert required in run(sys.executable, script, 'verify', out, success=False)
        print('PASS tampered digest rejected with python -O; omitted license/notices rejected')


if __name__ == '__main__':
    main()
