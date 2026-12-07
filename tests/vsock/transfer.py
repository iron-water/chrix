"""Offline Windows/Ubuntu binary put/get gate. Assets must be a trusted ARM64 devkit with python3."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]


def need(ok, why):
    if not ok:
        raise RuntimeError(why)


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def run(bundle, assets):
    name = 'vsock-' + uuid.uuid4().hex[:12]
    out = ROOT/'.work/vsock'/name
    out.mkdir(parents=True)
    print('Evidence:', out, flush=True)
    manifest = json.loads(assets.read_bytes())
    need(shutil.disk_usage(out).free > (assets.parent/manifest['Blank']).stat().st_size + 512*1024**2,
         'insufficient space for private worker and fresh disk')
    runtime = out/'runtime'
    feed = out/'offline-feed'; feed.mkdir()  # use locally installed SDK/runtime packs only
    version = json.loads((bundle/'notices/components.json').read_bytes())['dotnetRuntime']
    subprocess.run(['dotnet', 'publish', ROOT/'native/g3/managed/Chrix.Worker.csproj', '-c', 'Release', '-r', 'win-x64',
                    '--self-contained', 'true', f'-p:RuntimeFrameworkVersion={version}', '-p:PublishSingleFile=true',
                    '-p:DebugType=None', f'-p:RestoreSources={feed}', '--artifacts-path', out/'obj', '-o', runtime], check=True)
    for file in ('chrix-kernel.dll', 'chrix-device-shim.dll', 'self-contained-v1'):
        shutil.copyfile(bundle/'worker'/file, runtime/file)
    env = {**os.environ, 'CHRIX_HOME': str(out/'home'), 'CHRIX_ASSETS': str(assets), 'CHRIX_RUNTIME': str(runtime)}
    exe = bundle/'chrix.exe'

    def cli(verb, *args):
        return subprocess.run([exe, verb, name, *args], env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)

    def expect(code, verb, *args):
        r = cli(verb, *args)
        need(r.returncode == code, f'{verb}: expected {code}, got {r.returncode}: {(r.stderr+r.stdout)[-400:]!r}')
        return r.stdout

    report = dict(instance=name, mode='interp', workerSha256=sha(runtime/'Chrix.Worker.exe'),
                  rootSha256=manifest['RootSha'], initrdSha256=manifest['InitrdSha'], transfers=[], passed=False)
    log = out/'boot.raw'
    try:
        expect(0, 'create', 'restricted', '--offline')
        with log.open('xb') as f:
            worker = subprocess.Popen([exe, 'start', name, 'interp'], env=env, stdin=subprocess.DEVNULL,
                                      stdout=f, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
            try:
                end = time.monotonic()+330
                while time.monotonic()<end and worker.poll() is None:
                    ready = cli('exec', 'printf READY', '--timeout', '5')
                    if ready.returncode==0 and ready.stdout==b'READY':
                        break
                    time.sleep(1)
                else:
                    raise RuntimeError('test guest did not become ready')
                # With this fixed-width path these three files straddle one 3776-byte RX chain,
                # including the 44-byte transport header, 4-byte prefix and PUT metadata.
                one = 3776-44-4-12-len('/run/vs-00000.bin')
                for size in (one-1, one, one+1, 4095, 4096, 4097, 5715, 65535, 65536):
                    src, dst = out/f'in-{size}.bin', out/f'out-{size}.bin'
                    src.write_bytes(random.Random(0x5150+size).randbytes(size))
                    guest = f'/run/vs-{size:05}.bin'
                    expect(0, 'put', src, guest)
                    if size==5715:
                        # EEXIST must not replace the file or consume the next control request.
                        different=out/'different.bin'; different.write_bytes(b'not the fixture')
                        expect(17, 'put', different, guest);report['duplicatePutExit']=17
                    expect(0, 'get', guest, dst)
                    digest = sha(src)
                    need(dst.read_bytes()==src.read_bytes(), f'{size}: byte mismatch')
                    need(expect(0,'exec',f'sha256sum {guest}').split()[0].decode()==digest, f'{size}: guest hash')
                    report['transfers'].append(dict(bytes=size,sha256=digest))
                    print(f'PASS put/get/guest SHA-256: {size} bytes', flush=True)
                expect(2,'get','/run/no-such-vsock-file',out/'missing.bin')
                too_big=out/'too-big.bin';too_big.write_bytes(bytes(65537));expect(1,'put',too_big,'/run/vs-too-big')
                expect(0,'exec','test ! -e /run/vs-too-big && head -c 65537 /dev/zero >/run/vs-too-big')
                expect(27,'get','/run/vs-too-big',out/'refused.bin')
                need(not (out/'missing.bin').exists() and not (out/'refused.bin').exists(),'failed get created output')
                report.update(missingGetExit=2, oversizedPutExit=1, oversizedGetExit=27)
                expect(0,'put',Path(__file__).with_name('disconnect.py'),'/run/vsock-disconnect.py')
                need(expect(0,'exec','python3 /run/vsock-disconnect.py').strip()==b'independent stream OK','disconnect')
                need(expect(7,'exec','printf ALIVE; exit 7')==b'ALIVE','exec data/exit after disconnect')
                report.update(survivingStream=True, execAfterDisconnect=7)
            finally:
                # There is no terminate/kill fallback; a failed product stop is a failed trial.
                need(worker.poll() is None,'worker exited before stop')
                report['stopExit']=cli('stop').returncode
                need(report['stopExit']==0,'ordinary stop failed')
                report['workerExit']=worker.wait(20)
                need(report['workerExit']==0,'nonzero worker exit')
        raw=log.read_bytes()
        broker=re.search(rb'^\[broker\] appContainer=true capabilities=0 jobLimit=1 .* exit=(\d+)\s*$',raw,re.M)
        need(broker is not None and broker[1]==b'0','missing successful broker exit')
        devices=json.loads(re.search(rb'^\[devices\] (.*)$',raw,re.M)[1]); vs,=[v for v in devices['devices'] if v['Id']==19]
        need(devices['rc']==0 and vs['Completions']>0 and vs['Rejects']==0,'vsock device error')
        report.update(vsock=vs, brokerExit=0, passed=True)
    except Exception as e:
        report['error']=str(e)
        raise
    finally:
        if log.is_file():report['bootLogSha256']=sha(log)
        (out/'result.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print('PASS binary transfers, control recovery, ordinary stop and broker exit 0')


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bundle',type=Path,required=True)
    ap.add_argument('--assets',type=Path,required=True)
    a=ap.parse_args();run(a.bundle.resolve(),a.assets.resolve())
