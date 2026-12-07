"""Run ONE bounded ARM64 devkit smoke in a fresh offline guest. No change to RPC/job limits."""
import argparse
import datetime
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tarfile
import time
import uuid
from pathlib import Path

R = Path(__file__).resolve().parents[1]
B = R / '.work/product'
F = R / 'tests/workloads/smoke.sh'
GO_TAP = R / 'tests/go-diagnostics/go'
UNIT = 'chrix-long.service'


def digest(p):
    with p.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def text(b):
    return b.decode('utf-8', 'replace')


def checked(p):
    if p.returncode:
        raise RuntimeError(f'CLI exit {p.returncode}: {text(p.stdout + p.stderr)[-2048:]}')
    return p.stdout


def device_result(raw, mode):
    rows = re.findall(rb'^\[devices\] (.*)$', raw, re.M)
    if len(rows) != 1:
        return {}, False
    try:
        devices = json.loads(rows[0])
        blocks = [v for v in devices['devices'] if v['Id'] == 2]
        ok = (devices['rc'] == 0 and devices['machine'] == 183 and devices['mode'] == mode and len(blocks) == 2 and
              (mode != 'jit' or devices.get('compiled', 0) > 0) and
              all(v['Rejects'] == 0 and v['Completions'] > 0 for v in blocks) and
              any(v['writes'] > 0 and v['flush'] > 0 for v in blocks) and
              re.search(rb'^\[broker\] appContainer=true capabilities=0 jobLimit=1 .* exit=0\s*$', raw, re.M) is not None)
    except (ValueError, KeyError, TypeError):  # e.g. worker died halfway through the summary
        return {}, False
    return devices, ok


def collect_go(guest, d):
    # put/get and exec have a 64 KiB ceiling. Transfer only our bounded diagnostic files,
    # outside the workload timer; never truncate the front of a compiler trace to its tail.
    size = int(checked(guest('tar -C /run/chrix-go --exclude=./go -czf /run/go-trace.tgz . && wc -c </run/go-trace.tgz')))
    if not 0 < size <= 8 * 1024 * 1024:
        raise RuntimeError(f'unexpected diagnostic size: {size}')
    archive = d / 'go-trace.tgz'
    chunk = 49152
    with archive.open('xb') as f:
        for i in range(0, size, chunk):
            data = checked(guest(f'dd if=/run/go-trace.tgz bs={chunk} skip={i // chunk} count=1 status=none'))
            if len(data) != min(chunk, size-i):
                raise RuntimeError('short diagnostic transfer')
            f.write(data)
    return read_trace(archive)


def read_trace(archive):
    with tarfile.open(archive) as tf:
        files = {m.name.removeprefix('./'): text(tf.extractfile(m).read()) for m in tf if m.isfile()}
    return summarize_go(files)


def summarize_go(files):
    events = files.get('events', '').splitlines()
    summary = {'goEnv': json.loads(files.get('env.json') or '{}'), 'timezone': files.get('timezone', '').strip(),
               'rootOwnerMode': files.get('root-mode', '').strip(), 'events': events,
               'initialCacheEntry': files['initial-cache-entry'].strip() if 'initial-cache-entry' in files else None,
               'stages': {}}
    for stage in ('build', 'test'):
        if f'{stage}.x' not in files:
            continue
        commands = files[f'{stage}.x']
        # -x prints both the tool invocations and the importcfg consumed by them. A cache
        # pathname alone needn't be a seed hit: an archive can be built in this very trial.
        cmd = r'^(?:[A-Za-z_]\w*=\S+ )*\S*/'  # e.g. GOROOT='...' /.../link
        compiled = dict(re.findall(cmd + r'compile -o (\S+)[^\n]*? -p (\S+)', commands, re.M))
        # cmd/go/internal/work/buildid.go prints this internal cp AFTER a successful cache.Put.
        archived = re.findall(r'^cp (\S+) /[^\n]+/[0-9a-f]{64}-d # internal$', commands, re.M)
        imports = re.findall(r'^packagefile ([^=\n]+)=/[^\n]+/[0-9a-f]{64}-d$', commands, re.M)
        trace = files.get(f'{stage}.trace', '')
        # cmd/go streams B/E events. A timeout can leave the JSON array unclosed.
        opened, durations, ended = {}, [], []
        for line in trace.splitlines():
            try:
                e = json.loads(line.lstrip(','))
            except json.JSONDecodeError:
                continue
            if not isinstance(e, dict) or e.get('ph') not in ('B', 'E'):
                continue
            key = (e['tid'], e['name'])
            if e['ph'] == 'B':
                opened[key] = e['ts']
            elif e['ph'] == 'E' and key in opened:
                durations.append((round((e['ts'] - opened.pop(key)) / 1e6, 3), key[1]))
                ended.append(key[1])
        summary['stages'][stage] = {'compiledPackages': list(compiled.values()),
            'archivedPackages': [compiled[obj] for obj in archived if obj in compiled], 'cacheImportPackages': sorted(set(imports)),
            'linkInvocations': len(re.findall(cmd + 'link ', commands, re.M)),
            'compiledProjectSource': bool(re.search(cmd + r'compile [^\n]*[/ ]main\.go(?:\s|$)', commands, re.M)),
            'compiledProjectTest': bool(re.search(cmd + r'compile [^\n]*[/ ]main_test\.go(?:\s|$)', commands, re.M)),
            'ranTestBinary': bool(re.search(cmd + r'smoke\.test(?:\s|$)', commands, re.M)),
            'vetInvocations': len(re.findall(cmd + 'vet ', commands, re.M)),
            'openSpans': [name for _, name in opened], 'lastCompletedSpans': ended[-5:],
            'longestCompletedSeconds': sorted(durations, reverse=True)[:5]}
    return summary


def go_witness(diag, output, seeded):
    statuses = [s.split(' ', 1)[-1] for s in diag.get('events', [])]
    stages = diag.get('stages', {})
    build, test = stages.get('build', {}), stages.get('test', {})
    env = diag.get('goEnv', {})
    return (statuses == [f'{s} {e}' for s in ('version', 'build', 'test') for e in ('start', 'exit=0')] and
            env.get('GOOS') == 'linux' and env.get('GOARCH') == 'arm64' and diag.get('initialCacheEntry') is not None and
            bool(diag['initialCacheEntry']) == seeded and build.get('compiledProjectSource') and
            build['linkInvocations'] > 0 and test.get('compiledProjectTest') and test['linkInvocations'] > 0 and
            test['ranTestBinary'] and '+ ./smoke' in output.splitlines() and '+ test 42 = 42' in output.splitlines())


def main(args):
    token = uuid.uuid4().hex[:12]
    name, instance = args.language, 'trial-' + token
    d = B / f'long-{name}-{token}'
    d.mkdir(parents=True)
    bundle, assets = args.bundle.resolve(), args.assets.resolve()
    a = json.loads(assets.read_bytes())
    blank = (assets.parent / a['Blank']).resolve()
    free = shutil.disk_usage(d).free
    if free < blank.stat().st_size + sum(p.stat().st_size for p in (bundle/'worker').iterdir() if p.is_file()) + 64 * 1024**2:
        raise OSError('not enough free space for a new disk and staged worker')
    if args.rebind_initrd:
        current = json.loads((bundle/'assets/manifest.json').read_bytes())
        initrd = (bundle/'assets'/current['Initrd']).resolve()
        if digest(initrd) != current['InitrdSha']:
            raise ValueError('bundle initrd digest mismatch')
        a.update(Initrd=str(initrd), InitrdSha=current['InitrdSha'],
                 Root=str((assets.parent / a['Root']).resolve()), Blank=str(blank))
        assets = d / 'effective-assets.json'
        assets.write_text(json.dumps(a))
    env = {**os.environ, 'CHRIX_HOME': str(d/'envs'), 'CHRIX_RUNTIME': str(bundle/'worker'), 'CHRIX_ASSETS': str(assets)}
    exe = bundle/'chrix.exe'
    print(f'RUN {d} ({free / 1024**3:.1f} GiB free)', flush=True)

    def cli(*argv, t=140):
        return subprocess.run([exe, *argv], env=env, stdin=subprocess.DEVNULL, capture_output=True,
                              creationflags=subprocess.CREATE_NO_WINDOW, timeout=t)

    def guest(command, seconds=120, t=140):
        return cli('exec', instance, command, '--timeout', str(seconds), t=t)

    j = {'time': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'language': name,
         'budgetSeconds': args.seconds, 'mode': args.mode, 'instance': instance, 'freeBytesBefore': free,
         'sourceManifest': str(args.assets.resolve()), 'reboundInitrd': args.rebind_initrd,
         'rootSha256': a['RootSha'], 'blankSha256': a['BlankSha'], 'initrdSha256': a['InitrdSha'],
         'standardLibrarySeed': args.go_std_seed, 'fixtureSha256': digest(F),
         'workerSha256': digest(bundle/'worker/Chrix.Worker.exe'), 'workloadExit': None,
         'exit': None, 'passed': False, 'shutdownExit': None, 'startExit': None, 'output': ''}
    ready = False
    try:
        checked(cli('create', instance, 'restricted'))
        with (d/'boot.raw').open('wb') as log:
            p = subprocess.Popen([exe, 'start', instance, args.mode], env=env, stdin=subprocess.DEVNULL,
                                 stdout=log, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
            try:
                limit = time.monotonic()+400
                while time.monotonic() < limit and p.poll() is None:
                    r = guest('printf READY', 5, t=20)
                    if r.returncode == 0 and r.stdout == b'READY':
                        ready = True
                        break
                    time.sleep(1)
                if not ready:
                    raise RuntimeError('guest did not become ready')
                checked(cli('put', instance, F, '/run/chrix-long.sh'))
                shell = 'export GOMAXPROCS=1 GOFLAGS=-p=1 CARGO_BUILD_JOBS=1; '
                if args.go_std_seed:
                    shell += 'export CGO_ENABLED=0 GOCACHE=/root/.cache/go-build; '
                if args.go_diagnostics:
                    checked(guest('mkdir /run/chrix-go'))
                    checked(cli('put', instance, GO_TAP, '/run/chrix-go/go'))
                    checked(guest('chmod 700 /run/chrix-go/go'))
                    j['tapSha256'] = digest(GO_TAP)
                    shell += 'CHRIX_REAL_GO=$(command -v go); export CHRIX_REAL_GO PATH=/run/chrix-go:$PATH; '
                trace = '-x ' if args.go_diagnostics else ''
                shell += f'sh {trace}/run/chrix-long.sh {name} >/run/chrix-long.log 2>&1; rc=$?; echo "$rc" >/run/chrix-long.exit; exit "$rc"'
                checked(guest(f'systemd-run --no-block --unit={UNIT} --property=RuntimeMaxSec={args.seconds}s /bin/sh -c {shlex.quote(shell)}'))
                start = time.monotonic()
                deadline = start + args.seconds + 15
                next_sample = start
                while time.monotonic() < deadline:
                    if p.poll() is not None:
                        raise RuntimeError('guest stopped before workload completion')
                    time.sleep(6)
                    sample = args.go_diagnostics and time.monotonic() >= next_sample
                    poll = 'if test -s /run/chrix-long.exit; then cat /run/chrix-long.exit; '
                    if sample:
                        poll += ('else ps -C go,compile,asm,link,vet,smoke.test -o pid,stat,time,args --cols 240; '
                                 'tail -n 1 /run/chrix-go/events; t=/run/chrix-go/test.trace; '
                                 'test -f "$t" || t=/run/chrix-go/build.trace; if test -f "$t"; then tail -c 512 "$t"; fi; ')
                    r = guest(poll + 'fi', 8, t=22)
                    if r.returncode == 0 and r.stdout.strip().isdigit():
                        j['workloadExit'] = int(r.stdout.strip())
                        break
                    if sample:
                        with (d/'samples.log').open('a', encoding='utf-8') as f:
                            f.write(f'{time.monotonic()-start:.1f}s poll={r.returncode}\n{text(r.stdout + r.stderr)}\n')
                        next_sample = time.monotonic()+24
                j['elapsedToPollSeconds'] = round(time.monotonic()-start, 2)
                # A wrapper status is not a guest program exit. Preserve systemd's result/signal
                # before requesting a stop, and keep a missing smoke exit explicitly null.
                state = guest(f'systemctl show {UNIT} -p LoadState -p ActiveState -p Result -p ExecMainCode -p ExecMainStatus', 8, t=22)
                j['unit'] = dict(line.split('=', 1) for line in text(state.stdout).splitlines() if '=' in line)
                if j['workloadExit'] is None:
                    guest(f'systemctl --no-block stop {UNIT}', 8, t=22)
                j['exit'] = 124 if j['workloadExit'] is None else j['workloadExit']
                j['output'] = text(checked(guest('tail -c 8192 /run/chrix-long.log', 30)))
                if args.go_diagnostics:
                    j['diagnostics'] = collect_go(guest, d)
                    j['goTraceSha256'] = digest(d/'go-trace.tgz')
            finally:
                try:
                    if ready and p.poll() is None:
                        j['shutdownExit'] = cli('stop', instance, t=230).returncode
                        j['startExit'] = p.wait(20)
                finally:
                    if p.poll() is None:
                        p.terminate()
                    j['startExit'] = p.wait(15)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, tarfile.TarError) as e:
        j['error'] = str(e)
    if (d/'boot.raw').is_file():
        j['bootLogSha256'] = digest(d/'boot.raw')
        j['devices'], devices_ok = device_result((d/'boot.raw').read_bytes(), args.mode)
        j['passed'] = ('error' not in j and j['workloadExit'] == j['shutdownExit'] == j['startExit'] == 0 and
                       f'PASS {name} result=42' in j['output'].splitlines())
        if name == 'go':
            j['passed'] = j['passed'] and devices_ok
        if args.go_diagnostics:
            j['passed'] = j['passed'] and bool(go_witness(j.get('diagnostics', {}), j['output'], args.go_std_seed))
    (d/'result.json').write_text(json.dumps(j, indent=2)+'\n', encoding='utf-8')
    print(f'{name}: passed={j["passed"]}, workload exit={j["workloadExit"]}, unit={j.get("unit")}, error={j.get("error")}\nEvidence: {d / "result.json"}', flush=True)
    return 0 if j['passed'] else 1


if __name__ == '__main__':
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument('language', choices=['node', 'go', 'rust', 'java', 'python', 'c-cpp'])
    a.add_argument('--bundle', required=True, type=Path)
    a.add_argument('--assets', type=Path, default=B/'devkit/manifest.json')
    a.add_argument('--rebind-initrd', action='store_true')
    a.add_argument('--go-std-seed', action='store_true')
    a.add_argument('--go-diagnostics', action='store_true', help='trace real go invocations in the unmodified smoke')
    a.add_argument('--seconds', default=600, type=int, choices=range(120, 1801), metavar='120..1800')
    a.add_argument('--mode', default='interp', choices=['interp', 'jit'])
    args = a.parse_args()
    if (args.go_std_seed or args.go_diagnostics) and args.language != 'go':
        a.error('Go options require language=go')
    raise SystemExit(main(args))
