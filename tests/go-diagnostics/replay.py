"""Replay a recorded diagnostic WITHOUT booting a guest. A timeout remains non-passing."""
import argparse
import json
from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parents[2]
runner = runpy.run_path(str(ROOT / 'tools/chrix-long-workload.py'))


def replay(d):
    r = json.loads((d/'result.json').read_bytes())
    if (r['fixtureSha256'] != runner['digest'](ROOT/'tests/workloads/smoke.sh') or
        r['bootLogSha256'] != runner['digest'](d/'boot.raw')):
        raise ValueError('fixture or boot-log digest mismatch')
    if 'goTraceSha256' in r and r['goTraceSha256'] != runner['digest'](d/'go-trace.tgz'):
        raise ValueError('Go trace digest mismatch')
    devices, device_ok = runner['device_result']((d/'boot.raw').read_bytes(), r['mode'])
    g = runner['read_trace'](d/'go-trace.tgz')
    clean = r['shutdownExit'] == r['startExit'] == devices.get('rc') == 0
    passed = (clean and device_ok and r['workloadExit'] == 0 and 'PASS go result=42' in r['output'].splitlines() and
              bool(runner['go_witness'](g, r['output'], r['standardLibrarySeed'])))
    if passed != r['passed']:
        raise ValueError('recorded verdict disagrees with guest/boot evidence')
    return {'trial': d.name, 'mode': r['mode'], 'standardLibrarySeed': r['standardLibrarySeed'],
            'budgetSeconds': r['budgetSeconds'], 'workloadExit': r['workloadExit'], 'unit': r['unit'],
            'passed': passed, 'normalShutdown': clean,
            'blockRejects': [b['Rejects'] for b in devices.get('devices', []) if b['Id'] == 2], **g}


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('trial', type=Path)
    result = replay(ap.parse_args().trial)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['passed'] else 1)
