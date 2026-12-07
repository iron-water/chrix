"""Regression: verify real evidence, then corrupt only disposable copies of each vector file."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

root = Path(__file__).resolve().parents[2]
e = Path(sys.argv[1]).resolve()


def verify(directory, expected, label):
    p = subprocess.run([sys.executable, '-O', root/'tools/chrix-x64-steps.py', 'verify', directory, *sys.argv[2:]],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    print(f'{label}: exit={p.returncode} {p.stdout.strip()}')
    if p.returncode != expected:
        sys.exit(f'unexpected verify result for {label}')


verify(e, 0, 'intact')
report = json.loads((e/'report.json').read_text())
with TemporaryDirectory(dir=root/'.work') as tmp:
    copy = Path(tmp)
    for n in ['report.json', *report['logs'], *report['vectors']]:
        shutil.copyfile(e/n, copy/n)
    for n in report['vectors']:
        path = copy/n
        data = path.read_bytes()
        path.unlink()
        verify(copy, 1, n + ' missing')
        path.write_bytes(b''.join(data.splitlines(keepends=True)[:-1]))
        verify(copy, 1, n + ' one row short')
        path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        verify(copy, 1, n + ' one byte changed')
        path.write_bytes(data)
