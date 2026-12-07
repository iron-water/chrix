# SPDX-License-Identifier: GPL-2.0-or-later
"""Export (do not install) desktop configuration from `chrix desktop NAME` to a NEW directory.
The Terminal fragment uses the CLI's command line and inherits the launcher's environment. A
VS Code workspace opens host files; an SSH stanza is not a test of sshd, login or Remote-SSH.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess


def json_text(value):
    return json.dumps(value, indent=2, ensure_ascii=False) + '\n'


def export(exe, name, dest):
    if os.path.lexists(dest):
        raise ValueError('choose a NEW output directory; refusing to overwrite')
    raw = subprocess.check_output([exe, 'desktop', name], stdin=subprocess.DEVNULL, timeout=30)
    desc = json.loads(raw)
    profile, workspace, ssh = (desc[k] for k in ('terminalProfile', 'codeWorkspace', 'sshConfig'))
    if not isinstance(profile, dict) or not isinstance(profile.get('commandline'), str):
        raise ValueError('invalid desktop terminalProfile')
    files = {'terminal-fragment.json': json_text({'profiles': [profile]})}
    # The CLI owns the grants. Do not read environment.json, infer ports, or launch any app.
    if workspace is not None:
        if not isinstance(workspace, dict):
            raise ValueError('invalid desktop codeWorkspace')
        files['chrix.code-workspace'] = json_text(workspace)
    if ssh is not None:
        if not isinstance(ssh, str) or not ssh.strip():
            raise ValueError('invalid desktop sshConfig')
        files['ssh_config'] = ssh

    dest.mkdir()  # exclusive even if another exporter won the race; parent must already exist
    created = []
    try:
        for filename, text in files.items():
            path = dest / filename  # constant filenames, never paths from the descriptor
            with path.open('x', encoding='utf-8', newline='\n') as f:
                created.append(path)
                f.write(text)
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        dest.rmdir()
        raise
    print('Exported (not installed): ' + ', '.join(files))
    if desc.get('note'):
        print(desc['note'])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('name', metavar='NAME')
    ap.add_argument('output', metavar='NEW_DIRECTORY', type=Path)
    ap.add_argument('--bin', type=Path, metavar='DIR', help='directory containing chrix.exe (default: search PATH)')
    args = ap.parse_args()
    exe = args.bin.resolve() / 'chrix.exe' if args.bin else shutil.which('chrix.exe')
    if not exe:
        ap.error('chrix.exe not found; pass --bin DIR')
    try:
        export(exe, args.name, args.output)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as e:
        ap.exit(1, f'chrix-desktop-export: {e}\n')


if __name__ == '__main__':
    main()
