# SPDX-License-Identifier: GPL-2.0-or-later
"""Export (do not install) desktop configuration from `chrix desktop NAME` to a NEW directory.
The Terminal fragment uses the CLI's command line and inherits the launcher's environment. A
VS Code workspace opens host files; an SSH stanza is not a test of sshd, login or Remote-SSH.

Every file is written with a single-user ACL (inheritance removed) because Windows OpenSSH refuses
a config or key that other principals can read ("Bad owner or permissions on ..."). The exported
known_hosts is a copy of the CLI-managed file, so a pinned host key survives into the export.
"""
import argparse
import csv
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


def json_text(value):
    return json.dumps(value, indent=2, ensure_ascii=False) + '\n'


def current_user_sid():
    """SID of the calling user without PowerShell; `whoami /user` is present on every Windows."""
    if os.name != 'nt':
        raise ValueError('desktop export requires Windows (OpenSSH ACLs and Terminal profiles)')
    out = subprocess.run(['whoami', '/user', '/fo', 'csv', '/nh'], capture_output=True, text=True,
                         check=True, stdin=subprocess.DEVNULL).stdout
    row = next(csv.reader(out.splitlines()))
    sid = row[1].strip()
    if not sid.startswith('S-1-'):  # never pass an unvalidated token to icacls
        raise ValueError('cannot resolve the current user SID')
    return sid


def lock_acl(path, sid):
    """Owner-only ACL: remove inheritance and grant exactly the current user full control."""
    subprocess.run(['icacls', str(path), '/inheritance:r', '/grant:r', f'*{sid}:F'],
                   capture_output=True, text=True, check=True, stdin=subprocess.DEVNULL)


def export(exe, name, dest, sid=None):
    if os.path.lexists(dest):
        raise ValueError('choose a NEW output directory; refusing to overwrite')
    raw = subprocess.check_output([exe, 'desktop', name], stdin=subprocess.DEVNULL, timeout=30)
    desc = json.loads(raw)
    profile, workspace, ssh = (desc[k] for k in ('terminalProfile', 'codeWorkspace', 'sshConfig'))
    if not isinstance(profile, dict) or not isinstance(profile.get('commandline'), str):
        raise ValueError('invalid desktop terminalProfile')
    files = {'terminal-fragment.json': json_text({'profiles': [profile]})}
    copies = {}
    # The CLI owns the grants. Do not read environment.json, infer ports, or launch any app.
    if workspace is not None:
        if not isinstance(workspace, dict):
            raise ValueError('invalid desktop codeWorkspace')
        files['chrix.code-workspace'] = json_text(workspace)
    if ssh is not None:
        if not isinstance(ssh, str) or not ssh.strip():
            raise ValueError('invalid desktop sshConfig')
        files['ssh_config'] = ssh
        known = (desc.get('ssh') or {}).get('knownHosts')
        if isinstance(known, str) and Path(known).is_file() and Path(known).stat().st_size:
            copies['known_hosts'] = Path(known)

    dest.mkdir()  # exclusive even if another exporter won the race; parent must already exist
    created = []
    try:
        for filename, text in files.items():
            path = dest / filename  # constant filenames, never paths from the descriptor
            with path.open('x', encoding='utf-8', newline='\n') as f:
                created.append(path)
                f.write(text)
        # Copies are byte-for-byte; the source path comes from the CLI descriptor, the name is fixed.
        for filename, source in copies.items():
            target = dest / filename
            shutil.copyfile(source, target)
            created.append(target)
        if sid:
            for path in created:
                lock_acl(path, sid)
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
        export(exe, args.name, args.output, current_user_sid())
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as e:
        ap.exit(1, f'chrix-desktop-export: {e}\n')


if __name__ == '__main__':
    main()
