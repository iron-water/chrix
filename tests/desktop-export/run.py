# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise desktop export (and its SSH hardening) using a real local Chrix bundle.

No guest boot, SSH connection or install: this covers the descriptor, the exported files, the
per-file ACL that Windows OpenSSH requires, and the host-key pinning path.
"""
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile

EXPORT = Path(__file__).resolve().parents[2] / 'tools/chrix-desktop-export.py'
PINNED = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleHostKeyForChrixDesktopExportTests'


def windows_argv(cmd):
    split = C.WinDLL('shell32').CommandLineToArgvW
    split.argtypes, split.restype = [C.c_wchar_p, C.POINTER(C.c_int)], C.POINTER(C.c_wchar_p)
    free = C.WinDLL('kernel32').LocalFree
    free.argtypes, free.restype = [C.c_void_p], C.c_void_p
    count = C.c_int()
    argv = split(cmd, C.byref(count))
    if not argv:
        raise OSError('invalid Windows command line')
    try:
        return argv[:count.value]
    finally:
        free(argv)


def acl_is_private(path):
    """Windows OpenSSH rejects a file that other principals can read; (I) marks inherited ACEs."""
    out = subprocess.run(['icacls', str(path)], capture_output=True, text=True, check=True,
                         stdin=subprocess.DEVNULL).stdout
    lowered = out.lower()
    return '(i)' not in lowered and 'authenticated users' not in lowered and 'everyone' not in lowered


def run(t, bundle, port):
    bin_dir, share = t / '程序 bin', t / '只读 share'
    bin_dir.mkdir()
    share.mkdir()
    exe = bin_dir / 'chrix.exe'
    for file in ('chrix.exe', 'chrix-job.dll'):
        shutil.copyfile(bundle / file, bin_dir / file)
    ssh_home = t / 'ssh home'
    env = dict(os.environ, CHRIX_HOME=str(t / '环境 home'), CHRIX_ASSETS=str(bundle / 'assets/manifest.json'),
               CHRIX_RUNTIME=str(bundle / 'worker'), CHRIX_SSH_HOME=str(ssh_home))
    def invoke(*args, ok=True):
        r = subprocess.run(args, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
        if (r.returncode == 0) != ok:
            raise AssertionError((args, r.returncode, r.stdout, r.stderr))
        return r.stdout if ok else r.stderr
    def export(name, folder, **opts):
        return invoke(sys.executable, EXPORT, name, folder, '--bin', bin_dir, **opts)
    def check(name, path, *, code, ssh, pinned=False):
        descriptor = json.loads(invoke(exe, 'desktop', name))
        export(name, path)
        expected = {'terminal-fragment.json'}
        fragment = json.loads((path / 'terminal-fragment.json').read_bytes())
        assert fragment == {'profiles': [descriptor['terminalProfile']]}
        assert windows_argv(fragment['profiles'][0]['commandline']) == [str(exe), 'start', name]
        if code:
            expected.add('chrix.code-workspace')
            workspace = json.loads((path / 'chrix.code-workspace').read_bytes())
            assert workspace == descriptor['codeWorkspace'] == {'folders': [{'path': str(share)}]}
        else:
            assert descriptor['codeWorkspace'] is None
        if ssh:
            expected.add('ssh_config')
            stanza = (path / 'ssh_config').read_text(encoding='utf-8')
            assert stanza == descriptor['sshConfig'] and f'  Port {port}\n' in stanza
            assert '  User root\n' in stanza and 'IdentityFile "' in stanza
            assert 'StrictHostKeyChecking ask' not in stanza, 'ask blocks a non-interactive first connection'
            assert f'  StrictHostKeyChecking {"yes" if pinned else "accept-new"}\n' in stanza
            if pinned:
                expected.add('known_hosts')
                assert PINNED in (path / 'known_hosts').read_text(encoding='utf-8')
        else:
            assert descriptor['sshConfig'] is None
        assert {p.name for p in path.iterdir()} == expected, (path, expected)
        for path_ in path.iterdir():
            assert acl_is_private(path_), f'inherited ACEs on exported {path_.name}'

    trusted = t / '导出 trusted'
    mapping = f'127.0.0.1:{port}=22'
    invoke(exe, 'create', 'work', 'trusted', '--share-ro', share, '--forward', mapping)
    check('work', trusted, code=True, ssh=True)
    if client := shutil.which('ssh.exe'):
        effective = invoke(client, '-G', '-F', trusted / 'ssh_config', 'chrix-work').decode().splitlines()
        assert 'hostname 127.0.0.1' in effective and f'port {port}' in effective
        print('PASS ssh -G parses the exported host and port (no connection, ACL accepted)')

    # A pinned host key switches the stanza to strict verification and travels with the export.
    ssh_home.mkdir(exist_ok=True)
    (ssh_home / 'work-known_hosts').write_text(f'chrix-work {PINNED}\n', encoding='utf-8')
    check('work', t / '导出 pinned', code=True, ssh=True, pinned=True)
    print('PASS trusted: quoted CLI path, pinned host key, private ACLs and no `ask` in the exported stanza')

    # Inspect rejected mapping types without activating any listener, wildcard or network route.
    invoke(exe, 'configure', 'work', 'trusted', '--share-ro', share, '--forward', 'udp:' + mapping,
           '--forward', f'127.0.0.1:{port}=2222', '--forward', f'192.0.2.1:{port}=22')
    check('work', t / 'only workspace', code=True, ssh=False)
    invoke(exe, 'configure', 'work', 'trusted', '--forward', mapping)
    check('work', t / 'only ssh', code=False, ssh=True, pinned=True)
    invoke(exe, 'create', 'locked', 'restricted')
    check('locked', t / 'restricted', code=False, ssh=False)
    print('PASS restricted: Terminal only; missing share, UDP, non-loopback and non-22 cases omit the corresponding files')

    before = {f.name: f.read_bytes() for f in trusted.iterdir()}
    assert b'refusing to overwrite' in export('locked', trusted, ok=False)
    assert {f.name: f.read_bytes() for f in trusted.iterdir()} == before
    assert b'refusing to overwrite' in export('locked', share, ok=False) and not list(share.iterdir())
    missing = t / 'missing env'
    export('absent', missing, ok=False)
    assert not missing.exists()
    print('PASS existing full and empty directories left untouched; missing environment leaves no output')

    # `chrix ssh config --export` writes the same private-ACL set for a scripted setup.
    managed = t / '导出的 ssh'
    described = json.loads(invoke(exe, 'ssh', 'config', 'work', '--export', managed))
    assert described['hostKeyPinned'] and '  Port ' in json.dumps(described)
    assert {p.name for p in managed.iterdir()} == {'ssh_config', 'known_hosts'}
    assert all(acl_is_private(p) for p in managed.iterdir())
    assert (managed / 'ssh_config').read_text(encoding='utf-8') == described['sshConfig']
    print('PASS ssh config --export emits a private-ACL ssh_config + known_hosts pair')

    # Managed key: created once, private ACL, OpenSSH-form public line, and re-used (no silent rotation).
    key = json.loads(invoke(exe, 'ssh', 'key', 'work'))
    assert Path(key['path']).is_file() and key['publicKey'].startswith('ssh-rsa AAAAB3NzaC1yc2E')
    assert acl_is_private(Path(key['path']))
    again = json.loads(invoke(exe, 'ssh', 'key', 'work'))
    assert again['created'] is False and again['publicKey'] == key['publicKey']
    print('PASS managed key is generated once with a private ACL and reused')
    if client := shutil.which('ssh-keygen.exe'):
        # Read-only: ssh-keygen -y prints the public key from the private one, so no copy is needed
        # (a copy would inherit the temp directory ACLs and be rejected for that reason only).
        r = subprocess.run([client, '-y', '-f', key['path']], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL)
        assert r.returncode == 0 and r.stdout.startswith('ssh-rsa '), r.stderr
        print('PASS ssh-keygen reads the managed PEM key (private ACL accepted, format accepted)')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='chrix-desktop-') as tmp, socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        run(Path(tmp), args.bundle.resolve(), sock.getsockname()[1])
