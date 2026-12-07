"""Real Chrix guest + WinHTTP PAC + three host loopback listeners. Needs openssl >= 3.5 on PATH.
Only the throwaway CA's public certificate is copied into the new guest; no trust store is edited.
"""
import argparse
from contextlib import contextmanager, ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

TOOL = Path(__file__).resolve().parents[2] / 'tools/chrix-host-proxy.py'
HOST_IP = '192.168.127.254'  # Chrix guest address for the host loopback, not a LAN destination
TLS_NAME = 'origin.chrix.internal'  # protected guest DNS zone; WinHTTP bypasses literal localhost


def tls_context(t):
    config = t / 'openssl.cnf'
    config.write_text('[req]\ndistinguished_name=dn\n[dn]\n', encoding='ascii')
    def openssl(*args):
        r = subprocess.run(['openssl', *args], cwd=t, capture_output=True,
                           env=dict(os.environ, OPENSSL_CONF=str(config)))
        if r.returncode:
            raise RuntimeError(r.stderr.decode(errors='replace'))
    # The trusted fixture also runs with a guest clock earlier than the host clock.
    validity = ['-not_before', '19700101000000Z', '-days', '2']
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-noenc', '-subj', '/CN=Chrix fixture CA',
            '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign',
            '-keyout', 'ca.key', '-out', 'ca.pem', *validity)
    openssl('req', '-new', '-newkey', 'rsa:2048', '-noenc', '-subj', '/CN=' + TLS_NAME,
            '-keyout', 'server.key', '-out', 'server.csr')
    (t / 'extensions').write_text('basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n'
            f'keyUsage=critical,digitalSignature,keyEncipherment\nsubjectAltName=DNS:{TLS_NAME},IP:{HOST_IP}\n', encoding='ascii')
    openssl('x509', '-req', '-in', 'server.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-set_serial', '2',
            '-extfile', 'extensions', '-out', 'server.pem', *validity)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(t / 'server.pem', t / 'server.key')
    return ctx


class Quiet(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, data, kind='text/plain'):
        self.send_response(200)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@contextmanager
def listener(handler, cls=ThreadingHTTPServer):
    with cls(('127.0.0.1', 0), handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def guest(t, bundle):
    env = dict(os.environ, CHRIX_HOME=str(t / 'home'), CHRIX_RUNTIME=str(bundle / 'worker'),
               CHRIX_ASSETS=str(bundle / 'assets/manifest.json'))
    exe = bundle / 'chrix.exe'
    def cli(*args, timeout=145, check=True):
        return subprocess.run([exe, *args], env=env, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout, check=check, creationflags=subprocess.CREATE_NO_WINDOW)
    cli('create', 'tls', 'trusted')  # new local disk, no host share or port publication
    with (t / 'boot.log').open('wb') as log:
        p = subprocess.Popen([exe, 'start', 'tls', 'jit'], env=env, stdin=subprocess.DEVNULL, stdout=log,
                             stderr=log, creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            end = time.monotonic() + 330
            while p.poll() is None and time.monotonic() < end:
                r = cli('exec', 'tls', 'printf READY', '--timeout', '4', timeout=20, check=False)
                if r.returncode == 0 and r.stdout == b'READY':
                    break
                time.sleep(0.5)
            else:
                raise RuntimeError('guest not ready: ' + (t / 'boot.log').read_bytes()[-1000:].decode(errors='replace'))
            cli('put', 'tls', t / 'ca.pem', '/tmp/chrix-fixture-ca.pem')
            print('Ready: new guest and per-request fixture CA', flush=True)
            yield env
            cli('stop', 'tls', timeout=230)
            assert p.wait(20) == 0
        finally:
            if p.poll() is None:
                p.terminate()
                p.wait(20)


def run(t, bundle):
    ctx = tls_context(t)
    accepts, requests, tunnels, clear, sni, credentials = [], [], [], [], [], []
    ctx.set_servername_callback(lambda sock, name, context: sni.append(name))

    class OriginServer(ThreadingHTTPServer):
        def get_request(self):
            sock, peer = super().get_request()
            accepts.append(peer)  # TCP accepts, including TLS handshakes that never send a GET
            sock.settimeout(30)
            return ctx.wrap_socket(sock, server_side=True), peer

    class Origin(Quiet):
        def do_GET(self):
            requests.append((self.headers['Host'], self.path))
            credentials.extend(k for k in self.headers if k.lower() in ('authorization', 'proxy-authorization'))
            if self.path == '/redirect':
                self.send_response(302)
                self.send_header('Location', f'https://{HOST_IP}:{origin}/not-granted')
                self.end_headers()
            else:
                self.reply(b'TLS origin')

    class Proxy(Quiet):
        def do_CONNECT(self):
            tunnels.append(self.path)
            credentials.extend(k for k in self.headers if k.lower() in ('authorization', 'proxy-authorization'))
            if self.path != f'{TLS_NAME}:{origin}':
                self.send_error(403)
                return
            # A fixed loopback peer only. Never resolve or forward a caller-supplied address.
            with socket.create_connection(('127.0.0.1', origin), timeout=30) as upstream:
                self.send_response_only(200, 'Connection established')
                self.end_headers()
                sockets = [self.connection, upstream]
                while ready := select.select(sockets, [], [], 30)[0]:
                    for src in ready:
                        data = src.recv(16384)
                        if not data:
                            return
                        (upstream if src is self.connection else self.connection).sendall(data)

        def do_GET(self):
            clear.append(self.path)
            credentials.extend(k for k in self.headers if k.lower() in ('authorization', 'proxy-authorization'))
            self.reply(b'HTTP proxy')

    class PAC(Quiet):
        def do_GET(self):
            rules = {'/direct.pac': 'DIRECT', '/proxy.pac': f'PROXY 127.0.0.1:{proxy}'}
            if self.path not in rules:
                self.send_error(404)
                return
            self.reply(f'function FindProxyForURL(url,host) {{ return "{rules[self.path]}"; }}'.encode(),
                       'application/x-ns-proxy-autoconfig')

    with ExitStack() as stack:
        origin = stack.enter_context(listener(Origin, OriginServer))
        proxy = stack.enter_context(listener(Proxy))
        pac = stack.enter_context(listener(PAC))
        env = stack.enter_context(guest(t, bundle))
        def get(url, policy, *, ca=True, want):
            cmd = [sys.executable, TOOL, 'get', url, '--environment', 'tls', '--bin', bundle,
                   '--pac', f'http://127.0.0.1:{pac}/{policy}.pac']
            if ca:
                cmd += ['--guest-ca-file', '/tmp/chrix-fixture-ca.pem']
            r = subprocess.run(cmd, env=env, capture_output=True, timeout=145)
            if r.returncode == 0 and isinstance(want, bytes) and r.stdout == want:
                return
            if r.returncode != 0 and isinstance(want, str) and want.encode() in r.stdout + r.stderr:
                return
            raise AssertionError((url, policy, r.returncode, r.stdout, r.stderr))

        direct = f'https://{HOST_IP}:{origin}'
        via = f'https://{TLS_NAME}:{origin}'
        get(direct + '/direct?a=1#never-sent', 'direct', want=b'TLS origin')
        assert requests == [(f'{HOST_IP}:{origin}', '/direct?a=1')] and not tunnels
        get(via + '/tunnel?b=2', 'proxy', want=b'TLS origin')
        assert requests[-1] == (f'{TLS_NAME}:{origin}', '/tunnel?b=2') and sni[-1] == TLS_NAME
        assert tunnels == [f'{TLS_NAME}:{origin}']
        print('PASS real guest HTTPS DIRECT and CONNECT; origin-form path, Host and target SNI')
        get(via + '/untrusted', 'proxy', ca=False, want='CERTIFICATE_VERIFY_FAILED')
        get(f'https://host.chrix.internal:{origin}/wrong-name', 'direct', want='CERTIFICATE_VERIFY_FAILED')
        assert len(requests) == 2 and len(accepts) == 4
        print('PASS untrusted issuer and wrong hostname rejected before GET')
        before = len(accepts)
        get(direct + '/denied', 'proxy', want='403')
        assert tunnels[-1] == f'{HOST_IP}:{origin}' and len(accepts) == before
        get(direct + '/missing', 'missing', want='PAC unavailable')
        assert len(accepts) == before
        print('PASS CONNECT 403 and unavailable PAC: zero new TCP accepts at the reachable origin')
        get(direct + '/redirect', 'direct', want='302')
        assert len(accepts) == before + 1 and requests[-1][1] == '/redirect'
        get(f'http://{TLS_NAME}/plain?q=1#never-sent', 'proxy', ca=False, want=b'HTTP proxy')
        assert clear == [f'http://{TLS_NAME}/plain?q=1'] and not credentials
        print('PASS redirect not followed; HTTP/PAC absolute-form GET preserved; no auth headers')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='chrix-tls-') as tmp:
        run(Path(tmp), args.bundle.resolve())
