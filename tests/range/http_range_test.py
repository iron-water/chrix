# SPDX-License-Identifier: GPL-2.0-or-later
"""Automated positive + negative verification for Broker-managed fixed-size HTTP Range image store."""
import argparse
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import socketserver
import subprocess
import tempfile
import threading


class RangeServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, image_bytes: bytes):
        self.image = image_bytes
        self.requests = []
        self.tamper_range = None   # (start, end) to flip 1 byte
        self.force_status = None   # e.g. 302 or 200
        self.truncate_by = 0
        super().__init__(("127.0.0.1", 0), self._make_handler())

    def _make_handler(self):
        srv = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                rng = self.headers.get("Range")
                srv.requests.append((self.path, rng))
                if srv.force_status == 302:
                    self.send_response(302)
                    self.send_header("Location", "http://example.invalid/evil.img")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if srv.force_status == 200:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(srv.image)))
                    self.end_headers()
                    self.wfile.write(srv.image)
                    return
                m = re.fullmatch(r"bytes=(\d+)-(\d+)", rng or "")
                if not m:
                    self.send_response(416)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                start, end = int(m.group(1)), int(m.group(2))
                if start > end or end >= len(srv.image):
                    self.send_response(416)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                chunk = bytearray(srv.image[start : end + 1])
                if srv.tamper_range == (start, end):
                    chunk[0] ^= 0xFF
                body = bytes(chunk[: len(chunk) - srv.truncate_by] if srv.truncate_by else chunk)
                self.send_response(206)
                self.send_header("Content-Range", f"bytes {start}-{end}/{len(srv.image)}")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        return Handler


def run_cli(cli: Path, env: dict, *args, check=True):
    r = subprocess.run(
        [str(cli), *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if check and r.returncode != 0:
        raise RuntimeError(f"CLI failed ({r.returncode}): {args}\nSTDOUT: {r.stdout}\nSTDERR: {r.stderr}")
    return r


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cli", type=Path, required=True)
    ap.add_argument("--worker", type=Path, required=True)
    ap.add_argument("--alpine-erofs", type=Path, help="optional real alpine.erofs for VM boot test")
    ap.add_argument("--arm64-initrd", type=Path, help="optional ARM64 virtio.cpio for VM boot test")
    ap.add_argument("--blank-upper", type=Path, help="optional blank-overlay.ext4 for VM boot test")
    args = ap.parse_args()

    # 1. Synthetic 2 MiB deterministic image (8 chunks of 256 KiB)
    img_size = 2 * 1024 * 1024
    raw = bytes((i * 131 + 17) & 0xFF for i in range(img_size))
    srv = RangeServer(raw)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/disk.erofs"

    with tempfile.TemporaryDirectory(prefix="chrix-range-") as tmp:
        td = Path(tmp)
        home = td / "home"
        env = {**os.environ, "CHRIX_HOME": str(home), "CHRIX_RUNTIME": str(args.worker)}
        img_file = td / "disk.erofs"
        img_file.write_bytes(raw)
        idx_file = td / "disk.index.json"

        # Index generation
        idx_out = json.loads(run_cli(args.cli, env, "distro", "index", str(img_file), "--name", "testimg", "--arch", "arm64", "--format", "erofs", "--chunk-size", "262144", "--out", str(idx_file)).stdout)
        assert idx_out["chunks"] == 8 and idx_out["Bytes"] == img_size
        sha = idx_out["Sha256"]

        # Register Range image
        reg = json.loads(run_cli(args.cli, env, "distro", "add-range", str(idx_file), "--url", url).stdout)
        assert reg["sha256"] == sha and reg["chunks"] == 8 and reg["sparse"] is True

        # Demand fetch chunk 0 ONLY (4 KiB read at offset 0)
        r0 = json.loads(run_cli(args.cli, env, "distro", "range-read", sha, "0", "4096").stdout)
        assert r0["sha256"] == hashlib.sha256(raw[0:4096]).hexdigest()
        assert r0["fetchedChunks"] == 1 and r0["cacheHits"] == 0 and r0["sparse"] is True
        assert len(srv.requests) == 1 and srv.requests[0][1] == "bytes=0-262143"

        # Cross-chunk boundary read across chunk 0 (cached!) and chunk 1 (fetched!)
        r_cross = json.loads(run_cli(args.cli, env, "distro", "range-read", sha, str(262144 - 1024), "4096").stdout)
        assert r_cross["sha256"] == hashlib.sha256(raw[262144 - 1024 : 262144 + 3072]).hexdigest()
        assert r_cross["fetchedChunks"] == 1 and r_cross["cacheHits"] == 1

        # Negative 1: Tampered chunk 3 must be rejected and NOT cached
        srv.tamper_range = (3 * 262144, 4 * 262144 - 1)
        bad_tamper = run_cli(args.cli, env, "distro", "range-read", sha, str(3 * 262144), "512", check=False)
        assert bad_tamper.returncode != 0 and "SHA-256 mismatch" in bad_tamper.stderr
        srv.tamper_range = None

        # Negative 2: Redirect 302 must be refused (no cross-origin redirect)
        srv.force_status = 302
        bad_redir = run_cli(args.cli, env, "distro", "range-read", sha, str(4 * 262144), "512", check=False)
        assert bad_redir.returncode != 0 and "302" in bad_redir.stderr
        srv.force_status = None

        # Negative 3: Unexpected HTTP 200 full body for partial range must be refused
        srv.force_status = 200
        bad_200 = run_cli(args.cli, env, "distro", "range-read", sha, str(5 * 262144), "512", check=False)
        assert bad_200.returncode != 0 and "200" in bad_200.stderr
        srv.force_status = None

        # Verify status shows ONLY 2 of 8 chunks cached (tampered/redirected chunks never poisoned cache!)
        st = json.loads(run_cli(args.cli, env, "distro", "range-status", sha).stdout)
        assert len(st["images"]) == 1 and st["images"][0]["cachedChunks"] == 2 and st["images"][0]["complete"] is False

        # Shut down HTTP server completely -> cached chunks 0 & 1 MUST still serve 100% offline!
        srv.shutdown()
        srv.server_close()
        r_offline = json.loads(run_cli(args.cli, env, "distro", "range-read", sha, "0", "4096").stdout)
        assert r_offline["sha256"] == hashlib.sha256(raw[0:4096]).hexdigest()
        assert r_offline["fetchedChunks"] == 0 and r_offline["cacheHits"] == 1

        # Uncached chunk 6 while server is offline fails cleanly
        bad_off = run_cli(args.cli, env, "distro", "range-read", sha, str(6 * 262144), "512", check=False)
        assert bad_off.returncode != 0

        print("PASS HTTP Range sparse store: on-demand chunk fetch (2/8), cross-chunk hit+fetch, sparse NTFS file, tamper SHA-256 refusal, 302/200 refusal, offline cache replay")

        # 2. Optional real VM boot test over Broker HTTP Range with AppContainer zero-network Worker!
        if args.alpine_erofs and args.arm64_initrd and args.blank_upper:
            erofs_bytes = args.alpine_erofs.read_bytes()
            srv2 = RangeServer(erofs_bytes)
            threading.Thread(target=srv2.serve_forever, daemon=True).start()
            try:
                url2 = f"http://127.0.0.1:{srv2.server_address[1]}/alpine.erofs"
                a_idx = td / "alpine.index.json"
                a_meta = json.loads(run_cli(args.cli, env, "distro", "index", str(args.alpine_erofs), "--name", "alpine", "--arch", "arm64", "--format", "erofs", "--chunk-size", "262144", "--out", str(a_idx)).stdout)
                upper = td / "overlay.ext4"
                upper.write_bytes(args.blank_upper.read_bytes())
                initrd_sha = hashlib.sha256(args.arm64_initrd.read_bytes()).hexdigest()
                # Boot real Alpine EROFS VM over HTTP Range, wait for CHRIX-DISTRO-ROOT, verify worker capabilities=0!
                p = subprocess.Popen(
                    [str(args.cli), "boot", str(args.arm64_initrd), initrd_sha, "console=hvc0 rdinit=/chrix-erofs-init chrix.tty=1", "128", "interp", "--arch", "arm64", "--lower-range", str(a_idx), url2, "--upper", str(upper), "--offline", "--timeout", "40"],
                    env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW
                )
                assert p.stdout is not None and p.stdin is not None
                lines = []
                saw_root = False
                for raw_line in p.stdout:
                    s = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                    lines.append(s)
                    if "CHRIX-DISTRO-ROOT" in s:
                        saw_root = True
                        p.stdin.write(b"uname -a && poweroff -f\n")
                        p.stdin.flush()
                rc = p.wait(timeout=30)
                joined = "\n".join(lines)
                assert saw_root, f"did not reach Alpine root over Range:\n{joined[-1200:]}"
                assert "appContainer=true capabilities=0" in joined, f"missing zero-capability AppContainer marker:\n{joined[-1200:]}"
                assert "[range]" in joined and "sparse=True" in joined, f"missing range sparse telemetry:\n{joined[-1200:]}"
                fetched = len(srv2.requests)
                total_chunks = a_meta["chunks"]
                print(f"PASS real VM boot over Broker HTTP Range: Alpine EROFS reached root (rc={rc}), fetched {fetched}/{total_chunks} chunks on demand, AppContainer capabilities=0 intact")
            finally:
                srv2.shutdown()
                srv2.server_close()


if __name__ == "__main__":
    main()
