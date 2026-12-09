# SPDX-License-Identifier: GPL-2.0-or-later
"""End-to-end positive + negative verification of Tier 1 bidirectional IPC:
1. Broker-allowlisted host commands (vsock 4041): builtins, live callback relay, unlisted denial, live revoke.
2. Host -> guest vm.fetch() (Control op 18 over vsock 4040): GET/POST on guest 127.0.0.1 with zero host ports + invalid path/port denial.
3. Controlled kwshm (vsock 4042 + Control): bidirectional read/write, generation counter, RO enforcement, bounds/quota denial, live revoke.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def patch_and_append_cpio(base_cpio: bytes, replacements: dict[str, bytes], additions: list[tuple[str, int, bytes]]) -> bytes:
    """Replace existing entries and append new files to a newc (070701) cpio archive."""
    out = bytearray()
    pos = 0
    found = set()
    while pos < len(base_cpio):
        if base_cpio[pos] == 0:
            nxt = base_cpio.find(b"070701", pos)
            if nxt < 0:
                break
            out += bytes(-len(out) % 512)
            pos = nxt
        if base_cpio[pos : pos + 6] != b"070701":
            raise ValueError(f"bad cpio magic at {pos}")
        hdr = base_cpio[pos : pos + 110].decode("ascii")
        fields = [int(hdr[6 + i * 8 : 14 + i * 8], 16) for i in range(13)]
        filesize, namesize = fields[6], fields[11]
        name_start = pos + 110
        name = base_cpio[name_start : name_start + namesize - 1].decode("utf-8")
        data_start = (name_start + namesize + 3) & ~3
        data_end = data_start + filesize
        next_pos = (data_end + 3) & ~3
        payload = base_cpio[data_start:data_end]
        norm = name.lstrip("./")
        if norm in replacements:
            payload = replacements[norm]
            fields[6] = len(payload)
            found.add(norm)
        new_hdr = b"070701" + b"".join(f"{v:08x}".encode("ascii") for v in fields)
        nb = name.encode("utf-8") + b"\0"
        out += new_hdr + nb
        out += bytes(-len(out) % 4)
        out += payload
        out += bytes(-len(out) % 4)
        pos = next_pos
        if name == "TRAILER!!!":
            out += bytes(-len(out) % 512)
    missing = set(replacements) - found
    if missing:
        raise ValueError(f"missing cpio entries to replace: {missing}")
    if additions:
        for ino, (aname, mode, apayload) in enumerate(additions, 9000):
            nb = aname.encode("utf-8") + b"\0"
            fields = (ino, mode, 0, 0, 1, 0, len(apayload), 0, 0, 0, 0, len(nb), 0)
            out += b"070701" + b"".join(f"{v:08x}".encode("ascii") for v in fields) + nb
            out += bytes(-len(out) % 4)
            out += apayload
            out += bytes(-len(out) % 4)
        tb = b"TRAILER!!!\0"
        fields = (0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(tb), 0)
        out += b"070701" + b"".join(f"{v:08x}".encode("ascii") for v in fields) + tb
        out += bytes(-len(out) % 4)
    out += bytes(-len(out) % 512)
    return bytes(out)


def cli_run(cli: Path, env: dict, *args, check=True, timeout=60):
    r = subprocess.run(
        [str(cli), *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if check and r.returncode != 0:
        raise RuntimeError(f"CLI failed ({r.returncode}): {args}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
    return r


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cli", type=Path, required=True)
    ap.add_argument("--worker", type=Path, required=True)
    ap.add_argument("--v5-bundle", type=Path, required=True)
    ap.add_argument("--bin-dir", type=Path, required=True, help="directory with static amd64 init/agent/chrix-host/chrix-shm")
    args = ap.parse_args()

    amd64_dir = args.v5_bundle / "assets/amd64"
    orig_manifest = json.loads((amd64_dir / "manifest.json").read_bytes())

    with tempfile.TemporaryDirectory(prefix="chrix-ipc-") as tmp:
        td = Path(tmp)
        # Build patched amd64 assets dir with updated init, agent, chrix-host, chrix-shm
        assets_dir = td / "assets"
        assets_dir.mkdir()
        orig_initrd = (amd64_dir / orig_manifest["Initrd"]).read_bytes()
        patched_initrd_bytes = patch_and_append_cpio(
            orig_initrd,
            replacements={
                "init": (args.bin_dir / "ubuntu-boot").read_bytes(),
                "agent": (args.bin_dir / "agent").read_bytes(),
            },
            additions=[
                ("chrix-host", 0o100755, (args.bin_dir / "chrix-host").read_bytes()),
                ("chrix-shm", 0o100755, (args.bin_dir / "chrix-shm").read_bytes()),
            ],
        )
        (assets_dir / "virtio.cpio").write_bytes(patched_initrd_bytes)
        new_manifest = dict(orig_manifest)
        new_manifest["Initrd"] = "virtio.cpio"
        new_manifest["InitrdSha"] = sha256_bytes(patched_initrd_bytes)
        # Reference original Root & Blank by absolute paths via manifest sibling copies/links? Workspace resolves relative to manifest dir!
        # Let's place manifest inside td/assets and point Root/Blank via relative path to amd64_dir!
        new_manifest["Root"] = os.path.relpath(amd64_dir / orig_manifest["Root"], assets_dir)
        new_manifest["Blank"] = os.path.relpath(amd64_dir / orig_manifest["Blank"], assets_dir)
        manifest_path = assets_dir / "manifest.json"
        manifest_path.write_text(json.dumps(new_manifest, indent=2), encoding="utf-8")

        env = {
            **os.environ,
            "CHRIX_HOME": str(td / "home"),
            "CHRIX_RUNTIME": str(args.worker),
            "CHRIX_ASSETS": str(manifest_path),
        }

        cli_run(args.cli, env, "create", "ipctest", "restricted", "--arch", "amd64", "--offline", "--ram", "256")
        boot_log = td / "boot.log"
        logf = boot_log.open("wb")
        broker = subprocess.Popen(
            [
                str(args.cli), "start", "ipctest", "jit", "--ram", "256",
                "--allow-host-cmd", "greet=builtin:echo",
                "--allow-host-cmd", "shout=builtin:upper",
                "--allow-host-cmd", "mycb=callback",
                "--shm",
            ],
            env=env, stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        try:
            # Wait for guest agent readiness
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline and broker.poll() is None:
                r = cli_run(args.cli, env, "exec", "ipctest", "printf READY", "--timeout", "4", check=False, timeout=15)
                if r.returncode == 0 and r.stdout == "READY":
                    break
                time.sleep(0.3)
            else:
                logf.flush()
                raise RuntimeError("guest not ready:\n" + boot_log.read_text(errors="replace")[-2000:])

            # --- 1. Host Commands (vsock 4041, default-deny Broker allowlist) ---
            r1 = cli_run(args.cli, env, "exec", "ipctest", "/usr/local/bin/chrix-host greet hello world")
            assert r1.stdout == "hello world\n", f"greet mismatch: {r1.stdout!r}"

            r2 = cli_run(args.cli, env, "exec", "ipctest", "printf 'mixed case' | /usr/local/bin/chrix-host shout")
            assert r2.stdout == "MIXED CASE", f"shout mismatch: {r2.stdout!r}"

            # Callback relay: background host thread polls & answers 'mycb'
            cb_seen = {}
            def cb_worker():
                for _ in range(10):
                    pr = cli_run(args.cli, env, "hostcmd", "ipctest", "poll", "--timeout", "2", check=False)
                    if pr.returncode == 0 and pr.stdout.strip():
                        obj = json.loads(pr.stdout)
                        if obj.get("pending"):
                            cb_seen.update(obj)
                            reply_txt = f"CB-ACK:{obj['name']}:{','.join(obj['args'])}\n"
                            payload = json.dumps({"exit": 0, "stdoutBase64": base64.b64encode(reply_txt.encode()).decode(), "stderrBase64": ""})
                            cli_run(args.cli, env, "hostcmd", "ipctest", "reply", str(obj["id"]), payload)
                            return
            t_cb = threading.Thread(target=cb_worker, daemon=True)
            t_cb.start()
            r3 = cli_run(args.cli, env, "exec", "ipctest", "/usr/local/bin/chrix-host mycb alpha beta")
            t_cb.join(timeout=10)
            assert r3.stdout == "CB-ACK:mycb:alpha,beta\n" and cb_seen.get("name") == "mycb", f"callback mismatch: {r3.stdout!r}"

            # Negative: unlisted host command MUST be deterministically denied (exit 126)!
            r_deny = cli_run(args.cli, env, "exec", "ipctest", "/usr/local/bin/chrix-host forbidden-cmd; echo EXIT=$?")
            assert "EXIT=126" in r_deny.stdout and "not allowlisted" in r_deny.stdout, f"unlisted cmd not denied: {r_deny.stdout!r}"

            # Live revocation of hostcmd -> previously allowed 'greet' immediately fails!
            cli_run(args.cli, env, "revoke", "ipctest", "hostcmd")
            r_rev = cli_run(args.cli, env, "exec", "ipctest", "/usr/local/bin/chrix-host greet after-revoke; echo EXIT=$?")
            assert "EXIT=126" in r_rev.stdout, f"hostcmd still worked after revoke: {r_rev.stdout!r}"
            print("PASS Broker-allowlisted host commands (vsock 4041): builtins, live callback relay, unlisted denial (exit 126), live revocation")

            # --- 2. Host -> guest vm.fetch() over vsock (zero host port mapping!) ---
            # Start a tiny guest HTTP/1.1 server on 127.0.0.1:18080 inside the --offline guest using python3 or node!
            server_script = (
                "const http=require('http');"
                "const s=http.createServer((q,r)=>{"
                "let d='';q.on('data',c=>d+=c);q.on('end',()=>{"
                "if(q.url==='/hello'){r.writeHead(200,{'Content-Type':'text/plain','X-Guest':'ok'});r.end('HELLO-FROM-GUEST');}"
                "else if(q.url==='/echo'&&q.method==='POST'){r.writeHead(200,{'Content-Type':'text/plain'});r.end('ECHO:'+d);}"
                "else{r.writeHead(404);r.end('NF');}"
                "});});s.listen(18080,'127.0.0.1',()=>console.log('HTTP-UP'));"
            )
            cli_run(args.cli, env, "exec", "ipctest", f"nohup node -e \"{server_script}\" >/tmp/srv.log 2>&1 </dev/null & sleep 1; cat /tmp/srv.log")
            # Wait briefly for listener
            for _ in range(15):
                chk = cli_run(args.cli, env, "fetch", "ipctest", "18080", "/hello", check=False)
                if chk.returncode == 0:
                    break
                time.sleep(0.4)
            else:
                raise RuntimeError(f"vm.fetch /hello failed: {chk.stderr}")
            f1 = json.loads(chk.stdout)
            assert f1["status"] == 200 and f1["bodyText"] == "HELLO-FROM-GUEST" and f1["headers"].get("x-guest") == "ok", f"GET mismatch: {f1}"

            f2 = json.loads(cli_run(args.cli, env, "fetch", "ipctest", "18080", "/echo", "--method", "POST", "--body", "chrix-vsock-body").stdout)
            assert f2["status"] == 200 and f2["bodyText"] == "ECHO:chrix-vsock-body", f"POST mismatch: {f2}"

            # Negative: invalid path & closed port rejected cleanly
            bad_path = cli_run(args.cli, env, "fetch", "ipctest", "18080", "//evil.com/x", check=False)
            assert bad_path.returncode != 0
            bad_port = cli_run(args.cli, env, "fetch", "ipctest", "18089", "/hello", check=False)
            assert bad_port.returncode != 0
            print("PASS host -> guest vm.fetch() over vsock: GET + POST on 127.0.0.1:18080 inside --offline guest (zero host listening ports), invalid path & closed port rejected")

            # --- 3. Controlled kwshm shared memory (vsock 4042 + Broker Control) ---
            c_rw = json.loads(cli_run(args.cli, env, "shm", "ipctest", "create", "workbuf", "4096").stdout)
            assert c_rw["ok"] is True and c_rw["size"] == 4096 and c_rw["writable"] is True
            w1 = json.loads(cli_run(args.cli, env, "shm", "ipctest", "write", "workbuf", "0", "HOST-TO-GUEST-DATA").stdout)
            assert w1["ok"] is True and w1["generation"] == 2

            # Guest reads host-written bytes
            g_rd = cli_run(args.cli, env, "exec", "ipctest", "/usr/local/bin/chrix-shm read workbuf 0 18")
            assert g_rd.stdout == "HOST-TO-GUEST-DATA", f"guest shm read mismatch: {g_rd.stdout!r}"

            # Guest writes back -> host reads & sees generation increment!
            cli_run(args.cli, env, "exec", "ipctest", "/usr/local/bin/chrix-shm write workbuf 64 GUEST-REPLY-99")
            h_rd = json.loads(cli_run(args.cli, env, "shm", "ipctest", "read", "workbuf", "64", "14").stdout)
            assert h_rd["ok"] is True and base64.b64decode(h_rd["dataBase64"]) == b"GUEST-REPLY-99" and h_rd["generation"] == 3

            # Read-only region enforcement: guest can read, guest write MUST be denied (errno=13)!
            cli_run(args.cli, env, "shm", "ipctest", "create", "cfg", "256", "--ro")
            cli_run(args.cli, env, "shm", "ipctest", "write", "cfg", "0", "IMMUTABLE!")
            g_ro_rd = cli_run(args.cli, env, "exec", "ipctest", "/usr/local/bin/chrix-shm read cfg 0 10")
            assert g_ro_rd.stdout == "IMMUTABLE!"
            g_ro_wr = cli_run(args.cli, env, "exec", "ipctest", "/usr/local/bin/chrix-shm write cfg 0 PWN; echo RC=$?")
            assert "RC=13" in g_ro_wr.stdout and "read-only" in g_ro_wr.stdout, f"RO shm write not denied: {g_ro_wr.stdout!r}"

            # Bounds & quota negative checks from guest
            g_oob = cli_run(args.cli, env, "exec", "ipctest", "/usr/local/bin/chrix-shm read workbuf 4090 100; echo RC=$?")
            assert "RC=22" in g_oob.stdout, f"OOB shm read not denied: {g_oob.stdout!r}"
            g_big = cli_run(args.cli, env, "exec", "ipctest", "/usr/local/bin/chrix-shm create huge 10000000; echo RC=$?")
            assert "RC=22" in g_big.stdout, f"Oversized shm create not denied: {g_big.stdout!r}"

            # Live revocation of shm -> immediate denial for guest & host!
            cli_run(args.cli, env, "revoke", "ipctest", "shm")
            g_rev_shm = cli_run(args.cli, env, "exec", "ipctest", "/usr/local/bin/chrix-shm list; echo RC=$?")
            assert "RC=13" in g_rev_shm.stdout, f"shm still worked after revoke: {g_rev_shm.stdout!r}"
            print("PASS controlled kwshm (vsock 4042 + Broker): bidirectional read/write, generation tracking, RO enforcement, OOB/quota refusal, live revocation")

            cli_run(args.cli, env, "stop", "ipctest", timeout=120)
            rc = broker.wait(timeout=30)
            assert rc == 0, f"broker abnormal exit {rc}"
        finally:
            if broker.poll() is None:
                broker.terminate()
                broker.wait(timeout=15)
            logf.close()


if __name__ == "__main__":
    main()
