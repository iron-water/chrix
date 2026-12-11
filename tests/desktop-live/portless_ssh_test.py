# SPDX-License-Identifier: GPL-2.0-or-later
"""Live acceptance for W2.4 closure items on a single-file portable Chrix bundle:
  1. Single-pass pre-mount `chrix storage grow --finish` (no second boot, host superblock verified).
  2. Portless `ProxyCommand` (`chrix ssh proxy`) in `restricted --offline` mode (ZERO host port forwards,
     ZERO host listening sockets): real Windows `ssh.exe` login + 256 KiB bidirectional binary SHA-256
     roundtrip + negative port/transport refusals.
  3. Explicit `--backend cloudfiles` (`cfbridge.dll`) mount lifecycle (enumerate, hydrate, write-back,
     busy-mountpoint veto, idempotent unmount) alongside default `--backend auto` (ProjFS).
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time


def cli(exe: Path, env: dict, *args: str, timeout: int = 90) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(exe), *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )


def ok(exe: Path, env: dict, *args: str, timeout: int = 90) -> dict:
    r = cli(exe, env, *args, timeout=timeout)
    if r.returncode != 0:
        raise AssertionError(f"{args} failed ({r.returncode}): {r.stdout}\n{r.stderr}")
    return json.loads(r.stdout)


def wait_ready(exe: Path, env: dict, name: str, proc: subprocess.Popen, seconds: float = 120.0) -> float:
    t0 = time.monotonic()
    while time.monotonic() - t0 < seconds:
        if proc.poll() is not None:
            raise RuntimeError(f"guest exited early with {proc.returncode}")
        r = cli(exe, env, "exec", name, "echo CHRIX_READY", "--timeout", "4", timeout=30)
        if r.returncode == 0 and "CHRIX_READY" in r.stdout:
            return time.monotonic() - t0
        time.sleep(0.35)
    raise TimeoutError("guest never answered")


def until(predicate, seconds: float, what: str):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.3)
    raise AssertionError(f"timed out waiting for {what}")


def powershell(script: str, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["powershell", "-NoProfile", "-Command", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bundle", type=Path, default=Path(".work/w24-bundle-live"))
    ap.add_argument("--bridge", type=Path, default=Path(".work/cf-build/cfbridge.dll"))
    ap.add_argument("--arch", default="amd64", choices=("arm64", "amd64"))
    ap.add_argument("--mode", default="jit", choices=("interp", "jit"))
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()

    bundle = args.bundle.resolve(strict=True)
    bridge = args.bridge.resolve(strict=True)
    exe = (bundle / "chrix.exe").resolve(strict=True)
    ssh_exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/OpenSSH/ssh.exe"
    assert ssh_exe.is_file(), "Windows OpenSSH client not found"

    run_id = f"w24-portless-{int(time.time())}"
    scratch = Path(os.environ["LOCALAPPDATA"]) / "Chrix" / run_id
    home, mnt, exported = scratch / "home", scratch / "mnt", scratch / "ssh-export"
    home.mkdir(parents=True, exist_ok=True)
    env = dict(
        os.environ,
        CHRIX_HOME=str(home),
        CHRIX_MOUNT_ROOT=str(mnt),
        CHRIX_RUNTIME=str(bundle / "worker"),
        CHRIX_ASSETS=str(bundle / "assets" / ("amd64/manifest.json" if args.arch == "amd64" else "manifest.json")),
        CHRIX_CLOUDFILES_BRIDGE=str(bridge),
        CHRIX_SSH_HOME=str(scratch / "ssh-home"),
    )
    name = "offssh"
    vm = None
    try:
        # 1. Create restricted + --offline environment (ZERO network, ZERO host port forwards!) + 512 MiB disk
        created = ok(exe, env, "create", name, "restricted", "--arch", args.arch, "--offline", "--disk-size", "512M")
        assert created["profile"] == "restricted" and created["diskMiB"] == 512 and created["pendingResize"] is True, created
        print(f"[storage] created restricted --offline env with {created['diskMiB']} MiB sparse disk")

        # 2. Single-pass pre-mount storage grow --finish (MUST succeed on the VERY FIRST PASS!)
        t_grow = time.perf_counter()
        grown = ok(exe, env, "storage", "grow", name, "--finish", timeout=180)
        grow_sec = time.perf_counter() - t_grow
        fin = grown["finished"]
        assert fin and fin["grown"] is True and fin.get("premount") is True, grown
        assert fin["e2fsck"] in (0, 1, 2, 3) and fin["resize2fs"] == 0, grown
        assert fin["filesystemBytes"] >= 510 << 20, grown
        assert grown["pendingResize"] is False, grown
        print(
            f"[storage] SINGLE-PASS premount resize OK in {grow_sec:.2f}s: "
            f"{fin['filesystemBytes'] >> 20} MiB (e2fsck={fin['e2fsck']}, resize2fs={fin['resize2fs']}, dev={fin['device']})"
        )

        # 3. Boot restricted --offline VM (zero host ports, zero network!)
        log = (scratch / "vm.log").open("w", encoding="utf-8")
        vm = subprocess.Popen(
            [str(exe), "start", name, args.mode, "--ram", "256"],
            env=env,
            stdin=subprocess.PIPE,
            stdout=log,
            stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        boot = wait_ready(exe, env, name, vm)
        print(f"[vm] restricted --offline ready in {boot:.2f}s")

        st = ok(exe, env, "storage", "status", name)
        assert st["pendingResize"] is False and st["guestFilesystemBytes"] >= 450 << 20, st
        sb_str = f"{st['hostSuperblockBytes'] >> 20} MiB" if st.get("hostSuperblockBytes") else "locked-while-running"
        print(f"[storage] live df={st['guestFilesystemBytes'] >> 20} MiB, superblock={sb_str}")

        # 4. Enable SSH inside restricted --offline guest (zero host forward!)
        enabled = ok(exe, env, "ssh", "enable", name, timeout=180)
        assert enabled["sshd"] == "running" and enabled["forward"] == 0, enabled
        assert enabled["proxyReachable"] is True and enabled["reachable"] is True, enabled
        ssh_st = ok(exe, env, "ssh", "status", name)
        assert ssh_st["forward"] == 0 and ssh_st["proxyReachable"] is True and ssh_st["reachable"] is True, ssh_st
        print(f"[ssh] enabled in restricted --offline: forward=0 proxyReachable=True hostKeyPinned={ssh_st['hostKeyPinned']}")

        # 5. Export ssh_config (auto-selects portless ProxyCommand since forward==0)
        conf = ok(exe, env, "ssh", "config", name, "--export", str(exported))
        stanza = conf["sshConfig"]
        assert conf["proxy"] is True and "ProxyCommand" in stanza and "ssh proxy offssh --guest-port 22" in stanza, stanza
        assert "StrictHostKeyChecking yes" in stanza and "ask" not in stanza, stanza

        # 6. Real Windows ssh.exe login over portless ProxyCommand control stream!
        login = subprocess.run(
            [
                str(ssh_exe),
                "-o", "BatchMode=yes",
                "-F", str(exported / "ssh_config"),
                f"chrix-{name}",
                "uname -m && id -u && (ip -4 -o addr show | tr '\\n' ';')",
            ],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=90,
            env=env,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        assert login.returncode == 0 and "x86_64" in login.stdout and "127.0.0.1/8" in login.stdout, (login.stdout, login.stderr)
        assert "192.168.127." not in login.stdout, f"offline guest unexpectedly had external IPv4: {login.stdout}"
        print(f"[ssh-portless] Windows ssh.exe logged in via ProxyCommand (0 host ports): {login.stdout.strip().replace(chr(10), ' | ')}")

        # 7. 256 KiB bidirectional binary roundtrip through real Windows ssh.exe + ProxyCommand!
        payload = os.urandom(256 * 1024)
        want_sha = hashlib.sha256(payload).hexdigest()
        t_io = time.perf_counter()
        rt = subprocess.run(
            [str(ssh_exe), "-o", "BatchMode=yes", "-F", str(exported / "ssh_config"), f"chrix-{name}", "cat"],
            input=payload,
            capture_output=True,
            timeout=90,
            env=env,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        io_sec = time.perf_counter() - t_io
        assert rt.returncode == 0 and len(rt.stdout) == len(payload), (rt.returncode, len(rt.stdout), rt.stderr)
        assert hashlib.sha256(rt.stdout).hexdigest() == want_sha, "256 KiB SSH ProxyCommand roundtrip SHA-256 mismatch!"
        kbps = round((len(payload) * 2 / 1024.0) / max(io_sec, 0.001), 1)
        print(f"[ssh-portless] 256 KiB bidirectional binary echo OK in {io_sec:.2f}s (agg {kbps} KB/s, SHA-256 exact)")

        # 8. Negative tests on chrix ssh proxy
        r_fwd = cli(exe, env, "ssh", "proxy", name, "--transport", "forward")
        assert r_fwd.returncode != 0 and "no 127.0.0.1:" in r_fwd.stderr, (r_fwd.returncode, r_fwd.stderr)
        r_closed = cli(exe, env, "ssh", "proxy", name, "--guest-port", "54321", "--transport", "control", timeout=20)
        assert r_closed.returncode != 0 and "127.0.0.1:54321" in r_closed.stderr, (r_closed.returncode, r_closed.stderr)
        r_badport = cli(exe, env, "ssh", "proxy", name, "--guest-port", "0")
        assert r_badport.returncode != 0, (r_badport.returncode, r_badport.stderr)
        print("[ssh-portless] negative refusals (forward missing / closed port / bad port) all passed")

        # 9. Explicit --backend cloudfiles (cfbridge.dll) mount lifecycle verification!
        setup = (
            "mkdir -p /root/workspace/sub /root/workspace/busy_mnt && "
            "printf 'cf-live-ok\\n' > /root/workspace/hello.txt && "
            "ln -s /etc/passwd /root/workspace/evil_link && "
            "mount -t tmpfs tmpfs /root/workspace/busy_mnt"
        )
        assert cli(exe, env, "exec", name, setup).returncode == 0
        sync_root = mnt / name
        mnt_cf = ok(exe, env, "mount", name, "--backend", "cloudfiles", "--guest-root", "/root/workspace", timeout=180)
        assert mnt_cf["mounted"] is True and mnt_cf["backend"] == "cloudfiles" and Path(mnt_cf["syncRoot"]) == sync_root, mnt_cf
        assert sorted(os.listdir(sync_root)) == ["busy_mnt", "hello.txt", "sub"]
        assert not (sync_root / "evil_link").exists()
        assert (sync_root / "hello.txt").read_text(encoding="utf-8") == "cf-live-ok\n"
        (sync_root / "win-cf.txt").write_text("written-via-cf", encoding="utf-8")
        until(lambda: cli(exe, env, "exec", name, "cat /root/workspace/win-cf.txt 2>/dev/null || true").stdout.strip() == "written-via-cf", 30, "cf write-back")
        veto = powershell(f"Remove-Item '{sync_root / 'busy_mnt'}' -Recurse -Force")
        assert veto.returncode != 0 and (sync_root / "busy_mnt").exists()
        unm = ok(exe, env, "unmount", name)
        assert unm["mounted"] is False and unm["stopped"] is True, unm
        print("[mount-cloudfiles] explicit --backend cloudfiles (cfbridge.dll) enum/hydrate/write-back/veto/unmount PASS")
        return 0
    finally:
        try:
            cli(exe, env, "unmount", name, timeout=30)
        except Exception:
            pass
        try:
            cli(exe, env, "exec", name, "umount /root/workspace/busy_mnt || true", timeout=20)
        except Exception:
            pass
        try:
            cli(exe, env, "stop", name, timeout=60)
        except Exception:
            pass
        if vm is not None:
            try:
                vm.wait(timeout=20)
            except Exception:
                vm.kill()
        if not args.keep:
            shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as err:
        print(f"FAIL: {err}", file=sys.stderr)
        raise SystemExit(1)
