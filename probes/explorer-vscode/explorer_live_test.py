# SPDX-License-Identifier: GPL-2.0-or-later
"""End-to-end verification of driverless Windows Explorer access via Cloud Files API (cldapi.dll) against a live Chrix Linux VM."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time


def run_cli(chrix_exe: Path, env: dict, *args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(chrix_exe), *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def wait_vm_ready(chrix_exe: Path, env: dict, name: str, proc: subprocess.Popen, deadline_sec: float = 120.0) -> float:
    t0 = time.monotonic()
    while time.monotonic() - t0 < deadline_sec:
        if proc.poll() is not None:
            raise RuntimeError(f"VM exited prematurely with code {proc.returncode}")
        try:
            r = run_cli(chrix_exe, env, "exec", name, "echo CHRIX_READY", "--timeout", "4", timeout=20)
            if r.returncode == 0 and "CHRIX_READY" in r.stdout:
                return time.monotonic() - t0
        except subprocess.TimeoutExpired:
            pass
        time.sleep(0.5)
    raise TimeoutError(f"VM {name} did not become ready within {deadline_sec}s")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundle", type=Path, default=Path(".work/tier1-20261210/portable-bundle"))
    ap.add_argument("--bridge", type=Path, default=Path(".work/explorer-vscode-probe/ChrixExplorerBridge.exe"))
    ap.add_argument("--arch", default="amd64", choices=("arm64", "amd64"))
    ap.add_argument("--mode", default="jit", choices=("interp", "jit"))
    args = ap.parse_args()

    bundle = args.bundle.resolve(strict=True)
    bridge_exe = args.bridge.resolve(strict=True)
    chrix_exe = (bundle / "chrix.exe").resolve(strict=True)

    run_id = f"cf-{int(time.time())}"
    local_app = Path(os.environ["LOCALAPPDATA"])
    probe_root = local_app / "Chrix" / f"probe-live-{run_id}"
    chrix_home = probe_root / "home"
    backing_dir = probe_root / "backing"
    junc_dir = probe_root / "junc"
    probe_root.mkdir(parents=True, exist_ok=True)
    chrix_home.mkdir(parents=True, exist_ok=True)
    backing_dir.mkdir(parents=True, exist_ok=True)

    # Place sync root behind an NTFS Directory Junction so cfbridge canonicalization
    # (GetFinalPathNameByHandleW + VolumeSerialNumber) is exercised under non-admin Windows.
    mkj = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junc_dir), str(backing_dir)],
        capture_output=True, text=True, timeout=15,
    )
    if mkj.returncode != 0:
        raise RuntimeError(f"mklink /J failed: {mkj.stdout} {mkj.stderr}")
    (backing_dir / "sync").mkdir(parents=True, exist_ok=True)
    sync_root = junc_dir / "sync"

    env = dict(os.environ)
    env["CHRIX_HOME"] = str(chrix_home)
    env["CHRIX_RUNTIME"] = str(bundle / "worker")
    env["CHRIX_ASSETS"] = str(bundle / "assets" / ("amd64/manifest.json" if args.arch == "amd64" else "manifest.json"))

    env_name = "cfdemo"
    vm_proc = None
    bridge_proc = None
    rc_exit = 1
    try:
        r = run_cli(chrix_exe, env, "create", env_name, "restricted", "--arch", args.arch, "--offline")
        if r.returncode != 0:
            raise RuntimeError(f"create failed: {r.stderr}")

        vm_log_out = probe_root / "vm.out.log"
        vm_log_err = probe_root / "vm.err.log"
        vm_out_f = vm_log_out.open("w", encoding="utf-8")
        vm_err_f = vm_log_err.open("w", encoding="utf-8")
        vm_proc = subprocess.Popen(
            [str(chrix_exe), "start", env_name, args.mode, "--ram", "256"],
            env=env,
            stdin=subprocess.PIPE,
            stdout=vm_out_f,
            stderr=vm_err_f,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )

        boot_s = wait_vm_ready(chrix_exe, env, env_name, vm_proc)
        print(f"[vm] ready in {boot_s:.2f}s (arch={args.arch}, mode={args.mode})")

        setup_cmd = (
            "mkdir -p /root/workspace/nested /root/workspace/busy_mnt && "
            "printf 'hello-from-linux-guest\\n' > /root/workspace/readme.txt && "
            "printf 'nested-content-42\\n' > /root/workspace/nested/note.txt && "
            "ln -s /etc/passwd /root/workspace/evil_link && "
            "python3 -c \"open('/root/workspace/guest-big.bin','wb').write(b'G'*65536)\" && "
            "mount -t tmpfs tmpfs /root/workspace/busy_mnt"
        )
        r = run_cli(chrix_exe, env, "exec", env_name, setup_cmd)
        if r.returncode != 0:
            raise RuntimeError(f"guest setup failed: {r.stderr}")

        ready_file = probe_root / "bridge.ready"
        bridge_proc = subprocess.Popen(
            [
                str(bridge_exe),
                "--chrix", str(chrix_exe),
                "--env", env_name,
                "--chrix-home", str(chrix_home),
                "--runtime", str(bundle / "worker"),
                "--assets", env["CHRIX_ASSETS"],
                "--guest-root", "/root/workspace",
                "--sync-root", str(sync_root),
                "--ready-file", str(ready_file),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        t0 = time.monotonic()
        while not ready_file.exists():
            if bridge_proc.poll() is not None:
                out = bridge_proc.stdout.read() if bridge_proc.stdout else ""
                raise RuntimeError(f"bridge exited early ({bridge_proc.returncode}):\n{out}")
            if time.monotonic() - t0 > 20.0:
                raise TimeoutError("bridge did not become ready")
            time.sleep(0.1)
        print(f"[bridge] ready at {sync_root}")

        # 1. Verify directory listing via Windows Explorer Shell COM (`Shell.Application`) + symlink filtering!
        ps_shell = (
            "$sh = New-Object -ComObject Shell.Application; "
            f"$ns = $sh.NameSpace('{sync_root}'); "
            "$names = @($ns.Items() | ForEach-Object { $_.Name }) | Sort-Object; "
            "$names -join ','"
        )
        sh_res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_shell], capture_output=True, text=True, timeout=20)
        if sh_res.returncode != 0:
            raise RuntimeError(f"Shell.Application check failed: {sh_res.stderr}")
        items = sh_res.stdout.strip()
        print(f"[explorer-com] items in junction sync root: {items!r}")
        assert items == "busy_mnt,guest-big.bin,nested,readme.txt", (
            f"Expected 'busy_mnt,guest-big.bin,nested,readme.txt' (symlink hidden), got {items!r}"
        )
        assert not (sync_root / "evil_link").exists(), "Symlink should never be exposed into Explorer!"

        # 2. Verify lazy hydration (small nested file + >40 KiB streaming read)
        nested_win = sync_root / "nested" / "note.txt"
        cmd_read = subprocess.run(
            ["powershell", "-NoProfile", "-Command", f"[IO.File]::ReadAllText('{nested_win}')"],
            capture_output=True, text=True, timeout=20,
        )
        assert cmd_read.returncode == 0 and cmd_read.stdout.strip() == "nested-content-42", f"Unexpected nested read: {cmd_read.stdout!r} {cmd_read.stderr!r}"
        print("[win32-read] nested/note.txt hydrated cleanly:", repr(cmd_read.stdout.strip()))

        guest_big_win = sync_root / "guest-big.bin"
        big_read = guest_big_win.read_bytes()
        assert big_read == b"G" * 65536, f"Expected 65536 'G' bytes from streaming read, got len={len(big_read)}"
        print(f"[win32-read] guest-big.bin hydrated cleanly via Named Pipe stream ({len(big_read)} bytes)")

        # 3. Verify edit, create (inline <=20 KiB), and >20 KiB streaming write back to live Linux guest
        readme_win = sync_root / "readme.txt"
        cmd_edit = subprocess.run(
            ["powershell", "-NoProfile", "-Command", f"[IO.File]::WriteAllText('{readme_win}', \"edited-inside-windows-explorer-syncroot`nline2`n\")"],
            capture_output=True, text=True, timeout=20,
        )
        assert cmd_edit.returncode == 0, f"Win32 write failed: {cmd_edit.stderr}"

        created_win = sync_root / "from-windows.txt"
        cmd_create = subprocess.run(
            ["powershell", "-NoProfile", "-Command", f"[IO.File]::WriteAllText('{created_win}', 'created-on-windows-host')"],
            capture_output=True, text=True, timeout=20,
        )
        assert cmd_create.returncode == 0, f"Win32 create failed: {cmd_create.stderr}"

        big_win_payload = b"CHRIX-STREAM-WRITE-" * 3200  # 60,800 bytes (>20 KiB inline limit)
        big_win_sha = hashlib.sha256(big_win_payload).hexdigest()
        big_win_file = sync_root / "win-big.bin"
        big_win_file.write_bytes(big_win_payload)

        synced = False
        for _ in range(40):
            chk = run_cli(
                chrix_exe, env, "exec", env_name,
                "cat /root/workspace/readme.txt && echo '---' && cat /root/workspace/from-windows.txt && echo '---' && sha256sum /root/workspace/win-big.bin",
            )
            if (
                chk.returncode == 0
                and "edited-inside-windows-explorer-syncroot" in chk.stdout
                and "created-on-windows-host" in chk.stdout
                and big_win_sha in chk.stdout
            ):
                synced = True
                break
            time.sleep(0.25)
        assert synced, "Linux guest did not observe Windows edit/create/streaming write in time!"
        print(f"[guest-verify] Linux guest observed Windows edit + create + streaming write ({len(big_win_payload)} B, sha256={big_win_sha[:12]}...)")

        # 4. Verify positive Rename + Delete from Windows propagate cleanly to Linux guest
        rename_src = sync_root / "rename-src.txt"
        rename_src.write_text("move-me-across-dirs", encoding="utf-8")
        src_synced = False
        for _ in range(30):
            chk = run_cli(chrix_exe, env, "exec", env_name, "test -f /root/workspace/rename-src.txt && echo OK")
            if chk.returncode == 0 and "OK" in chk.stdout:
                src_synced = True
                break
            time.sleep(0.2)
        assert src_synced, "rename-src.txt did not sync to Linux guest!"

        mv_cmd = subprocess.run(
            ["powershell", "-NoProfile", "-Command", f"Move-Item '{rename_src}' '{sync_root / 'nested' / 'rename-dst.txt'}'"],
            capture_output=True, text=True, timeout=15,
        )
        assert mv_cmd.returncode == 0, f"Positive rename failed: {mv_cmd.stderr}"
        mv_ok = False
        for _ in range(30):
            chk = run_cli(chrix_exe, env, "exec", env_name, "test ! -e /root/workspace/rename-src.txt && cat /root/workspace/nested/rename-dst.txt")
            if chk.returncode == 0 and "move-me-across-dirs" in chk.stdout:
                mv_ok = True
                break
            time.sleep(0.2)
        assert mv_ok, "Linux guest did not observe renamed file!"

        del_cmd = subprocess.run(["powershell", "-NoProfile", "-Command", f"Remove-Item '{created_win}'"], capture_output=True, text=True, timeout=15)
        assert del_cmd.returncode == 0
        deleted_ok = False
        for _ in range(30):
            chk = run_cli(chrix_exe, env, "exec", env_name, "test ! -e /root/workspace/from-windows.txt && echo GONE")
            if chk.returncode == 0 and "GONE" in chk.stdout:
                deleted_ok = True
                break
            time.sleep(0.2)
        assert deleted_ok, "Linux guest still saw deleted file!"
        print("[guest-verify] Positive Rename + Delete propagation from Windows -> Linux verified!")

        # 5. Negative veto test (Fix #2): busy_mnt is an active tmpfs mountpoint -> guest returns EBUSY (409).
        # Cloud Files ACK must veto Win32 rename & delete so Windows and Linux remain consistent (zero split-brain).
        busy_win = sync_root / "busy_mnt"
        assert busy_win.is_dir(), "busy_mnt placeholder missing in sync root!"

        neg_mv = subprocess.run(
            ["powershell", "-NoProfile", "-Command", f"Move-Item '{busy_win}' '{sync_root / 'busy_moved'}'"],
            capture_output=True, text=True, timeout=15,
        )
        assert neg_mv.returncode != 0, "Expected Win32 Move-Item on busy guest mountpoint to be VETOED!"
        assert busy_win.exists() and not (sync_root / "busy_moved").exists(), "Split-brain after vetoed rename on Windows side!"

        neg_del = subprocess.run(
            ["powershell", "-NoProfile", "-Command", f"Remove-Item '{busy_win}'"],
            capture_output=True, text=True, timeout=15,
        )
        assert neg_del.returncode != 0, "Expected Win32 Remove-Item on busy guest mountpoint to be VETOED!"
        assert busy_win.exists(), "Split-brain: busy_mnt disappeared on Windows after guest delete failed!"

        chk_busy = run_cli(chrix_exe, env, "exec", env_name, "test -d /root/workspace/busy_mnt && echo STILL_THERE")
        assert chk_busy.returncode == 0 and "STILL_THERE" in chk_busy.stdout, "Linux guest lost busy_mnt!"
        print("[veto-verify] Negative Rename + Delete veto prevented split-brain on both Windows and Linux!")

        # 6. Shut down bridge cleanly and assert persistent channel stats (Fix #1)
        if bridge_proc.stdin:
            bridge_proc.stdin.write("quit\n")
            bridge_proc.stdin.flush()
        bridge_proc.wait(timeout=15)
        bridge_log = bridge_proc.stdout.read() if bridge_proc.stdout else ""
        bridge_proc = None
        print("--- bridge log ---")
        print(bridge_log)

        m = re.search(
            r"STATS processSpawns=(\d+) httpCalls=(\d+) streamReads=(\d+) streamWrites=(\d+) writeOps=(\d+) dupSkipped=(\d+)",
            bridge_log,
        )
        assert m is not None, f"Missing STATS line in bridge output!"
        spawns, http_calls, s_reads, s_writes, w_ops, dup_skip = (int(x) for x in m.groups())
        print(f"[stats] processSpawns={spawns} httpCalls={http_calls} streamReads={s_reads} streamWrites={s_writes} writeOps={w_ops} dupSkipped={dup_skip}")
        assert spawns == 0, f"Expected zero child process spawns, got {spawns}"
        assert http_calls > 0, f"Expected persistent HTTP calls > 0, got {http_calls}"
        assert s_reads >= 1, f"Expected streamReads >= 1 for >40 KiB read, got {s_reads}"
        assert s_writes >= 1, f"Expected streamWrites >= 1 for >20 KiB write, got {s_writes}"
        assert 4 <= w_ops <= 6, f"Expected deduplicated writeOps around 4 (readme, from-windows, win-big, rename-src), got {w_ops}"
        assert "STOPPED" in bridge_log
        rc_exit = 0
    finally:
        if bridge_proc is not None:
            try:
                if bridge_proc.stdin:
                    bridge_proc.stdin.write("quit\n")
                    bridge_proc.stdin.flush()
                bridge_proc.wait(timeout=10)
            except Exception:
                bridge_proc.kill()
            if bridge_proc.stdout:
                print("--- bridge log ---")
                print(bridge_proc.stdout.read())
        if vm_proc is not None:
            try:
                run_cli(chrix_exe, env, "exec", env_name, "umount /root/workspace/busy_mnt || true", timeout=10)
            except Exception:
                pass
            try:
                run_cli(chrix_exe, env, "stop", env_name, timeout=20)
            except Exception:
                pass
            try:
                vm_proc.wait(timeout=15)
            except Exception:
                vm_proc.kill()
        if junc_dir.exists():
            subprocess.run(["cmd", "/c", "rmdir", str(junc_dir)], capture_output=True)
        shutil.rmtree(probe_root, ignore_errors=True)
    return rc_exit


if __name__ == "__main__":
    raise SystemExit(main())
