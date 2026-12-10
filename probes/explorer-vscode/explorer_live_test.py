# SPDX-License-Identifier: GPL-2.0-or-later
"""End-to-end verification of driverless Windows Explorer access via Cloud Files API (cldapi.dll) against a live Chrix Linux VM."""
import argparse
import os
from pathlib import Path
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
    sync_root = probe_root / "sync"
    probe_root.mkdir(parents=True, exist_ok=True)
    chrix_home.mkdir(parents=True, exist_ok=True)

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
            "mkdir -p /root/workspace/nested && "
            "printf 'hello-from-linux-guest\\n' > /root/workspace/readme.txt && "
            "printf 'nested-content-42\\n' > /root/workspace/nested/note.txt && "
            "ln -s /etc/passwd /root/workspace/evil_link"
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
        print(f"[explorer-com] items in sync root: {items!r}")
        assert items == "nested,readme.txt", f"Expected 'nested,readme.txt' (symlink hidden), got {items!r}"
        assert not (sync_root / "evil_link").exists(), "Symlink should never be exposed into Explorer!"

        # 2. Verify lazy hydration from external Windows child process (nested file & root file)
        nested_win = sync_root / "nested" / "note.txt"
        cmd_read = subprocess.run(
            ["powershell", "-NoProfile", "-Command", f"[IO.File]::ReadAllText('{nested_win}')"],
            capture_output=True, text=True, timeout=20,
        )
        assert cmd_read.returncode == 0 and cmd_read.stdout.strip() == "nested-content-42", f"Unexpected nested read: {cmd_read.stdout!r} {cmd_read.stderr!r}"
        print("[win32-read] nested/note.txt hydrated cleanly:", repr(cmd_read.stdout.strip()))

        # 3. Verify edit on Windows writes back into the live Linux guest automatically
        readme_win = sync_root / "readme.txt"
        edited_text = "edited-inside-windows-explorer-syncroot\nline2\n"
        cmd_edit = subprocess.run(
            ["powershell", "-NoProfile", "-Command", f"[IO.File]::WriteAllText('{readme_win}', \"edited-inside-windows-explorer-syncroot`nline2`n\")"],
            capture_output=True, text=True, timeout=20,
        )
        assert cmd_edit.returncode == 0, f"Win32 write failed: {cmd_edit.stderr}"

        # Also create a brand-new file from Windows side!
        created_win = sync_root / "from-windows.txt"
        cmd_create = subprocess.run(
            ["powershell", "-NoProfile", "-Command", f"[IO.File]::WriteAllText('{created_win}', 'created-on-windows-host')"],
            capture_output=True, text=True, timeout=20,
        )
        assert cmd_create.returncode == 0, f"Win32 create failed: {cmd_create.stderr}"

        # Poll Linux guest until synced (usually ~100-500 ms)
        synced = False
        for _ in range(40):
            chk = run_cli(chrix_exe, env, "exec", env_name, "cat /root/workspace/readme.txt && echo '---' && cat /root/workspace/from-windows.txt")
            if chk.returncode == 0 and "edited-inside-windows-explorer-syncroot" in chk.stdout and "created-on-windows-host" in chk.stdout:
                synced = True
                break
            time.sleep(0.25)
        assert synced, "Linux guest did not observe Windows edit/create in time!"
        print("[guest-verify] Linux guest observed Windows edit + new file cleanly!")

        # 4. Verify delete from Windows propagates cleanly to Linux guest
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
        print("[guest-verify] Delete propagation from Windows -> Linux verified!")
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
                run_cli(chrix_exe, env, "stop", env_name, timeout=20)
            except Exception:
                pass
            try:
                vm_proc.wait(timeout=15)
            except Exception:
                vm_proc.kill()
        shutil.rmtree(probe_root, ignore_errors=True)
    return rc_exit


if __name__ == "__main__":
    raise SystemExit(main())
