#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Verification gate for ADR-0013: Dev Drive-first auto-selection, unified resident Explorer mount
(`ProjFS` primary + `PRE_DELETE`/`PRE_RENAME` veto, `Cloud Files` NTFS fallback + junction canonical
path + `ACK` veto), and `setup-admin` per-volume `PrjFlt` allowlist planning."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]


def run_cli(cli: Path, env: dict, *args: str, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    r = subprocess.run(
        [str(cli), *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if check and r.returncode != 0:
        raise RuntimeError(f"chrix {' '.join(args)} failed rc={r.returncode}\nSTDOUT:{r.stdout}\nSTDERR:{r.stderr}")
    return r


def wait_vm_ready(cli: Path, env: dict, name: str, proc: subprocess.Popen, deadline_sec: float = 90.0) -> float:
    t0 = time.monotonic()
    while time.monotonic() - t0 < deadline_sec:
        if proc.poll() is not None:
            raise RuntimeError(f"VM exited prematurely ({proc.returncode})")
        try:
            r = run_cli(cli, env, "exec", name, "printf READY", "--timeout", "5", check=False, timeout=22)
            if r.returncode == 0 and r.stdout == "READY":
                return time.monotonic() - t0
        except subprocess.TimeoutExpired:
            pass
        time.sleep(0.25)
    raise TimeoutError(f"VM {name} did not become ready within {deadline_sec}s")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, default=ROOT / ".work/w25-runtime")
    default_assets = ROOT / ".work/tier1-20261210/portable-bundle/assets/amd64/manifest.json"
    if not default_assets.is_file():
        default_assets = ROOT / ".work/native-amd64-20261208/locked-workbench/manifest.json"
    ap.add_argument("--assets", type=Path, default=default_assets)
    args = ap.parse_args()

    rt = args.runtime.resolve(strict=True)
    cli = (rt / "chrix.exe").resolve(strict=True)
    worker = (rt / "worker").resolve(strict=True)
    assets = args.assets.resolve(strict=True)

    # 1. Verify default home selection (Dev Drive auto if present, else NTFS fallback) without CHRIX_HOME.
    clean_env = dict(os.environ)
    clean_env.pop("CHRIX_HOME", None)
    clean_env.pop("CHRIX_NO_AUTO_DEVDRIVE", None)
    clean_env["CHRIX_RUNTIME"] = str(worker)
    clean_env["CHRIX_ASSETS"] = str(assets)
    auto_info = json.loads(run_cli(cli, clean_env, "host-info").stdout)
    assert auto_info["PreferredExplorerBackend"] in ("projfs", "cloudfiles")
    if auto_info.get("DevDriveAutoRoot"):
        assert auto_info["HomeSource"] == "devdrive-auto"
        assert auto_info["HasReFsHome"] is True
        print(f"[PASS] Auto home selected mounted Dev Drive: {auto_info['HomePath']}")
    else:
        assert auto_info["HomeSource"] == "ntfs-fallback"
        print(f"[PASS] No writable Dev Drive mounted -> clean NTFS fallback: {auto_info['HomePath']}")

    # Explicit CHRIX_NO_AUTO_DEVDRIVE=1 always yields ntfs-fallback when CHRIX_HOME is unset.
    no_dd_env = {**clean_env, "CHRIX_NO_AUTO_DEVDRIVE": "1"}
    fb_info = json.loads(run_cli(cli, no_dd_env, "host-info").stdout)
    assert fb_info["HomeSource"] == "ntfs-fallback"
    print("[PASS] CHRIX_NO_AUTO_DEVDRIVE=1 deterministic NTFS fallback verified")

    # 2. Verify setup-admin dry-run advertises PrjFlt allowlist for Dev Drive.
    plan = json.loads(run_cli(cli, clean_env, "setup-admin", "--dry-run", "--all").stdout)
    steps = {a["step"]: a for a in plan["plannedActions"]}
    assert steps["devdrive-create-refs-vhdx"]["projFsFilterAllowlist"] == ["PrjFlt", "WdFilter"]
    assert steps["enable-client-projfs"]["devDriveFilterAllowlist"] == ["PrjFlt", "WdFilter"]
    print("[PASS] setup-admin dry-run advertises per-volume PrjFlt + WdFilter allowlist")

    # 3. Live VM + unified `chrix mount` verification across BOTH `auto` (ProjFS) and `cloudfiles` (NTFS junction)
    work_dir = Path(tempfile.mkdtemp(prefix="dd-mnt-", dir=os.environ.get("LOCALAPPDATA") + "\\Temp"))
    env = {
        **clean_env,
        "CHRIX_HOME": str(work_dir / "home"),
        "CHRIX_MOUNT_ROOT": str(work_dir / "mnt"),
    }
    env_name = "ddtest"
    vm_proc = None
    junc_dir = work_dir / "junc"
    backing_dir = work_dir / "backing"
    backing_dir.mkdir(parents=True, exist_ok=True)
    (backing_dir / "cfroot").mkdir(parents=True, exist_ok=True)
    subprocess.run(["cmd", "/c", "mklink", "/J", str(junc_dir), str(backing_dir)], check=True, capture_output=True)
    cf_root = junc_dir / "cfroot"

    try:
        run_cli(cli, env, "create", env_name, "restricted", "--arch", "amd64", "--offline")
        log_f = (work_dir / "vm.log").open("wb")
        vm_proc = subprocess.Popen(
            [str(cli), "start", env_name, "jit", "--init", "chrix", "--ram", "256"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log_f,
            stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        boot_s = wait_vm_ready(cli, env, env_name, vm_proc)
        print(f"[vm] booted in {boot_s:.2f}s")

        big_guest = b"GUEST-STREAM-" * 6000  # 78,000 B
        big_guest_sha = hashlib.sha256(big_guest).hexdigest()
        env["CHRIX_MOUNT_VERBOSE"] = "1"
        run_cli(
            cli, env, "exec", env_name,
            "mkdir -p /root/workspace/sub /root/workspace/busy_mnt && "
            "printf 'hello-unified\\n' > /root/workspace/hello.txt && "
            "printf 'sub-item-77' > /root/workspace/sub/item.txt && "
            "ln -sf /etc/passwd /root/workspace/evil_link && "
            "python3 -c \"open('/root/workspace/big.bin','wb').write(b'GUEST-STREAM-'*6000)\" && "
            "mount -t tmpfs tmpfs /root/workspace/busy_mnt",
        )
        print("[step] guest setup complete", flush=True)

        # 3a. Unified `chrix mount` with --backend auto (must choose ProjFS here!)
        if auto_info["IsProjFsRunning"]:
            print("[step] calling chrix mount (auto)...", flush=True)
            mnt_res = json.loads(run_cli(cli, env, "mount", env_name, "--guest-root", "/root/workspace").stdout)
            print(f"[step] mounted: {mnt_res}", flush=True)
            assert mnt_res["mounted"] is True and mnt_res["backend"] == "projfs", f"unexpected mount result: {mnt_res}"
            sync_root = Path(mnt_res.get("syncRoot") or mnt_res["SyncRoot"])
            assert Path(mnt_res["workspace"]).is_file(), "missing generated .code-workspace"

            print("[step] os.listdir...", flush=True)
            t0 = time.perf_counter()
            items = sorted(os.listdir(sync_root))
            enum_ms = (time.perf_counter() - t0) * 1000.0
            print(f"[step] os.listdir -> {items} ({enum_ms:.1f}ms)", flush=True)
            assert items == ["big.bin", "busy_mnt", "hello.txt", "sub"], f"bad ProjFS entries: {items}"
            assert not (sync_root / "evil_link").exists()

            # Read range-streamed big file + small nested file
            print("[step] reading files...", flush=True)
            t1 = time.perf_counter()
            assert (sync_root / "hello.txt").read_text(encoding="utf-8") == "hello-unified\n"
            assert (sync_root / "sub" / "item.txt").read_text(encoding="utf-8") == "sub-item-77"
            got_big = (sync_root / "big.bin").read_bytes()
            read_ms = (time.perf_counter() - t1) * 1000.0
            assert hashlib.sha256(got_big).hexdigest() == big_guest_sha
            print(f"[PASS] chrix mount (backend=projfs resident): enum={enum_ms:.1f}ms read(78KB+small)={read_ms:.1f}ms", flush=True)

            # Write + Rename + Positive Delete
            (sync_root / "win-note.txt").write_text("from-projfs-mount", encoding="utf-8")
            ok_w = False
            for _ in range(30):
                r = run_cli(cli, env, "exec", env_name, "cat /root/workspace/win-note.txt 2>/dev/null || true", check=False)
                if "from-projfs-mount" in r.stdout:
                    ok_w = True
                    break
                time.sleep(0.15)
            assert ok_w, "ProjFS resident write did not reach guest"

            mv_ok = subprocess.run(
                ["powershell", "-NoProfile", "-Command", f"Move-Item '{sync_root / 'win-note.txt'}' '{sync_root / 'sub' / 'moved.txt'}'"],
                capture_output=True, text=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW,
            )
            assert mv_ok.returncode == 0, mv_ok.stderr
            ok_mv = False
            for _ in range(25):
                r = run_cli(cli, env, "exec", env_name, "test ! -e /root/workspace/win-note.txt && cat /root/workspace/sub/moved.txt", check=False)
                if r.returncode == 0 and "from-projfs-mount" in r.stdout:
                    ok_mv = True
                    break
                time.sleep(0.15)
            assert ok_mv, "ProjFS rename did not sync cleanly"

            # Negative veto on active tmpfs mountpoint (`busy_mnt`) via PRE_RENAME and PRE_DELETE!
            neg_mv = subprocess.run(
                ["powershell", "-NoProfile", "-Command", f"Move-Item '{sync_root / 'busy_mnt'}' '{sync_root / 'busy_moved'}'"],
                capture_output=True, text=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW,
            )
            assert neg_mv.returncode != 0, "Expected ProjFS PRE_RENAME veto on busy_mnt!"
            assert (sync_root / "busy_mnt").exists() and not (sync_root / "busy_moved").exists()

            neg_del = subprocess.run(
                ["powershell", "-NoProfile", "-Command", f"Remove-Item '{sync_root / 'busy_mnt'}'"],
                capture_output=True, text=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW,
            )
            assert neg_del.returncode != 0, "Expected ProjFS PRE_DELETE veto on busy_mnt!"
            assert (sync_root / "busy_mnt").exists()
            assert "STILL" in run_cli(cli, env, "exec", env_name, "test -d /root/workspace/busy_mnt && echo STILL").stdout

            (sync_root / "sub" / "moved.txt").unlink()
            run_cli(cli, env, "unmount", env_name)
            print("[PASS] ProjFS PRE_RENAME & PRE_DELETE synchronous vetoes prevented split-brain cleanly")

        # 3b. Hardened `chrix mount --backend cloudfiles` over NTFS Directory Junction
        if auto_info["IsCloudFilesAvailable"]:
            cf_res = json.loads(
                run_cli(cli, env, "mount", env_name, "--backend", "cloudfiles", "--guest-root", "/root/workspace", "--root", str(cf_root)).stdout
            )
            assert cf_res["mounted"] is True and cf_res["backend"] == "cloudfiles"
            assert sorted(os.listdir(cf_root)) == ["big.bin", "busy_mnt", "hello.txt", "sub"]
            assert not (cf_root / "evil_link").exists()
            assert (cf_root / "sub" / "item.txt").read_text(encoding="utf-8") == "sub-item-77"

            # Negative veto over hardened native/cloudfiles/cfbridge.cpp behind junction!
            cf_neg_mv = subprocess.run(
                ["powershell", "-NoProfile", "-Command", f"Move-Item '{cf_root / 'busy_mnt'}' '{cf_root / 'busy_moved'}'"],
                capture_output=True, text=True, timeout=25, creationflags=subprocess.CREATE_NO_WINDOW,
            )
            assert cf_neg_mv.returncode != 0, "Expected CloudFiles AckRename veto behind junction!"
            assert (cf_root / "busy_mnt").exists() and not (cf_root / "busy_moved").exists()

            cf_neg_del = subprocess.run(
                ["powershell", "-NoProfile", "-Command", f"Remove-Item '{cf_root / 'busy_mnt'}'"],
                capture_output=True, text=True, timeout=25, creationflags=subprocess.CREATE_NO_WINDOW,
            )
            assert cf_neg_del.returncode != 0, "Expected CloudFiles AckDelete veto behind junction!"
            assert (cf_root / "busy_mnt").exists()

            run_cli(cli, env, "unmount", env_name)
            print("[PASS] Hardened Cloud Files fallback passed over NTFS junction with AckRename/AckDelete veto")

        return 0
    finally:
        try:
            run_cli(cli, env, "unmount", env_name, check=False, timeout=15)
        except Exception:
            pass
        try:
            log_p = work_dir / "home" / ".mounts" / f"{env_name}.log"
            if log_p.is_file():
                print("--- ddtest.log ---")
                print(log_p.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            pass
        if vm_proc is not None:
            try:
                run_cli(cli, env, "exec", env_name, "umount /root/workspace/busy_mnt || true", check=False, timeout=10)
            except Exception:
                pass
            try:
                run_cli(cli, env, "stop", env_name, check=False, timeout=20)
            except Exception:
                pass
            try:
                vm_proc.wait(timeout=15)
            except Exception:
                vm_proc.kill()
        if junc_dir.exists():
            subprocess.run(["cmd", "/c", "rmdir", str(junc_dir)], capture_output=True)
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
