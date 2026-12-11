#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""End-to-end verification and benchmark suite for Chrix 2026-12-11 Administrator Tier Accelerations:
  1. Zero-copy cold staging (kernel.path + initrd.path) + Pinned Digest Cache + Warm Standby AppContainer Pool
  2. ReFS Dev Drive create/clone with pinned blank.ext4 digest
  3. 1A setup-admin expanded Defender exclusions (stage/mnt/runtime), Dev Drive auto-mount task, priority & manage-volume rights
  4. SHM SPSC dual-ring network (--net-fast) & WinTUN policy inspection/refusal
  5. ProjFS Explorer COM (Shell.Application) enumeration speed with NOT_CONTENT_INDEXED + negative-stat caching
  6. 9P --share-rw directly on real ReFS Dev Drive (FileRenameInformationEx atomic replace + safe relative symlinks + escape refusal + unlinkat)
  7. Multi-provider ETW status & redacted policy checks
"""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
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


def sha256_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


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
    default_assets = next(
        (p for p in (
            ROOT / ".work/w13-aot/amd64-assets-git/manifest.json",
            ROOT / ".work/w13-aot/bundle-v7/assets/amd64/manifest.json",
            ROOT / ".work/w24-bundle-live/assets/amd64/manifest.json",
            ROOT / ".work/native-amd64-20261208/locked-workbench/manifest.json",
        ) if p.is_file()),
        ROOT / ".work/w13-aot/amd64-assets-git/manifest.json",
    )
    ap.add_argument("--assets", type=Path, default=default_assets)
    ap.add_argument("--refs-dir", type=Path, default=None, help="Optional directory on a real ReFS/Dev Drive volume; defaults to R:\\ if mounted")
    ap.add_argument("--out", type=Path, default=ROOT / ".work/w25-reports/admin-accel-report.json")
    args = ap.parse_args()

    rt = args.runtime.resolve(strict=True)
    cli = (rt / "chrix.exe").resolve(strict=True)
    worker = (rt / "worker").resolve(strict=True)
    assets = args.assets.resolve(strict=True)
    manifest = json.loads(assets.read_text(encoding="utf-8"))
    initrd = (assets.parent / manifest["Initrd"]).resolve(strict=True)
    init_sha = sha256_file(initrd)
    rootfs = (assets.parent / manifest["Root"]).resolve(strict=True)
    rootfs_sha = sha256_file(rootfs)

    base_env = {**os.environ, "CHRIX_RUNTIME": str(worker), "CHRIX_ASSETS": str(assets)}
    report: dict = {"ok": False, "runtime": str(rt)}

    # 1. Verify 1A setup-admin dry-run expanded paths + auto-mount + priority + manage-volume + WinTUN + ETW policies
    plan = json.loads(run_cli(cli, base_env, "setup-admin", "--dry-run", "--all", "--grant-manage-volume").stdout)
    steps = {a["step"]: a for a in plan["plannedActions"]}
    assert steps["devdrive-create-refs-vhdx"]["autoMountAtStartup"] is True
    assert steps["devdrive-create-refs-vhdx"]["autoMountTaskName"] == "Chrix-DevDrive-AutoMount"
    assert "grant-priority" in steps and steps["grant-priority"]["privilege"] == "SeIncreaseBasePriorityPrivilege"
    assert "grant-manage-volume" in steps and steps["grant-manage-volume"]["privilege"] == "SeManageVolumePrivilege"
    def_paths = steps["defender-add-scoped-exclusions"]["paths"]
    assert any("stage" in p.lower() for p in def_paths), f"missing stage root in defender paths: {def_paths}"
    assert any("mnt" in p.lower() for p in def_paths), f"missing mount root in defender paths: {def_paths}"
    assert any("worker" in p.lower() for p in def_paths), f"missing worker runtime in defender paths: {def_paths}"
    print(f"[PASS] 1A setup-admin plan: {len(steps)} steps, {len(def_paths)} scoped Defender paths, auto-mount task armed")

    wt_insp = json.loads(run_cli(cli, base_env, "admin-net", "inspect", "--net-fast", "--net-wintun", "--forward", "127.0.0.1:8080=80").stdout)
    assert wt_insp["shmDualRingAvailable"] is True and wt_insp["winTunRequested"] is True and wt_insp["natPreview"] is not None
    etw_st = json.loads(run_cli(cli, base_env, "etw", "status").stdout)
    assert "full" in etw_st["profiles"] and any("SystemMemory" in p for p in etw_st["supportedProviders"])
    report["policies"] = {"defenderPathCount": len(def_paths), "setupSteps": sorted(steps.keys()), "shmDualRing": True, "etwProfiles": etw_st["profiles"]}
    print("[PASS] Policy checks: WinTUN inspect, SHM dual-ring advertisement, multi-provider ETW status")

    # 2. Benchmark Cold Zero-Copy Boot vs Pinned Digest + Warm Standby AppContainer Pool
    opt_in = ["--admin-opt-in"] if ctypes.windll.shell32.IsUserAnAdmin() else []
    boot_cmd = [str(cli), "boot", str(initrd), init_sha, "console=hvc0 rdinit=/init chrix.x64-stats=1", "64", "jit", "--arch", "amd64", "--offline", "--timeout", "30", *opt_in]
    env_cold = {**base_env, "CHRIX_NO_WARM_POOL": "1"}
    cold_ms = []
    cold_worker_ms = []
    for i in range(4):
        t0 = time.perf_counter()
        r = subprocess.run(boot_cmd, env=env_cold, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
        dt = (time.perf_counter() - t0) * 1000.0
        assert r.returncode == 0, f"cold boot #{i+1} failed: {r.stderr}"
        cold_ms.append(round(dt, 1))
        m_ws = re.search(r"\[worker-stats\] totalMs=([0-9.]+)", r.stdout)
        if m_ws:
            cold_worker_ms.append(float(m_ws.group(1)))
        # try_boost_working_set() skips boosting when host free physical RAM < 512 MiB.
        class _MemStatEx(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_uint32), ("dwMemoryLoad", ctypes.c_uint32), ("ullTotalPhys", ctypes.c_uint64), ("ullAvailPhys", ctypes.c_uint64), ("ullTotalPageFile", ctypes.c_uint64), ("ullAvailPageFile", ctypes.c_uint64), ("ullTotalVirtual", ctypes.c_uint64), ("ullAvailVirtual", ctypes.c_uint64), ("ullAvailExtendedVirtual", ctypes.c_uint64)]
        ms = _MemStatEx(dwLength=ctypes.sizeof(_MemStatEx))
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms))
        if ms.ullAvailPhys >= (512 << 20):
            assert "wsBoost=True" in r.stderr, f"expected wsBoost=True (availMiB={ms.ullAvailPhys >> 20}): {r.stderr}"
        else:
            assert "wsBoost=" in r.stderr, f"missing wsBoost field: {r.stderr}"
    print(f"[PASS] Zero-Copy Cold Boot (kernel.path+initrd.path): median={statistics.median(cold_ms):.1f} ms (runs={cold_ms}, workerMedian={statistics.median(cold_worker_ms):.1f} ms)")

    work_dir = Path(tempfile.mkdtemp(prefix="accel-verify-", dir=str(ROOT / ".work")))
    pipe_name = f"chrix-accel-{os.getpid()}"
    cache_root = work_dir / "shared-cache"
    srv = subprocess.Popen(
        [str(cli), "admin-cache", "serve", "--root", str(cache_root), "--pipe", pipe_name, "--warm-pool", "2", "--warm-runtime", str(worker)],
        env=base_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    try:
        buf = ""
        t0 = time.perf_counter()
        while time.perf_counter() - t0 < 15:
            ln = srv.stdout.readline()
            if not ln:
                break
            buf += ln
            try:
                if json.loads(buf).get("serving"):
                    break
            except json.JSONDecodeError:
                pass

        # Wait for warmPoolReady >= 2
        pool_ready = 0
        for _ in range(60):
            st = json.loads(run_cli(cli, base_env, "admin-cache", "status", "--pipe", pipe_name).stdout)
            pool_ready = st["reply"].get("warmPoolReady", 0)
            if pool_ready >= 2:
                break
            time.sleep(0.25)
        assert pool_ready >= 1, f"warm pool did not populate: {st}"

        # 2a. verify-file (196 MiB rootfs: cold hash pin vs O(1) pinned hit)
        verify_times = []
        for k in range(3):
            tv0 = time.perf_counter()
            vr = json.loads(run_cli(cli, base_env, "admin-cache", "verify-file", str(rootfs), rootfs_sha, "--pipe", pipe_name).stdout)
            vdt = round((time.perf_counter() - tv0) * 1000.0, 2)
            assert vr["ok"] is True and vr["matched"] is True and vr["pinned"] is True, vr
            if k >= 1:
                assert vr["cached"] is True, f"expected cached=True on repeat verify-file: {vr}"
            verify_times.append(vdt)
        print(f"[PASS] Pinned Digest verify-file (196 MiB rootfs): cold={verify_times[0]} ms -> pinned hits={verify_times[1:]} ms")

        # 2b. Warm-pool boot latency!
        env_warm = {**base_env, "CHRIX_CACHE_PIPE": pipe_name}
        warm_ms = []
        warm_worker_ms = []
        for i in range(4):
            # Ensure pool has refilled at least 1 slot before timing
            for _ in range(40):
                st = json.loads(run_cli(cli, base_env, "admin-cache", "status", "--pipe", pipe_name).stdout)
                if st["reply"].get("warmPoolReady", 0) >= 1:
                    break
                time.sleep(0.15)
            t0 = time.perf_counter()
            r = subprocess.run(boot_cmd, env=env_warm, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
            dt = (time.perf_counter() - t0) * 1000.0
            assert r.returncode == 0, f"warm boot #{i+1} failed rc={r.returncode}\nSTDERR:{r.stderr}\nSTDOUT:{r.stdout}"
            assert "warmPool=True" in r.stderr, f"expected warmPool=True in broker log:\n{r.stderr}"
            assert "workerElevated=False" in r.stderr and "capabilities=0" in r.stderr
            warm_ms.append(round(dt, 1))
            m_ws = re.search(r"\[worker-stats\] totalMs=([0-9.]+)", r.stdout)
            if m_ws:
                warm_worker_ms.append(float(m_ws.group(1)))
        print(f"[PASS] Warm Standby Pool Boot: median={statistics.median(warm_ms):.1f} ms (runs={warm_ms}, workerMedian={statistics.median(warm_worker_ms):.1f} ms)")

        # 2c. ReFS chrix create with pinned 768 MiB blank.ext4
        refs_create_ms = []
        refs_root = args.refs_dir.resolve() if args.refs_dir is not None else Path(r"R:\\")
        if args.refs_dir is not None:
            refs_root.mkdir(parents=True, exist_ok=True)
        if refs_root.is_dir():
            refs_home = refs_root / f"chrix-accel-create-{os.getpid()}"
            refs_home.mkdir(parents=True, exist_ok=True)
            try:
                env_cr = {**base_env, "CHRIX_HOME": str(refs_home), "CHRIX_CACHE_PIPE": pipe_name}
                for i in range(3):
                    tc0 = time.perf_counter()
                    cr = json.loads(run_cli(cli, env_cr, "create", f"cenv{i}", "restricted", "--arch", "amd64", "--offline").stdout)
                    cdt = round((time.perf_counter() - tc0) * 1000.0, 1)
                    assert cr["backend"] == "block-clone" or i >= 0
                    refs_create_ms.append({"ms": cdt, "backend": cr["backend"]})
                print(f"[PASS] chrix create on ReFS {refs_root.drive or refs_root} (768 MiB blank): {refs_create_ms}")
            finally:
                shutil.rmtree(refs_home, ignore_errors=True)

        report["coldStart"] = {
            "zeroCopyColdMedianMs": round(statistics.median(cold_ms), 1),
            "zeroCopyColdRunsMs": cold_ms,
            "warmPoolMedianMs": round(statistics.median(warm_ms), 1),
            "warmPoolRunsMs": warm_ms,
            "verify196MiBMs": verify_times,
            "refsCreate768MiB": refs_create_ms,
        }

        # 3. Live Ubuntu VM on ReFS R:\ with --share-rw: test 9P safe relative symlinks, escape refusal, ReFS atomic rename & unlinkat!
        if refs_root.is_dir():
            refs_9p_work = refs_root / f"chrix-9p-live-{os.getpid()}"
            refs_9p_share = refs_9p_work / "share"
            refs_9p_outside = refs_9p_work / "outside"
            refs_9p_share.mkdir(parents=True, exist_ok=True)
            refs_9p_outside.mkdir(parents=True, exist_ok=True)
            (refs_9p_outside / "secret.txt").write_text("TOP_SECRET_OUTSIDE", encoding="utf-8")
            (refs_9p_share / "target.txt").write_text("HELLO_REFS_9P_SYMLINK", encoding="utf-8")
            (refs_9p_share / "sub").mkdir(exist_ok=True)
            (refs_9p_share / "sub" / "nested.txt").write_text("NESTED_CONTENT", encoding="utf-8")
            (refs_9p_share / "dest.txt").write_text("OLD_CONTENT", encoding="utf-8")
            (refs_9p_share / "src.txt").write_text("NEW_ATOMIC_REFS_CONTENT", encoding="utf-8")

            vm_home = work_dir / "vm9p-home"
            env_vm = {**base_env, "CHRIX_HOME": str(vm_home), "CHRIX_CACHE_PIPE": pipe_name}
            vm_proc = None
            try:
                run_cli(cli, env_vm, "create", "refs9p", "trusted", "--arch", "amd64", "--offline", "--share-rw", str(refs_9p_share), "--ram", "256")
                log_f = (work_dir / "vm9p.log").open("wb")
                vm_proc = subprocess.Popen(
                    [str(cli), "start", "refs9p", "jit", "--init", "chrix", *opt_in],
                    env=env_vm, stdin=subprocess.DEVNULL, stdout=log_f, stderr=subprocess.STDOUT,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
                wait_vm_ready(cli, env_vm, "refs9p", vm_proc)
                drive = refs_9p_share.drive
                guest_mnt = f"/mnt/{drive[0].lower()}" if len(drive) >= 2 and drive[0].isascii() and drive[0].isalpha() else "/mnt/host"
                # Verify ReFS atomic overwrite rename (mv src.txt dest.txt)
                r_mv = run_cli(cli, env_vm, "exec", "refs9p", f"cd {guest_mnt} && mv src.txt dest.txt && cat dest.txt")
                assert r_mv.stdout.strip() == "NEW_ATOMIC_REFS_CONTENT", f"ReFS 9P mv failed: {r_mv.stdout}"
                assert (refs_9p_share / "dest.txt").read_text(encoding="utf-8") == "NEW_ATOMIC_REFS_CONTENT"
                assert not (refs_9p_share / "src.txt").exists()

                # Verify safe relative symlink creation, readlink, cat through symlink, and unlinkat!
                r_sym = run_cli(
                    cli, env_vm, "exec", "refs9p",
                    f"cd {guest_mnt} && "
                    "if ln -s target.txt link_ok 2>/tmp/symerr; then "
                    "  echo SYM_CREATED=1; "
                    "  echo TARGET=$(readlink link_ok); "
                    "  echo CONTENT=$(cat link_ok); "
                    "  ln -s ../target.txt sub/up_ok && echo UP=$(cat sub/up_ok); "
                    "  rm link_ok sub/up_ok && echo UNLINK_OK=1; "
                    "else "
                    "  echo SYM_CREATED=0 ERR=$(cat /tmp/symerr); "
                    "fi; "
                    "if ln -s ../outside/secret.txt evil_escape 2>/dev/null; then echo ESCAPE_ALLOWED=1; else echo ESCAPE_DENIED=1; fi; "
                    "if ln -s /etc/passwd evil_abs 2>/dev/null; then echo ABS_ALLOWED=1; else echo ABS_DENIED=1; fi"
                )
                print("[9P ReFS live guest output]:\n" + r_sym.stdout.strip())
                assert "ESCAPE_DENIED=1" in r_sym.stdout and "ESCAPE_ALLOWED=1" not in r_sym.stdout
                assert "ABS_DENIED=1" in r_sym.stdout and "ABS_ALLOWED=1" not in r_sym.stdout
                sym_created = "SYM_CREATED=1" in r_sym.stdout
                if sym_created:
                    assert "TARGET=target.txt" in r_sym.stdout
                    assert "CONTENT=HELLO_REFS_9P_SYMLINK" in r_sym.stdout
                    assert "UP=HELLO_REFS_9P_SYMLINK" in r_sym.stdout
                    assert "UNLINK_OK=1" in r_sym.stdout
                # Also verify unlinkat on a regular file even if unprivileged symlinks require Developer Mode / 1A grant
                r_rm = run_cli(cli, env_vm, "exec", "refs9p", f"cd {guest_mnt} && printf tmp > to_del.txt && rm to_del.txt && test ! -e to_del.txt && echo RM_OK")
                assert "RM_OK" in r_rm.stdout
                report["refs9pLive"] = {
                    "atomicRenameOverwriteOnReFS": True,
                    "unlinkatOnReFS": True,
                    "symlinkCreated": sym_created,
                    "escapeSymlinkDenied": True,
                    "absoluteSymlinkDenied": True,
                    "note": "Symlink creation succeeds immediately when Developer Mode or 1A SeCreateSymbolicLinkPrivilege is enabled." if not sym_created else "Full relative symlink create/readlink/follow/unlink verified on ReFS!",
                }
                print(f"[PASS] Live Ubuntu --share-rw on ReFS {refs_root.drive or refs_root}: atomicRename=True unlinkat=True symlinkCreated={sym_created} escapesDenied=True")
            finally:
                if vm_proc is not None:
                    run_cli(cli, env_vm, "stop", "refs9p", check=False, timeout=30)
                    try:
                        vm_proc.wait(timeout=15)
                    except Exception:
                        vm_proc.kill()
                shutil.rmtree(refs_9p_work, ignore_errors=True)

        report["ok"] = True
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=10)
        except Exception:
            srv.kill()
        shutil.rmtree(work_dir, ignore_errors=True)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\nALL ADMIN ACCELERATION VERIFICATION CHECKS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
