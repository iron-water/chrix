#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""W2.3 Stopped template disk, warmed read-only cache, and Workspace.Fork() benchmark & gate.

Exercises:
1. Pre-installed stopped template creation (`chrix template save`) & metadata verification.
2. Live-environment fork/template-save refusal (exclusive lease enforcement).
3. Multi-round `chrix template fork` and `chrix fork` latency & sparse-allocation benchmark
   (ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE` block-clone when on ReFS; sparse-aware NTFS fast copy
   when on NTFS, preserving identical logical length & SHA-256).
4. Child boot, pre-installed dependency verification, child divergence isolation (template and
   sibling SHA-256 unchanged), and read-only warmed `--cache` mount enforcement.
"""
import argparse
import ctypes
import hashlib
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def filesystem(path: Path) -> str:
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    root = ctypes.create_unicode_buffer(32768)
    fs = ctypes.create_unicode_buffer(64)
    if not kernel.GetVolumePathNameW(str(path), root, len(root)) or not kernel.GetVolumeInformationW(
        root.value, None, 0, None, None, None, fs, len(fs)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    return fs.value


def compressed_file_size(path: Path) -> int:
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCompressedFileSizeW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
    kernel.GetCompressedFileSizeW.restype = ctypes.c_uint32
    hi = ctypes.c_uint32(0)
    lo = kernel.GetCompressedFileSizeW(str(path), ctypes.byref(hi))
    if lo == 0xFFFFFFFF and ctypes.get_last_error() != 0:
        raise ctypes.WinError(ctypes.get_last_error())
    return (hi.value << 32) | lo


def sha256(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def run_cli(cli: Path, env: dict, *args: str, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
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
        raise RuntimeError(f"chrix {' '.join(args)} failed rc={r.returncode}: {r.stderr.strip()}")
    return r


class GuestSession:
    def __init__(self, cli: Path, env: dict, name: str, mode: str = "jit", init: str = "chrix"):
        self.cli = cli
        self.env = env
        self.name = name
        self.mode = mode
        self.init = init
        self.proc = None
        self.boot_ms = None
        self.lines: list[str] = []

    def __enter__(self):
        t0 = time.perf_counter()
        start_cmd = [str(self.cli), "start", self.name, self.mode, "--init", self.init]
        if ctypes.windll.shell32.IsUserAnAdmin():
            start_cmd.append("--admin-opt-in")
        self.proc = subprocess.Popen(
            start_cmd,
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        assert self.proc.stdout is not None
        ready = False
        while time.perf_counter() - t0 < 45:
            ln = self.proc.stdout.readline()
            if not ln:
                break
            self.lines.append(ln.rstrip())
            if "starting distribution userspace" in ln:
                ready = True
                self.boot_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                break
        if not ready:
            raise RuntimeError(f"guest {self.name} did not reach userspace:\n" + "\n".join(self.lines[-20:]))
        # Poll until control channel answers
        deadline = time.perf_counter() + 20
        while time.perf_counter() < deadline:
            r = run_cli(self.cli, self.env, "exec", self.name, "true", "--timeout", "10", check=False, timeout=20)
            if r.returncode == 0:
                self.ready_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                return self
            time.sleep(0.15)
        raise RuntimeError(f"guest {self.name} control pipe did not become ready")

    def exec(self, cmd: str, timeout: int = 60, check: bool = True) -> subprocess.CompletedProcess:
        return run_cli(self.cli, self.env, "exec", self.name, cmd, "--timeout", str(timeout), check=check, timeout=timeout + 20)

    def __exit__(self, *exc):
        try:
            run_cli(self.cli, self.env, "stop", self.name, check=False, timeout=60)
            if self.proc is not None:
                rest, _ = self.proc.communicate(timeout=30)
                if rest:
                    self.lines.extend(rest.splitlines())
        finally:
            if self.proc is not None and self.proc.poll() is None:
                self.proc.terminate()
                self.proc.wait(timeout=10)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, default=ROOT / ".work/wave0-20261209/runtime")
    ap.add_argument("--assets", type=Path, default=ROOT / ".work/native-amd64-20261208/locked-workbench/manifest.json")
    ap.add_argument("--refs-dir", type=Path, help="Optional existing authorized ReFS directory (must already be ReFS)")
    ap.add_argument("--rounds", type=int, default=5, help="Number of template fork benchmark rounds")
    ap.add_argument("--out", type=Path, help="Optional JSON report path")
    args = ap.parse_args()

    rt = args.runtime.resolve()
    cli = rt / "chrix.exe"
    worker = rt / "worker"
    assets = args.assets.resolve()
    if not cli.is_file() or not assets.is_file():
        raise SystemExit(f"missing runtime or assets: cli={cli} assets={assets}")

    if args.refs_dir is not None:
        base_parent = args.refs_dir.resolve()
        if not base_parent.is_dir() or filesystem(base_parent).lower() != "refs":
            raise SystemExit("--refs-dir must already exist on ReFS")
    else:
        base_parent = ROOT / ".work/w23-template-bench"
        base_parent.mkdir(parents=True, exist_ok=True)

    run_dir = Path(tempfile.mkdtemp(prefix="w23-", dir=str(base_parent)))
    home = run_dir / "home"
    cache_dir = run_dir / "warmed-cache"
    cache_dir.mkdir(parents=True)
    # Populate a read-only warmed package cache fixture on host
    (cache_dir / "warmed-pkg.json").write_text(json.dumps({"name": "chrix-warmed-fixture", "version": "1.0.0", "sum": 42}), encoding="utf-8")
    (cache_dir / "payload.bin").write_bytes(os.urandom(65536))
    cache_sha = sha256(cache_dir / "payload.bin")

    fs_type = filesystem(run_dir)
    env = {
        **os.environ,
        "CHRIX_HOME": str(home),
        "CHRIX_RUNTIME": str(worker),
        "CHRIX_ASSETS": str(assets),
    }

    report: dict = {
        "filesystem": fs_type,
        "refsBlockCloneTested": fs_type.lower() == "refs",
        "rounds": args.rounds,
        "ok": False,
    }
    try:
        # 1. Create base workbench env and install a pre-baked Node workspace inside it
        created = json.loads(run_cli(cli, env, "create", "base", "restricted", "--arch", "amd64", "--offline").stdout)
        report["create"] = created

        with GuestSession(cli, env, "base") as g:
            # Verify live template-save & live fork are refused under active lease
            busy_tpl = run_cli(cli, env, "template", "save", "base", "busy-tpl", check=False)
            assert busy_tpl.returncode != 0 and "busy or locked" in busy_tpl.stderr, f"live template save not refused: {busy_tpl.stderr}"
            busy_fork = run_cli(cli, env, "fork", "base", "busy-fork", check=False)
            assert busy_fork.returncode != 0 and "busy or locked" in busy_fork.stderr, f"live fork not refused: {busy_fork.stderr}"
            report["liveLeaseRefusal"] = True

            # Pre-bake a realistic project tree + node_modules in /opt/prebaked
            r = g.exec(
                "mkdir -p /opt/prebaked/node_modules/demo-lib && "
                "printf 'module.exports = { answer: () => 42 };\n' > /opt/prebaked/node_modules/demo-lib/index.js && "
                "printf 'const lib = require(\"demo-lib\"); console.log(\"PREBAKED_OK=\" + lib.answer());\n' > /opt/prebaked/verify.js && "
                "dd if=/dev/urandom of=/opt/prebaked/blob.bin bs=1M count=4 status=none && "
                "/opt/chrix-node/bin/node /opt/prebaked/verify.js && sync"
            )
            assert "PREBAKED_OK=42" in r.stdout, f"prebaked setup failed: {r.stdout} {r.stderr}"

        base_disk = home / "base/overlay.ext4"
        base_sha = sha256(base_disk)
        base_logical = base_disk.stat().st_size
        base_physical = compressed_file_size(base_disk)

        # 2. Save stopped template
        saved = json.loads(run_cli(cli, env, "template", "save", "base", "node-prebaked", "--label", "preinstalled-node-workbench").stdout)
        assert saved["upperSha"] == base_sha
        tpl_disk = home / ".templates/node-prebaked/overlay.ext4"
        assert sha256(tpl_disk) == base_sha
        tpl_list = json.loads(run_cli(cli, env, "template", "list").stdout)
        assert any(t["Name"] == "node-prebaked" and t["UpperSha"] == base_sha for t in tpl_list)
        report["templateSave"] = {
            **saved,
            "logicalBytes": base_logical,
            "sourcePhysicalBytes": base_physical,
            "templatePhysicalBytes": compressed_file_size(tpl_disk),
        }

        # 3. Benchmark N consecutive template forks + direct Workspace.Fork()
        tpl_fork_ms = []
        tpl_backends = set()
        for i in range(args.rounds):
            cname = f"tfork-{i}"
            t0 = time.perf_counter()
            fk = json.loads(run_cli(cli, env, "template", "fork", "node-prebaked", cname, "restricted", "--cache", str(cache_dir)).stdout)
            wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            tpl_fork_ms.append({"cliWallMs": wall_ms, "diskForkMs": fk["forkMs"], "backend": fk["backend"]})
            tpl_backends.add(fk["backend"])
            cdisk = home / cname / "overlay.ext4"
            assert sha256(cdisk) == base_sha, f"forked disk digest mismatch on {cname}"

        ws_fork_ms = []
        for i in range(3):
            cname = f"wfork-{i}"
            t0 = time.perf_counter()
            fk = json.loads(run_cli(cli, env, "fork", "base", cname).stdout)
            wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            ws_fork_ms.append({"cliWallMs": wall_ms, "backend": fk["backend"]})
            assert sha256(home / cname / "overlay.ext4") == base_sha

        c0_disk = home / "tfork-0/overlay.ext4"
        report["templateForkBench"] = {
            "rounds": tpl_fork_ms,
            "medianDiskForkMs": round(statistics.median(x["diskForkMs"] for x in tpl_fork_ms), 2),
            "medianCliWallMs": round(statistics.median(x["cliWallMs"] for x in tpl_fork_ms), 2),
            "backends": sorted(tpl_backends),
            "forkedPhysicalBytes": compressed_file_size(c0_disk),
            "logicalBytes": c0_disk.stat().st_size,
            "sparseRatio": round(compressed_file_size(c0_disk) / max(1, c0_disk.stat().st_size), 4),
        }
        report["workspaceForkBench"] = {
            "rounds": ws_fork_ms,
            "medianCliWallMs": round(statistics.median(x["cliWallMs"] for x in ws_fork_ms), 2),
        }

        if fs_type.lower() == "refs":
            assert tpl_backends == {"block-clone"}, f"ReFS volume fell back to copy: {tpl_backends}"
            report["refsClone"] = "pass"
        else:
            report["refsClone"] = "not-tested-ntfs-host"

        # 4. Boot forked child tfork-0: verify pre-installed Node app + warmed RO cache + child-only divergence
        drive_letter = str(cache_dir)[0].lower()
        guest_cache_path = f"/mnt/{drive_letter}"
        with GuestSession(cli, env, "tfork-0") as g:
            t_run = time.perf_counter()
            out = g.exec("/opt/chrix-node/bin/node /opt/prebaked/verify.js")
            verify_ms = round((time.perf_counter() - t_run) * 1000.0, 2)
            assert "PREBAKED_OK=42" in out.stdout, f"forked prebaked run failed: {out.stdout}"

            # Check warmed host cache is readable AND read-only
            c_chk = g.exec(f"sha256sum '{guest_cache_path}/payload.bin' && cat '{guest_cache_path}/warmed-pkg.json'")
            assert cache_sha in c_chk.stdout and '"sum": 42' in c_chk.stdout, f"warmed cache read failed: {c_chk.stdout}"
            ro_chk = g.exec(f"sh -c 'touch \"{guest_cache_path}/should-fail\" 2>&1 && echo WROTE || echo RO_DENIED'")
            assert "RO_DENIED" in ro_chk.stdout, f"warmed RO cache allowed write: {ro_chk.stdout}"

            # Mutate child overlay and sync
            g.exec("printf 'child-only-mutation' > /opt/prebaked/child.txt && sync")
            report["forkedBootAndVerify"] = {
                "bootToUserspaceMs": g.boot_ms,
                "bootToReadyMs": g.ready_ms,
                "prebakedNodeVerifyMs": verify_ms,
                "warmedCacheReadOk": True,
                "warmedCacheWriteDenied": True,
            }

        # 5. Confirm strict divergence isolation: ONLY tfork-0 changed; template, base, tfork-1 untouched!
        assert sha256(c0_disk) != base_sha, "booted child did not diverge"
        assert sha256(tpl_disk) == base_sha, "template was mutated!"
        assert sha256(base_disk) == base_sha, "base env was mutated!"
        assert sha256(home / "tfork-1/overlay.ext4") == base_sha, "sibling fork was mutated!"
        report["divergenceIsolation"] = True

        # 6. Delete template cleanly
        deleted = json.loads(run_cli(cli, env, "template", "delete", "node-prebaked").stdout)
        assert deleted["deleted"] is True
        assert not tpl_disk.exists()
        report["templateDelete"] = True
        report["ok"] = True
    finally:
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
        shutil.rmtree(run_dir, ignore_errors=True)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
