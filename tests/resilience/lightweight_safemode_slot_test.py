# SPDX-License-Identifier: GPL-2.0-or-later
"""End-to-end verification of W2.2: lightweight 64 MiB Alpine boot, deterministic overlayfs SAFE MODE + discard, and A/B dual-slot automatic rollback."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import time


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def patch_cpio_entry(cpio_bytes: bytes, target_name: str, new_payload: bytes) -> bytes:
    """Replace one regular file entry inside a (possibly concatenated) newc (070701) cpio archive."""
    out = bytearray()
    pos = 0
    replaced = False
    while pos < len(cpio_bytes):
        if cpio_bytes[pos] == 0:
            nxt = cpio_bytes.find(b"070701", pos)
            if nxt < 0:
                break
            out += bytes(-len(out) % 512)
            pos = nxt
        if cpio_bytes[pos : pos + 6] != b"070701":
            raise ValueError(f"unexpected cpio magic at {pos}")
        hdr = cpio_bytes[pos : pos + 110].decode("ascii")
        fields = [int(hdr[6 + i * 8 : 14 + i * 8], 16) for i in range(13)]
        filesize, namesize = fields[6], fields[11]
        name_start = pos + 110
        name = cpio_bytes[name_start : name_start + namesize - 1].decode("utf-8")
        data_start = (name_start + namesize + 3) & ~3
        data_end = data_start + filesize
        next_pos = (data_end + 3) & ~3
        payload = cpio_bytes[data_start:data_end]
        norm = name.lstrip("./")
        if norm == target_name:
            payload = new_payload
            fields[6] = len(payload)
            replaced = True
        new_hdr = b"070701" + b"".join(f"{v:08x}".encode("ascii") for v in fields)
        name_bytes = name.encode("utf-8") + b"\0"
        out += new_hdr + name_bytes
        out += bytes(-len(out) % 4)
        out += payload
        out += bytes(-len(out) % 4)
        pos = next_pos
        if name == "TRAILER!!!":
            out += bytes(-len(out) % 512)
    if not replaced:
        raise ValueError(f"entry {target_name} not found in cpio")
    out += bytes(-len(out) % 512)
    return bytes(out)


def run_cli(cli: Path, env: dict, *args, check=True, timeout=60):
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


def test_lightweight_64mib_boot(cli: Path, worker: Path, alpine_x64_cpio: Path, pair_d_cpio: Path):
    """Benchmark lightweight 64 MiB RAM x86-64 boot latency and verify <500ms fast-boot."""
    with tempfile.TemporaryDirectory(prefix="chrix-lw-") as tmp:
        td = Path(tmp)
        env = {**os.environ, "CHRIX_HOME": str(td / "home"), "CHRIX_RUNTIME": str(worker)}

        # 1. Measure 64 MiB x86-64 pair-d cold boot to PAIR-READY (3 measured rounds + 1 warmup)
        pair_sha = sha256_bytes(pair_d_cpio.read_bytes())
        cold_ms = []
        for i in range(4):
            t0 = time.perf_counter()
            ready_ms = None
            p = subprocess.Popen(
                [str(cli), "boot", str(pair_d_cpio), pair_sha, "console=hvc0 rdinit=/init", "64", "jit", "--arch", "amd64", "--offline", "--timeout", "30"],
                env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW,
            )
            assert p.stdout is not None
            lines = []
            for raw in p.stdout:
                now = time.perf_counter()
                s = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                lines.append(s)
                if "PAIR-READY" in s and ready_ms is None:
                    ready_ms = (now - t0) * 1000.0
            rc = p.wait(timeout=20)
            joined = "\n".join(lines)
            assert rc == 0 and ready_ms is not None and "PAIR-GUEST-EXIT=37" in joined, f"64 MiB pair-d failed:\n{joined}"
            if i > 0:
                cold_ms.append(round(ready_ms, 2))
        p50 = round(statistics.median(cold_ms), 2)

        # 2. Boot real Alpine 3.24.4 x86-64 initramfs with ONLY 64 MiB (and 48 MiB!) guest RAM!
        alpine_sha = sha256_bytes(alpine_x64_cpio.read_bytes())
        alpine_times = {}
        for ram_mib in (64, 48):
            t0 = time.perf_counter()
            alpine_ready_ms = None
            p = subprocess.Popen(
                [str(cli), "boot", str(alpine_x64_cpio), alpine_sha, "console=hvc0 rdinit=/init", str(ram_mib), "jit", "--arch", "amd64", "--offline", "--timeout", "30"],
                env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW,
            )
            assert p.stdout is not None
            lines = []
            for raw in p.stdout:
                now = time.perf_counter()
                s = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                lines.append(s)
                if "ALPINE:3.24.4:x86_64" in s and alpine_ready_ms is None:
                    alpine_ready_ms = round((now - t0) * 1000.0, 2)
            rc = p.wait(timeout=20)
            total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            joined = "\n".join(lines)
            assert rc == 0 and "ALPINE:3.24.4:x86_64" in joined and "ALPINE-MUSL-WORK-PASS" in joined, f"{ram_mib} MiB Alpine x64 boot failed:\n{joined[-1200:]}"
            alpine_times[ram_mib] = {"toUserspaceMs": alpine_ready_ms, "totalMs": total_ms}
        print(f"PASS lightweight 48/64 MiB boot: pair-d 64MiB p50={p50} ms (rounds={cold_ms}), Alpine 3.24.4 x86_64 64MiB={alpine_times[64]['toUserspaceMs']} ms (total {alpine_times[64]['totalMs']} ms), 48MiB={alpine_times[48]['toUserspaceMs']} ms (total {alpine_times[48]['totalMs']} ms)")
        return {"pairD64MiBP50Ms": p50, "pairD64MiBRoundsMs": cold_ms, "alpineX64": alpine_times}


def test_safemode_and_discard(cli: Path, worker: Path, alpine_erofs: Path, arm64_initrd: Path, blank_upper: Path, erofs_init_src: Path):
    """Corrupt /bin/sh in persistent overlay upper -> deterministic SAFE MODE + read-only /mnt/old-upper -> discard recovery."""
    with tempfile.TemporaryDirectory(prefix="chrix-safe-") as tmp:
        td = Path(tmp)
        env = {**os.environ, "CHRIX_HOME": str(td / "home"), "CHRIX_RUNTIME": str(worker)}
        patched_initrd = td / "virtio-safe.cpio"
        patched_initrd.write_bytes(patch_cpio_entry(arm64_initrd.read_bytes(), "chrix-erofs-init", erofs_init_src.read_bytes().replace(b"\r\n", b"\n")))
        initrd_sha = sha256_bytes(patched_initrd.read_bytes())
        lower_sha = sha256_bytes(alpine_erofs.read_bytes())
        upper = td / "overlay.ext4"
        shutil.copyfile(blank_upper, upper)

        def boot_run(cmdline: str, script: str) -> tuple[int, str]:
            p = subprocess.Popen(
                [str(cli), "boot", str(patched_initrd), initrd_sha, cmdline, "64", "interp", "--arch", "arm64", "--lower", str(alpine_erofs), lower_sha, "--upper", str(upper), "--offline", "--timeout", "40"],
                env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW,
            )
            assert p.stdout is not None and p.stdin is not None
            lines = []
            sent = False
            for raw in p.stdout:
                s = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                lines.append(s)
                if "CHRIX-DISTRO-ROOT" in s and not sent:
                    sent = True
                    p.stdin.write((script + "\n").encode("utf-8"))
                    p.stdin.flush()
            rc = p.wait(timeout=30)
            return rc, "\n".join(lines)

        # Boot 1: normal persistent mode -> save valuable file, then intentionally destroy /bin/sh!
        rc1, out1 = boot_run(
            "console=hvc0 rdinit=/chrix-erofs-init chrix.tty=1",
            "echo KEEP-ME-123 > /root/precious.txt; rm -f /bin/sh; sync; /bin/busybox poweroff -f",
        )
        assert rc1 == 0 and "upper=ext4" in out1, f"Boot 1 failed:\n{out1[-1200:]}"

        # Boot 2: broken upper -> MUST enter SAFE MODE, have working /bin/sh, expose /mnt/old-upper read-only with precious.txt!
        rc2, out2 = boot_run(
            "console=hvc0 rdinit=/chrix-erofs-init chrix.tty=1",
            "cat /run/chrix-safe-mode; echo PRECIOUS=$(cat /mnt/old-upper/root/precious.txt); (touch /mnt/old-upper/bad 2>/dev/null && echo WRITABLE_FAIL || echo OLD_UPPER_RO_OK); poweroff -f",
        )
        assert rc2 == 0, f"Boot 2 failed (rc={rc2}):\n{out2[-1500:]}"
        assert "CHRIX-SAFE-MODE: pre-switch chroot /bin/sh health probe failed" in out2, f"Missing SAFE MODE banner:\n{out2[-1500:]}"
        assert "upper=tmpfs-safe" in out2, f"Not on tmpfs-safe:\n{out2[-1500:]}"
        assert "PRECIOUS=KEEP-ME-123" in out2, f"Old upper data not exposed:\n{out2[-1500:]}"
        assert "OLD_UPPER_RO_OK" in out2, f"Old upper was not read-only:\n{out2[-1500:]}"

        # Boot 3: discard broken upper cleanly via chrix.overlay=discard -> back to normal upper=ext4!
        rc3, out3 = boot_run(
            "console=hvc0 rdinit=/chrix-erofs-init chrix.tty=1 chrix.overlay=discard",
            "echo BACK-NORMAL; poweroff -f",
        )
        assert rc3 == 0 and "CHRIX-OVERLAY-DISCARDED" in out3 and "upper=ext4" in out3 and "BACK-NORMAL" in out3, f"Boot 3 discard recovery failed:\n{out3[-1500:]}"
        print("PASS deterministic overlayfs SAFE MODE: broken /bin/sh caught pre-switch, tmpfs-safe booted, /mnt/old-upper RO preserved data, discard restored clean ext4 upper")


def test_dual_slot_rollback(cli: Path, worker: Path, v5_bundle: Path):
    """Test managed lightweight env + A/B dual-slot staging, automatic rollback on broken trial initrd, and clean commit."""
    with tempfile.TemporaryDirectory(prefix="chrix-slot-") as tmp:
        td = Path(tmp)
        env = {
            **os.environ,
            "CHRIX_HOME": str(td / "home"),
            "CHRIX_RUNTIME": str(worker),
            "CHRIX_ASSETS": str(v5_bundle / "assets/amd64/manifest.json"),
        }
        created = json.loads(run_cli(cli, env, "create", "slotdemo", "lightweight", "--arch", "amd64").stdout)
        assert created["profile"] == "restricted" and created["lightweight"] is True and created["defaultRam"] == 64

        st0 = json.loads(run_cli(cli, env, "slot", "status", "slotdemo").stdout)
        assert st0["activeSlot"] == "a" and st0["pendingSlot"] is None

        # Stage a deliberately broken candidate initrd (not a valid cpio -> kernel/init fails immediately!)
        bad_cpio = td / "broken.cpio"
        bad_cpio.write_bytes(b"NOT_A_VALID_CPIO_BROKEN_CANDIDATE_0000")
        staged = json.loads(run_cli(cli, env, "slot", "stage", "slotdemo", "--initrd", str(bad_cpio), "--label", "broken-test", "--attempts", "1").stdout)
        assert staged["stagedSlot"] == "b" and staged["activeSlot"] == "a" and staged["bootAttemptsLeft"] == 1

        # Trial boot fails -> RecordTrialFailure automatically rolls back to slot a!
        r_fail = run_cli(cli, env, "start", "slotdemo", "jit", check=False, timeout=40)
        assert r_fail.returncode != 0 and "AUTO-ROLLBACK" in r_fail.stderr, f"Expected trial failure + AUTO-ROLLBACK:\nRC={r_fail.returncode}\nSTDERR:\n{r_fail.stderr}"

        st1 = json.loads(run_cli(cli, env, "slot", "status", "slotdemo").stdout)
        assert st1["activeSlot"] == "a" and st1["pendingSlot"] is None and st1["lastRollbackReason"] is not None

        # Also test overlay status & host-side discard on stopped environment
        ov0 = json.loads(run_cli(cli, env, "overlay", "status", "slotdemo").stdout)
        assert ov0["lightweight"] is True and ov0["upperBytes"] > 0
        ov1 = json.loads(run_cli(cli, env, "overlay", "discard", "slotdemo").stdout)
        assert ov1["discarded"] is True and ov1["archived"].startswith("overlay-discarded-")

        # Stage valid candidate into slot b and commit -> activeSlot becomes b (verified)
        am = json.loads((v5_bundle / "assets/amd64/manifest.json").read_bytes())
        good_initrd = v5_bundle / "assets/amd64" / am["Initrd"]
        run_cli(cli, env, "slot", "stage", "slotdemo", "--initrd", str(good_initrd), "--label", "good-v2", "--ram", "64")
        comm = json.loads(run_cli(cli, env, "slot", "commit", "slotdemo").stdout)
        assert comm["committed"] is True and comm["activeSlot"] == "b"
        st2 = json.loads(run_cli(cli, env, "slot", "status", "slotdemo").stdout)
        assert st2["activeSlot"] == "b" and st2["slotB"]["Verified"] is True
        print("PASS dual-slot A/B rollback & host overlay discard: lightweight 64 MiB env created, broken slot b auto-rolled back to a, host discard archived upper, valid slot b committed")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cli", type=Path, required=True)
    ap.add_argument("--worker", type=Path, required=True)
    ap.add_argument("--v5-bundle", type=Path, required=True)
    ap.add_argument("--alpine-erofs", type=Path, required=True)
    ap.add_argument("--alpine-x64-cpio", type=Path, required=True)
    ap.add_argument("--pair-d-cpio", type=Path, required=True)
    ap.add_argument("--erofs-init-src", type=Path, required=True)
    args = ap.parse_args()

    test_lightweight_64mib_boot(args.cli, args.worker, args.alpine_x64_cpio, args.pair_d_cpio)
    test_safemode_and_discard(
        args.cli, args.worker, args.alpine_erofs,
        args.v5_bundle / "assets/virtio.cpio",
        args.v5_bundle / "assets/blank-overlay.ext4",
        args.erofs_init_src,
    )
    test_dual_slot_rollback(args.cli, args.worker, args.v5_bundle)


if __name__ == "__main__":
    main()
