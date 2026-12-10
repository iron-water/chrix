#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""W3 Step 5 verification: Dual-slot A/B agent kernel rebuild, verified swap, auto-rollback & MCP gate.

Proves:
1. `chrix kernel status <env>` reports active slot `a` and effective kernel SHA-256.
2. `chrix kernel swap <env> <corrupt-kernel.dll>` fails bounded trial boot, automatically rolls back
   to slot `a` (`swapped=false`, `rolledBack=true`, `activeSlot="a"`), and leaves the environment
   100% bootable on slot `a`.
3. `chrix kernel swap <env> <valid-xfp4-smp.dll> --cpus 2 --verify-cmd "uname -m && nproc"`
   boots the candidate kernel in slot `b`, runs the verification command, verifies `x86_64` and `2`,
   and auto-commits slot `b` (`swapped=true`, `committed=true`, `activeSlot="b"`).
4. `chrix kernel rollback <env>` cleanly reverts active slot back to `a`.
5. MCP `guest_kernel` `status` tool responds with valid JSON matching the CLI.
6. Optional `--test-rebuild`: invokes `chrix kernel rebuild` end-to-end and verifies the freshly built
   `CHRXG1` PE32+ DLL passes `chrix kernel swap`.
"""
import argparse
import hashlib
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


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
        raise RuntimeError(f"chrix {' '.join(args)} failed rc={r.returncode}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
    return r


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def mcp_call_kernel_status(cli: Path, env: dict, env_name: str, scoped: bool = True) -> dict:
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "guest_kernel", "arguments": {"action": "status", "environment": env_name}}},
    ]
    payload = "".join(json.dumps(r) + "\n" for r in reqs)
    cmd = [str(cli), "mcp", env_name] if scoped else [str(cli), "mcp"]
    r = subprocess.run(
        cmd,
        env=env,
        input=payload,
        capture_output=True,
        text=True,
        timeout=30,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if r.returncode != 0:
        raise RuntimeError(f"chrix mcp failed rc={r.returncode}\nSTDERR:\n{r.stderr}")
    lines = [json.loads(l) for l in r.stdout.splitlines() if l.strip()]
    resp = next((m for m in lines if m.get("id") == 2), None)
    if not scoped:
        if not resp or "error" not in resp or "not granted" not in resp["error"].get("message", ""):
            raise RuntimeError(f"Unscoped MCP did not deny guest_kernel: {lines}")
        return resp
    if not resp or "result" not in resp:
        raise RuntimeError(f"MCP guest_kernel response missing: {lines}")
    text = resp["result"]["content"][0]["text"]
    return json.loads(text)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, default=ROOT / ".work/wave0-20261209/runtime")
    ap.add_argument("--assets", type=Path, default=ROOT / ".work/native-amd64-20261208/locked-workbench/manifest.json")
    ap.add_argument("--candidate-kernel", type=Path, default=ROOT / ".work/kernel-rebuild/amd64-xfp4-smp/chrix-kernel.dll")
    ap.add_argument("--test-rebuild", action="store_true", help="Also run live `chrix kernel rebuild` end-to-end")
    ap.add_argument("--report", type=Path, default=None)
    args = ap.parse_args()

    rt = args.runtime.resolve()
    cli = rt / "chrix.exe"
    worker = rt / "worker"

    with tempfile.TemporaryDirectory(prefix="chrix-kswap-") as tmp:
        td = Path(tmp)
        env = {
            **os.environ,
            "CHRIX_HOME": str(td / "home"),
            "CHRIX_RUNTIME": str(worker),
            "CHRIX_ASSETS": str(args.assets.resolve()),
            "CHRIX_REPO": str(ROOT),
        }

        rebuild_report = None
        candidate_kernel = args.candidate_kernel.resolve()
        if args.test_rebuild:
            rb_out = td / "rebuilt-kernel"
            rb = json.loads(run_cli(cli, env, "kernel", "rebuild", "--arch", "amd64", "--xfp4", "1", "--smp", "1", "--out", str(rb_out), "--slot", "w3smp", timeout=300).stdout)
            assert rb["ok"] is True and Path(rb["kernelPath"]).is_file(), f"Rebuild failed: {rb}"
            candidate_kernel = Path(rb["kernelPath"])
            rebuild_report = rb
            print(f"PASS chrix kernel rebuild: {rb['bytes']} B sha256={rb['sha256'][:16]}... ({rb['buildSec']}s)")

        cand_sha = sha256_file(candidate_kernel)
        run_cli(cli, env, "create", "kswapdemo", "restricted", "--arch", "amd64", "--offline")

        # 1. Initial kernel status
        st0 = json.loads(run_cli(cli, env, "kernel", "status", "kswapdemo").stdout)
        assert st0["activeSlot"] == "a" and st0["pendingSlot"] is None, f"Unexpected initial status: {st0}"

        # 2. Broken candidate kernel -> trial boot MUST fail and auto-rollback to slot a!
        broken = td / "broken-kernel.dll"
        broken.write_bytes(b"NOT_A_VALID_PE_KERNEL_IMAGE_" * 256)
        r_bad = run_cli(cli, env, "kernel", "swap", "kswapdemo", str(broken), "--timeout", "25", check=False, timeout=60)
        assert r_bad.returncode != 0, f"Broken kernel swap unexpectedly succeeded:\n{r_bad.stdout}"
        bad_json = json.loads(r_bad.stdout)
        assert bad_json["swapped"] is False and bad_json["rolledBack"] is True, f"Broken swap did not report rollback: {bad_json}"

        st_after_bad = json.loads(run_cli(cli, env, "kernel", "status", "kswapdemo").stdout)
        assert st_after_bad["activeSlot"] == "a" and st_after_bad["pendingSlot"] is None and st_after_bad["lastRollbackReason"], f"Status after broken swap wrong: {st_after_bad}"
        print(f"PASS broken-kernel auto-rollback: reason='{bad_json['reason']}', activeSlot={st_after_bad['activeSlot']}")

        # 3. Valid XFP4+SMP candidate kernel -> swap with --cpus 2 + verify-cmd -> auto-commit slot b!
        r_good = run_cli(cli, env, "kernel", "swap", "kswapdemo", str(candidate_kernel), "--cpus", "2", "--verify-cmd", "uname -m && nproc", "--timeout", "45", timeout=90)
        good_json = json.loads(r_good.stdout)
        assert good_json["swapped"] is True and good_json["committed"] is True and good_json["rolledBack"] is False, f"Valid swap failed: {good_json}"
        vout = good_json["verifyOutput"]
        assert "x86_64" in vout and "2" in vout.splitlines(), f"Verify output missing x86_64/2: {vout!r}"

        st_b = json.loads(run_cli(cli, env, "kernel", "status", "kswapdemo").stdout)
        assert st_b["activeSlot"] == "b" and st_b["activeKernelSha256"] == cand_sha and st_b["slotB"]["Cpus"] == 2, f"Slot B status mismatch: {st_b}"
        print(f"PASS valid-kernel swap + auto-commit: activeSlot=b, cpus=2, verify='{vout.replace(chr(10), ' | ')}', trialSec={good_json['trialSec']}s")

        # 4. MCP guest_kernel status verification (negative unscoped deny + positive scoped grant)
        mcp_call_kernel_status(cli, env, "kswapdemo", scoped=False)
        mcp_st = mcp_call_kernel_status(cli, env, "kswapdemo", scoped=True)
        assert mcp_st["activeSlot"] == "b" and mcp_st["activeKernelSha256"] == cand_sha, f"MCP status mismatch: {mcp_st}"
        print("PASS MCP guest_kernel status: unscoped denied, scoped matches activeSlot=b & sha256")

        # 5. Manual rollback -> returns cleanly to slot a
        rbk = json.loads(run_cli(cli, env, "kernel", "rollback", "kswapdemo", "--reason", "operator-revert-test").stdout)
        assert rbk["activeSlot"] == "a", f"Manual rollback did not restore slot a: {rbk}"
        st_a = json.loads(run_cli(cli, env, "kernel", "status", "kswapdemo").stdout)
        assert st_a["activeSlot"] == "a" and st_a["lastRollbackReason"] == "operator-revert-test", f"Post-rollback status mismatch: {st_a}"
        print("PASS manual kernel rollback: restored activeSlot=a cleanly")

        report = {
            "ok": True,
            "candidateSha256": cand_sha,
            "rebuild": rebuild_report,
            "brokenSwapRollback": {"reason": bad_json["reason"], "activeSlot": st_after_bad["activeSlot"]},
            "validSwapCommit": {"activeSlot": st_b["activeSlot"], "verifyOutput": vout, "trialSec": good_json["trialSec"], "cpus": st_b["slotB"]["Cpus"]},
            "mcpStatusOk": True,
            "manualRollbackOk": True,
        }
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print("PASS W3 Step 5 dual-slot agent kernel swap/rollback/MCP gate!")


if __name__ == "__main__":
    main()
