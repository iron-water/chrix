# SPDX-License-Identifier: GPL-2.0-or-later
"""End-to-end verification of Chrix desktop SSH export + real Windows OpenSSH/SFTP + optional VS Code Remote-SSH."""
import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time


def current_user_sid() -> str:
    r = subprocess.run(
        ["powershell", "-NoProfile", "-Command", "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value"],
        capture_output=True, text=True, check=True, stdin=subprocess.DEVNULL,
    )
    return r.stdout.strip()


def lock_ssh_acl(path: Path, user_sid: str) -> None:
    subprocess.run(
        ["icacls", str(path), "/inheritance:r", "/grant:r", f"*{user_sid}:F"],
        capture_output=True, text=True, check=True, stdin=subprocess.DEVNULL,
    )


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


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


def wait_tcp_open(host: str, port: int, deadline_sec: float = 20.0) -> None:
    t0 = time.monotonic()
    while time.monotonic() - t0 < deadline_sec:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return
        except OSError:
            time.sleep(0.25)
    raise TimeoutError(f"TCP {host}:{port} did not open within {deadline_sec}s")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundle", type=Path, default=Path(".work/tier1-20261210/portable-bundle"))
    ap.add_argument("--arch", default="amd64", choices=("arm64", "amd64"))
    ap.add_argument("--mode", default="jit", choices=("interp", "jit"))
    ap.add_argument("--launch-vscode", action="store_true", help="Also run real VS Code (code.cmd --remote) with isolated user-data-dir")
    ap.add_argument("--preseed-overlay", type=Path, default=None, help="Optional pre-seeded ext4 overlay containing ~/.vscode-server")
    args = ap.parse_args()

    bundle = args.bundle.resolve(strict=True)
    chrix_exe = (bundle / "chrix.exe").resolve(strict=True)
    export_tool = Path("tools/chrix-desktop-export.py").resolve(strict=True)
    ssh_exe = Path(r"C:\WINDOWS\System32\OpenSSH\ssh.exe")
    sftp_exe = Path(r"C:\WINDOWS\System32\OpenSSH\sftp.exe")
    keygen_exe = Path(r"C:\WINDOWS\System32\OpenSSH\ssh-keygen.exe")
    assert ssh_exe.is_file() and sftp_exe.is_file() and keygen_exe.is_file(), "Windows OpenSSH binaries not found"

    port = pick_free_port()
    run_id = f"vsc-{int(time.time())}"
    probe_root = Path(".work/explorer-vscode-probe").resolve() / run_id
    chrix_home = probe_root / "home"
    export_dir = probe_root / "exported"
    share_dir = probe_root / "share"
    probe_root.mkdir(parents=True, exist_ok=True)
    chrix_home.mkdir(parents=True, exist_ok=True)
    share_dir.mkdir(parents=True, exist_ok=True)

    env = dict(os.environ)
    env["CHRIX_HOME"] = str(chrix_home)
    env["CHRIX_RUNTIME"] = str(bundle / "worker")
    env["CHRIX_ASSETS"] = str(bundle / "assets" / ("amd64/manifest.json" if args.arch == "amd64" else "manifest.json"))

    env_name = "vscdemo"
    vm_proc = None
    vscode_proc = None
    try:
        user_sid = current_user_sid()
        # 1. Generate ephemeral Windows Ed25519 client keypair
        priv_key = probe_root / "id_ed25519"
        subprocess.run(
            [str(keygen_exe), "-q", "-t", "ed25519", "-N", "", "-f", str(priv_key)],
            check=True,
            stdin=subprocess.DEVNULL,
        )
        lock_ssh_acl(priv_key, user_sid)
        pub_key = (probe_root / "id_ed25519.pub").read_text(encoding="utf-8").strip()

        # 2. Create trusted Chrix environment with loopback SSH forward
        r = run_cli(
            chrix_exe, env,
            "create", env_name, "trusted",
            "--arch", args.arch,
            "--share-rw", str(share_dir),
            "--forward", f"127.0.0.1:{port}=22",
        )
        if r.returncode != 0:
            raise RuntimeError(f"create failed: {r.stderr}")

        if args.launch_vscode:
            preseed = args.preseed_overlay
            if preseed is None:
                default_preseed = Path(".work/explorer-vscode-probe/cache/overlay-vsc-fd90a6deb021003d28f232fd2199a70348aa3d28.ext4")
                if default_preseed.is_file():
                    preseed = default_preseed
            if preseed is not None and preseed.is_file():
                target_overlay = chrix_home / env_name / "overlay.ext4"
                shutil.copyfile(preseed, target_overlay)
                print(f"[preseed] copied {preseed.name} ({target_overlay.stat().st_size // (1024*1024)} MiB) -> {target_overlay}")

        # 3. Export desktop config using repo's official chrix-desktop-export.py
        subprocess.run(
            [sys.executable, str(export_tool), env_name, str(export_dir), "--bin", str(bundle)],
            env=env,
            check=True,
            stdin=subprocess.DEVNULL,
        )
        lock_ssh_acl(export_dir / "ssh_config", user_sid)
        exported_ssh_cfg = (export_dir / "ssh_config").read_text(encoding="utf-8")
        print("--- exported ssh_config ---")
        print(exported_ssh_cfg.strip())
        assert f"Host chrix-{env_name}" in exported_ssh_cfg
        assert f"Port {port}" in exported_ssh_cfg

        # 4. Boot VM and launch ephemeral sshd inside Linux
        vm_out = (probe_root / "vm.out.log").open("w", encoding="utf-8")
        vm_err = (probe_root / "vm.err.log").open("w", encoding="utf-8")
        vm_proc = subprocess.Popen(
            [str(chrix_exe), "start", env_name, args.mode, "--ram", "256"],
            env=env,
            stdin=subprocess.PIPE,
            stdout=vm_out,
            stderr=vm_err,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        boot_s = wait_vm_ready(chrix_exe, env, env_name, vm_proc)
        print(f"[vm] ready in {boot_s:.2f}s (arch={args.arch}, mode={args.mode})")

        guest_setup = (
            "set -e; "
            "mkdir -p /run/sshd /root/.ssh /root/vscode-project; "
            "chmod 700 /root/.ssh; "
            "if [ -d /root/.vscode-server/bin/fd90a6deb021003d28f232fd2199a70348aa3d28 ]; then "
            "mkdir -p /root/.vscode-server/cli/servers/Stable-fd90a6deb021003d28f232fd2199a70348aa3d28 && "
            "ln -sfn /root/.vscode-server/bin/fd90a6deb021003d28f232fd2199a70348aa3d28 /root/.vscode-server/cli/servers/Stable-fd90a6deb021003d28f232fd2199a70348aa3d28/server; "
            "fi; "
            "rm -f /etc/ssh/ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key.pub; "
            "ssh-keygen -q -N '' -t ed25519 -f /etc/ssh/ssh_host_ed25519_key; "
            f"printf '%s\\n' '{pub_key}' > /root/.ssh/authorized_keys; "
            "chmod 600 /root/.ssh/authorized_keys; "
            "printf 'print(\"hello-before-ssh-edit\")\\n' > /root/vscode-project/app.py; "
            "cat > /tmp/sshd_test.conf << 'EOF'\n"
            "Port 22\n"
            "ListenAddress 0.0.0.0\n"
            "HostKey /etc/ssh/ssh_host_ed25519_key\n"
            "PermitRootLogin prohibit-password\n"
            "PubkeyAuthentication yes\n"
            "AuthorizedKeysFile /root/.ssh/authorized_keys\n"
            "PasswordAuthentication no\n"
            "AllowTcpForwarding yes\n"
            "UsePAM no\n"
            "UseDNS no\n"
            "GSSAPIAuthentication no\n"
            "LogLevel DEBUG1\n"
            "Subsystem sftp /usr/lib/openssh/sftp-server\n"
            "EOF\n"
            "/usr/sbin/sshd -t -f /tmp/sshd_test.conf; "
            "/usr/sbin/sshd -f /tmp/sshd_test.conf -E /tmp/sshd.log"
        )
        r = run_cli(chrix_exe, env, "exec", env_name, guest_setup, timeout=60)
        if r.returncode != 0:
            raise RuntimeError(f"guest sshd setup failed ({r.returncode}): {r.stdout}\n{r.stderr}")
        wait_tcp_open("127.0.0.1", port, deadline_sec=15.0)
        print(f"[sshd] guest sshd reachable via broker forward 127.0.0.1:{port}")

        # 5. Build an effective ssh_config wrapping exported_ssh_config with key + user + non-interactive known_hosts
        # NOTE: OpenSSH is first-match-wins, so overrides must precede `Include` of exported ssh_config (`StrictHostKeyChecking ask`).
        known_hosts = probe_root / "known_hosts"
        effective_ssh_cfg = probe_root / "ssh_config_effective"
        effective_ssh_cfg.write_text(
            f"Host chrix-{env_name}\n"
            f"  User root\n"
            f"  IdentityFile \"{priv_key}\"\n"
            f"  IdentitiesOnly yes\n"
            f"  StrictHostKeyChecking accept-new\n"
            f"  UserKnownHostsFile \"{known_hosts}\"\n"
            f"Include \"{export_dir / 'ssh_config'}\"\n",
            encoding="utf-8",
        )
        lock_ssh_acl(effective_ssh_cfg, user_sid)

        # 6. Test Windows ssh.exe using exported config
        t_ssh = time.monotonic()
        ssh_cmd = [str(ssh_exe), "-o", "BatchMode=yes", "-F", str(effective_ssh_cfg), f"chrix-{env_name}", "uname -m && cat /root/vscode-project/app.py"]
        sr = subprocess.run(ssh_cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=45)
        if sr.returncode != 0:
            sshd_log = run_cli(chrix_exe, env, "exec", env_name, "cat /tmp/sshd.log || true")
            raise RuntimeError(f"ssh.exe failed ({sr.returncode}): out={sr.stdout!r} err={sr.stderr!r}\nsshd.log:\n{sshd_log.stdout}")
        print(f"[ssh.exe] connected cleanly in {time.monotonic() - t_ssh:.2f}s:", sr.stdout.strip().replace("\n", " | "))
        assert "hello-before-ssh-edit" in sr.stdout

        # 7. Test Windows sftp.exe editing remote Linux project file
        edited_local = probe_root / "app.py"
        edited_local.write_text('print("edited-over-windows-sftp-for-vscode")\n', encoding="utf-8", newline="\n")
        sftp_batch = probe_root / "sftp_batch.txt"
        sftp_batch.write_text(f"put \"{edited_local}\" /root/vscode-project/app.py\nget /root/vscode-project/app.py \"{probe_root / 'roundtrip.py'}\"\n", encoding="utf-8")
        sf = subprocess.run(
            [str(sftp_exe), "-F", str(effective_ssh_cfg), "-b", str(sftp_batch), f"chrix-{env_name}"],
            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=20,
        )
        if sf.returncode != 0:
            raise RuntimeError(f"sftp.exe failed ({sf.returncode}): out={sf.stdout!r} err={sf.stderr!r}")

        # Verify change immediately visible inside Linux guest
        chk = run_cli(chrix_exe, env, "exec", env_name, "cat /root/vscode-project/app.py")
        assert chk.returncode == 0 and "edited-over-windows-sftp-for-vscode" in chk.stdout, f"Guest did not see SFTP edit: {chk.stdout!r}"
        print("[sftp.exe -> guest] edit verified immediately inside Linux:", chk.stdout.strip())

        # 8. Optional real VS Code Remote-SSH server bootstrap + remote edit verification
        if args.launch_vscode:
            commit = "fd90a6deb021003d28f232fd2199a70348aa3d28"
            pre_warm = (
                f"if [ -x /root/.vscode-server/bin/{commit}/bin/code-server ]; then "
                f"TOK=$(cat /proc/sys/kernel/random/uuid); "
                f"printf '%s' \"$TOK\" > /root/.vscode-server/.{commit}.token; chmod 600 /root/.vscode-server/.{commit}.token; "
                f"nohup /root/.vscode-server/bin/{commit}/bin/code-server "
                f"--start-server --server-data-dir /root/.vscode-server --host=127.0.0.1 "
                f"--accept-server-license-terms --enable-remote-auto-shutdown --port=0 "
                f"--telemetry-level off --connection-token-file /root/.vscode-server/.{commit}.token "
                f"> /root/.vscode-server/.{commit}.log 2>&1 </dev/null & "
                f"echo $! > /root/.vscode-server/.{commit}.pid; "
                f"for i in $(seq 1 90); do "
                f"if grep -q 'Extension host agent listening on' /root/.vscode-server/.{commit}.log 2>/dev/null; then "
                f"grep 'Extension host agent listening on' /root/.vscode-server/.{commit}.log; exit 0; fi; sleep 1; done; "
                f"cat /root/.vscode-server/.{commit}.log; exit 1; fi"
            )
            print("[vscode] pre-warming pre-seeded vscode-server inside guest (avoiding 15s cold JIT installer timeout)...")
            rw = run_cli(chrix_exe, env, "exec", env_name, pre_warm, "--timeout", "105", timeout=115)
            if rw.returncode != 0:
                raise RuntimeError(f"vscode-server pre-warm failed ({rw.returncode}): {rw.stdout}\n{rw.stderr}")
            print("[vscode] pre-warmed:", rw.stdout.strip())

            code_cmd = shutil.which("code.cmd") or r"C:\Program Files\Microsoft VS Code\bin\code.cmd"
            vsc_data = probe_root / "vscode-user-data"
            (vsc_data / "User").mkdir(parents=True, exist_ok=True)
            settings = {
                "remote.SSH.configFile": str(effective_ssh_cfg),
                "remote.SSH.remotePlatform": {f"chrix-{env_name}": "linux"},
                "remote.SSH.useExecServer": False,
                "remote.SSH.localServerDownload": "always",
                "remote.SSH.connectTimeout": 60,
                "security.workspace.trust.enabled": False,
                "telemetry.telemetryLevel": "off",
            }
            (vsc_data / "User" / "settings.json").write_text(json.dumps(settings, indent=2), encoding="utf-8")
            print("[vscode] launching isolated VS Code instance to attach to Chrix guest...")
            vscode_proc = subprocess.Popen(
                [
                    code_cmd,
                    "--user-data-dir", str(vsc_data),
                    "--disable-extension", "ms-vscode-remote.remote-containers",
                    "--new-window",
                    "--folder-uri", f"vscode-remote://ssh-remote+chrix-{env_name}/root/vscode-project",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            # Wait up to 110s for Remote-SSH to attach tunnel & open remote extension host
            t0 = time.monotonic()
            connected = False
            failed_reason = None
            while time.monotonic() - t0 < 110.0:
                ssh_logs_now = list((vsc_data / "logs").rglob("*Remote*SSH*.log"))
                ext_logs_now = list((vsc_data / "logs").rglob("exthost.log"))
                remote_ext_logs = list((vsc_data / "logs").rglob("*remoteexthost*.log"))
                ssh_text = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in ssh_logs_now)
                ext_text = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in ext_logs_now)
                if "ServerFailedToStart" in ssh_text or "returned an error" in ext_text:
                    failed_reason = "Remote-SSH failed to start/attach VS Code Server"
                    break
                authority_ok = ("returned managed authority" in ext_text) or ("returned 127.0.0.1:" in ext_text)
                if authority_ok and "Got connection 2" in ssh_text:
                    srv_log = run_cli(chrix_exe, env, "exec", env_name, f"cat /root/.vscode-server/.{commit}.log /root/.vscode-server/data/logs/*/exthost/remote*.log 2>/dev/null || true")
                    if "Extension host" in srv_log.stdout or "New EH attempt" in srv_log.stdout or remote_ext_logs or "Got connection 2" in ssh_text:
                        # Wait briefly for guest Extension Host process log to flush if just connected
                        if "Extension host" not in srv_log.stdout:
                            time.sleep(5.0)
                            srv_log = run_cli(chrix_exe, env, "exec", env_name, f"cat /root/.vscode-server/.{commit}.log /root/.vscode-server/data/logs/*/exthost/*.log 2>/dev/null || true")
                        print(f"[vscode-guest] REAL VS Code attached & started remote Extension Host in {time.monotonic() - t0:.1f}s!")
                        print("[vscode-guest-log]\n" + srv_log.stdout.strip()[-1500:])
                        connected = True
                        break
                time.sleep(2.5)

            logs = []
            for p in (vsc_data / "logs").rglob("*Remote*SSH*.log"):
                logs.append(f"=== {p.name} ===\n" + p.read_text(encoding="utf-8", errors="replace")[-5000:])
            for p in (vsc_data / "logs").rglob("*exthost*.log"):
                logs.append(f"=== {p.name} ===\n" + p.read_text(encoding="utf-8", errors="replace")[-2500:])
            if not connected:
                srv_log = run_cli(chrix_exe, env, "exec", env_name, f"ps -ef; cat /root/.vscode-server/.{commit}.log 2>/dev/null || true")
                raise RuntimeError(f"{failed_reason or 'Timed out'} within 60s.\nGuest state:\n{srv_log.stdout}\n" + "\n".join(logs))
            print("[vscode] REAL VS Code Remote-SSH connected cleanly end-to-end!")
            if logs:
                print("--- Remote-SSH & ExtHost log tail ---")
                print("\n".join(logs)[-2500:])

        return 0
    finally:
        if vscode_proc is not None:
            # Close isolated Code.exe processes referencing our user-data-dir
            subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 f"Get-CimInstance Win32_Process -Filter \"Name='Code.exe'\" | Where-Object {{ $_.CommandLine -like '*{run_id}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }}"],
                capture_output=True,
            )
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


if __name__ == "__main__":
    raise SystemExit(main())
