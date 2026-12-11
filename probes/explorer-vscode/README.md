# Explorer (Cloud Files API) & VS Code Remote-SSH Prototypes

Standalone non-intrusive prototypes under `probes/explorer-vscode/` verifying Windows 11 desktop integration against a live Chrix Linux VM without kernel drivers, administrator privileges, or modifications to `native/` or `product/`.

> **Productisation (2026-12-10)**: these are evidence-only prototypes now; the shipped path lives in the product tree — Cloud Files backend in `native/cloudfiles/cfbridge.cpp` + `product/CloudFiles.cs`, SSH export/key/`ProxyCommand` in `product/SshTools.cs`, tool disk + `vscode-server` pre-seeding in `product/Storage.cs` / `product/VsCodePrep.cs`, with commands `chrix mount|unmount|workspace|open`, `chrix ssh key|enable|config|proxy`, `chrix storage grow`, `chrix vscode prep`, and the live acceptance script `tests/desktop-live/run.py`. Details: `docs/evidence/2026-12-10-w24-desktop-delivery.md`.

## Contents

- [cf_probe.cpp](cf_probe.cpp): Minimal non-elevated Win32 `cldapi.dll` probe validating `CfGetPlatformInfo`, `CfRegisterSyncRoot`, `CfConnectSyncRoot`, `FETCH_PLACEHOLDERS`, `FETCH_DATA`, local write/read, and clean teardown.
- [cfbridge.cpp](cfbridge.cpp): Native Win32 Cloud Files DLL (`cfbridge.dll`, compiled with MSVC `/std:c++20 /guard:cf /CETCOMPAT`).
- [ChrixExplorerBridge](ChrixExplorerBridge/Program.cs): `.NET 11` (`AllowUnsafeBlocks=false`) bridge connecting `cfbridge.dll` to a live Chrix guest (`chrix.exe run/upload/download`) with lazy directory placeholders, on-demand read hydration, symlink skipping, atomic write-back via `upload` + `os.replace`, and delete/rename forwarding.
- [explorer_live_test.py](explorer_live_test.py): End-to-end Explorer test booting `amd64 jit` Ubuntu, mounting Cloud Files sync root in `%LOCALAPPDATA%\Chrix\...`, enumerating via `Shell.Application` COM (`explorer.exe` shell namespace), hydrating nested files, editing/creating/deleting from Windows, and verifying guest visibility.
- [vscode_ssh_test.py](vscode_ssh_test.py): End-to-end SSH/SFTP & optional real VS Code (`--launch-vscode`) test exporting `ssh_config` via `tools/chrix-desktop-export.py`, starting guest `sshd`, running Windows `ssh.exe` & `sftp.exe` remote edits, and verifying live VS Code `Remote - SSH` attachment to `code-server` inside the Chrix Ubuntu VM.
