# Offline Windows qualification

Take the unpacked self-contained build and `tools/chrix-clean-host.ps1` to the **authorized** test machine. Obtain the expected SHA-256 of `inventory.json` independently from the integrator; do not derive a trust pin from the package under test. Use the built-in x64 Windows PowerShell 5.1 as an ordinary non-elevated user. No SDK, Python, Node, WSL, installers, network probes or policy changes are needed. Use a trusted local volume, not a share/reparse path. If organizational policy blocks execution, record it; do not bypass it.

```powershell
# Set $b and $pin to the supplied local package directory and independent digest.
.\tools\chrix-clean-host.ps1 -Mode Preflight -Bundle $b -ExpectedInventorySha256 $pin

# ONLY on a separately provisioned clean workstation whose operator has confirmed it is
# offline, has no SDK/custom SDK locations, and has hardware virtualization disabled:
.\tools\chrix-clean-host.ps1 -Mode Run -IndependentOfflineHost -Bundle $b -ExpectedInventorySha256 $pin -Out C:\ChrixTests\new-01

# Developer-only regression (NEW output; includes stock Windows PowerShell 5.1 and real guest):
.\tests\clean-host\check.ps1 -Bundle $b -ExpectedInventorySha256 $pin -Out C:\ChrixTests\new-dev-check -Smoke
```

**Interpretation.** Preflight prints JSON to stdout, executes no package binary, and creates no output directory. Exit `0` means the inspector ran, **not** clean-host approval: `cleanHostPassed` is always false here. Required measured conditions include Windows 11 client build 22000+, native x64 and 64-bit shell, a non-elevated token, an absent hypervisor, firmware virtualization disabled, no enabled WSL/VM features, no detected .NET/Windows SDK and no Node on PATH. SDK detection uses standard directories, registration, environment and executable search paths; it cannot prove the absence of every private tool installation. Missing/inaccessible signals remain unknown and block the strict run. `-IndependentOfflineHost` is an operator attestation, not a switch to override these measurements. No host NIC is disconnected or tested with external traffic.

Run first verifies the pinned inventory, every file, absence of unlisted files and all three asset hashes. A qualification refusal (exit `2`) does not create an instance. `-DevelopmentSmoke` is a separate mode, cannot be combined with the attestation and can **never** report `clean-host-pass`. It still requires ordinary-user Windows x64 and a verified package. The actual lifecycle uses a fresh `CHRIX_HOME` under the named output, `restricted --offline`, a bounded readiness check, Ubuntu's `/etc/os-release`, real `/proc/1/exe`, no eth0 or 9P mount, and a normal `stop` with both client and broker exit 0. Errors (exit `1`) are not passes. Only a completed, qualified and attested run may set `cleanHostPassed=true`.

**Output and recovery.** A run writes `result.json` in the new output root and retains the disposable instance under `home\offline-check`. The report contains sanitized conditions, digests, exit results and PID 1; not host/user names, raw boot logs, identifiers, credentials or user files. On failure the script attempts `stop` for this instance; if `brokerStillRunning` is true, explicitly set `CHRIX_HOME` to **this run's** `home` in a fresh shell and run `& "$b\chrix.exe" stop offline-check`. Check `& "$b\chrix.exe" list` shows stopped; retain the report and manually remove only your confirmed, disposable run directory if desired. No automatic disk deletion, no overwrite and no host-wide cleanup. Retry with a new destination.

**Observed on the development host:** running `check.ps1 -Smoke` with builtin Windows PowerShell 5.1 and inventory `52d78d541cb7965a5a1e06321cafa5f45bac65ce39ff2c231d84362d096023ea` verified 41 files. Wrong pin, changed CLI and unqualified strict run created no instance. The actual restricted Ubuntu 26.04 guest returned `/usr/lib/systemd/systemd`, had neither eth0 nor a 9P mount, and both stop and broker exited 0. Hypervisor/WSL features and SDKs were present, so the result was `development-smoke-only`, **not a qualified clean-machine pass**.
