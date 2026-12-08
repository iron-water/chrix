# Same-workload comparisons with WSL2 and unkernel

This is a **development diagnostic**, not an overall feature percentage. It builds a freestanding Linux process test from one C implementation for two guest ISAs. Each reference receives byte-identical application bytes to its Chrix counterpart:

| Pair | Same input | Execution path |
| --- | --- | --- |
| WSL2 x86-64 ↔ Chrix AMD64 | Same static ELF, verified on both sides. | Ordinary process in an existing x64 WSL2 distribution versus a child in the Chrix x64 kernel. No WSL restart, install, configuration change or WSL-as-Chrix-backend. |
| unkernel ARM64 ↔ Chrix ARM64 | Same ELF **and** same initramfs. | Pinned local Node/wasm reference versus Chrix ARM64 JIT. Single vCPU, 256 MiB, no network or disks on these two paths. |

The application first checks nonblocking packet pipes, invalid flags and short packet reads. Then it executes 128 sequential child/pipe/`wait4` handshakes; the child's write must leave the parent's page unchanged, exactly one byte must arrive, and each child must exit 37. Finally it calculates CRC32 of the same generated 256 KiB buffer and compares with `c133e990`. The application itself must exit 37. A separate guest-only PID 1 checks that exit code before requesting poweroff. **Only the unprivileged application is executed in WSL2.**

Build in Linux with the pinned Zig 0.16.0 toolchain and `readelf`. Use a **new** output directory also accessible in Windows:

```sh
python3 -B tests/parity/build.py --zig "$ZIG" --out .work/parity-inputs
```

Record the printed manifest digest. Supply it, the independently obtained bundle inventory digest and the local archive from the pinned [unkernel release](https://github.com/pithings/unkernel/releases/tag/v0.3.0-261202-b033dc7) to the Windows runner:

```powershell
python -B tests/parity/run.py --reference wsl2 unkernel --distro Ubuntu-26.04 `
  --bundle $bundle --bundle-pin $bundlePin --inputs .work/parity-inputs --input-pin $inputPin `
  --archive $unkernelTgz --pairs 10
```

One reference can be selected on its own. `--distro` must name the intended already-running WSL2 distribution. The collector validates the independently pinned package and fixture inputs, retains every log, alternates run order, excludes warm-up, and requires every result in a measured pair to satisfy the oracle. It times from stdout marker to marker on the **same Windows clock**; boot and shutdown are not included. A failed gate keeps its full failing round but cannot receive a speed score. p50/p95 and the paired-median bootstrap interval are reported **per workload and reference**. Console transport and small-sample noise, the WSL2 VM's existing resource allocation and the absence of a controlled power/idle window make these diagnostics, not a WSL2 cold-start, memory, `npm install`, or product-parity certificate.

For an interleaved worker-only A/B trial, select `--reference previous --previous-bundle $old --previous-pin $oldPin` (ARM64) or `--reference previous-amd64` with the same two previous-package arguments. The collector refuses that comparison if anything other than `worker/Chrix.Worker.exe` differs. `dotnet run --project native/g2/managed/Chrix.G2.csproj -c Release -- check-alu` compares valid and reserved register-ALU encodings in hot blocks against the checked interpreter, including flags, W/X widths and the architectural uses of register 31.

The [provisional functional catalog](catalog.json) tracks WSL2 and unkernel **separately**. Run `python tests/parity/coverage.py PATH_TO_REPORT --report-pin EXPECTED_SHA256` against a trusted complete dual-reference run. It checks the paired trials, exits, log identities and markers, and credits only the two workflows observed here. An unaudited denominator cannot establish product-wide coverage; the tool deliberately returns `productCoveragePercent: null`. Test the receipt validator with `python tests/parity/test_coverage.py`.
