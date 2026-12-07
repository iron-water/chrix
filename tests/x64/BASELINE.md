# What the frozen Ubuntu loader actually requires

This is one specific `ld-linux-x86-64.so.2` (`c0b20d6e1ced12abfe0b1ef2b5b68017950beaaea3df69eb6949d73e0ecf7b40`)
and `libc.so.6` (`9941dc28e68bc5fd788d9cd024c69e68c791d63799e7538a97b6040dd9f50fb6`).
The DSO has a GNU `x86-64-baseline` property. **The dynamic gate is not passed.**

| Gate | Verified | Still needed |
|---|---|---|
| Feature discovery | Before and after the MMX change the real child executes CPUID leaf **0** at `ld+0x1b1e0`. With vendor `ChrixVirtCPU` it takes `+0x1c74f → +0x1b3b3 → +0x1b486 → +0x1b4a8`. It does **not** execute CPUID.1 at `+0x19fb5`, or the store of EDX to `+0x3cb50` at `+0x19fb7`. | A supported, truthful discovery contract for this exact binary. Implementing additional CPUID.1 bits alone cannot populate a leaf the guest never queries. No commercial vendor substitution or guest-data injection. |
| Candidate level 1 | `+0x1ad83` tests the **complement of the loader's cached active features** against `0x07808100`: CX8, CMOV, MMX, FXSR, SSE and SSE2. If it passes, `+0x1af08..1af11` also checks raw EDX bit 0 (FPU). This second condition is static disassembly, not a branch reached in this run. | On XFP2 the directly queried leaf is `0x01808110`: the unmet architectural bits in this gate are **FPU, SSE, SSE2**. Arithmetic/stack/conversion/exception coverage is incomplete; selected XMM integer operations and FX state transport are not sufficient to set those bits. AVX/XSAVE and x86-64-v2 are not required for level 1. |
| User-visible result | The original interpreter loads and maps the matching libc but rejects its ISA level. | Exact `G5-DYNAMIC libc write`, a supervisor-confirmed **child** exit 37 and **worker** exit 0. Nothing establishes that no other blocker follows level 1. |

## What changed in the CPU and kernel

* MM0–7 are the **physical** low 64 bits of the existing x87 payload, not separate
  state or XMM registers. A nonzero x87 TOP requires mapping/rotating the logical ST
  slots in FXSAVE order. MMX writes the all-ones sign/exponent and sets all valid tags;
  EMMS empties the tags without erasing the eight physical payloads. Integer flags and
  MXCSR are preserved. The original MMX moves, packs, unpacks, compares, shifts,
  saturated/wrapping arithmetic, multiply/high/multiply-add and logic forms are all
  exercised against assembled Linux reference instructions.
* MMX reads permit unaligned addresses with AC clear. The low-half unpack memory
  forms read **four bytes**, not eight. With AC set or a noncanonical address, the
  real Linux oracle distinguishes #AC, #GP and #SS, including the RBP/R13 difference.
  For faulting MMX stores the native machine produced both the incoming TOP and zero:
  compare the physical 80-bit payloads, FTW, flags, original RIP, and unchanged memory,
  allowing only this representation difference. The successful path checks the complete
  logical image. `mmx-oracle.c` captures *fault-time* FP state from the signal frame.
* Pending x87 exceptions fault before the MMX data access. The kernel stamps
  `kw_regs._pad` (offset 276) with `0x58465032` at the handoff; no change in packet
  size. The worker sets CPUID.MMX only on that packet. The existing synchronous trap
  channel uses tagged #MF/#AC/#SS events. The guest kernel translates them into
  Linux signals, addresses and trap numbers; signal handlers may edit the saved state
  and retry the same RIP. No MMX capability is advertised to the older kernel.
* The XMM forms share the lane arithmetic, **not** the MMX tag mutation or exception
  checks. Their independent `oracle.sse2i.tsv` includes SSE2 integer arithmetic,
  comparisons, saturation, products, averages, SAD, shifts and interleaves. The
  separate `oracle.x87env.tsv` covers FWAIT, FNINIT/FNCLEX, FLDCW/FNSTCW and
  both FNSTSW forms: this is environmental support, not an x87 arithmetic unit.

## Reproduction

From Windows in this worktree run `python tools/chrix-x64-steps.py run`, then
`python tests/x64/check-step-evidence.py EVIDENCE`. Schema 6 binds the original
five files and the three new independent files; historical schemas retain their
original scope. Only the native oracle fixtures, never the guest ELF or signed DSO,
execute on the Linux builder CPU.

If the frozen G5 cache is missing, `tests/x64/build-clean-kernel.sh OUT ROOTFS SRC
CONFIG` uses a locally available LLVM-22 toolchain root, the pinned unkernel checkout,
and the hash-checked G5 config. It builds in its own writable work area with the first
two inputs mounted read-only. Optional fifth argument `PREVIOUS_CLEAN_OUT` overlays
a **completed clean build from this worktree**, retaining its original objects. Use a
new `OUT`, no network, and avoid performance windows. Stage the returned x64 kernel
alongside a fresh worker as in [XMM.md](XMM.md).

```powershell
wsl -d Ubuntu-26.04 --cd "$PWD" --exec python3 tests/x64/build-mmx-probes.py .work/mmx-guests
foreach ($test in 'mmx-task','mmx-mf','mmx-address','x87-env') {
    python tests/x64/boot-xmm-guest.py $test .work/mmx-guests --runtime $env:CHRIX_RUNTIME
}
python tests/x64/boot-xmm-guest.py dynamic .work/amd64-pxor/guests-final --runtime $env:CHRIX_RUNTIME
```

Run `mmx-old` separately with the **same worker** and the old x64 kernel. It must
observe MMX clear; `mmx-mf` must refuse that pair, not claim an untested signal path.
