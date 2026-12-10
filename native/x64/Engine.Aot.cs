// SPDX-License-Identifier: GPL-2.0-or-later
// W1.3 Offline AOT Native DLL Bridge (zero unsafe in C#, single-process safe model).
// Loads a pre-compiled Clang -O3 Win64 DLL (chrix-aot.dll) from the trusted worker
// directory, invokes whole-function AOT slices via normal P/Invoke on the same managed
// thread stack, and maintains 100% SMC/TLB/architectural coherence with Mmu and Cpu.
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using Chrix.G2;

namespace Chrix.X64;

internal sealed partial class Cpu
{
    const int AotExitCont = 0, AotExitBudget = 1, AotExitFallback = 2, AotExitFault = 3,
              AotExitSmc = 4, AotExitSyscall = 5, AotExitDe = 6, AotExitAlign = 7, AotExitMarkCode = 8;

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint AotU32Fn();
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate void AotMarkFn(uint vcpuId, uint frame);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate void AotInvFn(uint frame);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int AotRunFn([In, Out] ulong[] state);

    sealed class AotLibrary
    {
        internal readonly nint Handle;
        internal readonly AotRunFn Run;
        internal readonly AotMarkFn MarkCode;
        internal readonly AotInvFn Invalidate;
        internal readonly uint Pages, Entries;
        internal AotLibrary(nint h, AotRunFn r, AotMarkFn m, AotInvFn inv, uint pages, uint entries)
        { Handle = h; Run = r; MarkCode = m; Invalidate = inv; Pages = pages; Entries = entries; }
    }

    static readonly object AotLoadLock = new();
    static AotLibrary? SharedAot;
    static bool SharedAotTried;

    AotLibrary? aotLib;
    readonly ulong[] aotState = new ulong[101]; // 808 bytes, 1:1 with AotState in aot_runtime.h
    readonly ulong[] aotCodeFrames = new ulong[(1536 * 256 / 64) + 2];
    const int AotRejectSize = 65536, AotRejectMask = AotRejectSize - 1;
    readonly ulong[] aotRejectKeys = new ulong[AotRejectSize];
    internal bool UsingAot => aotLib != null;
    internal bool DiagnoseAotTrace { get; set; }
    ulong aotTraceCounter;
    internal bool IsKnownAotFrame(uint frame) { uint pg = frame >> 12; return (pg >> 6) < (uint)aotCodeFrames.Length && (aotCodeFrames[pg >> 6] & (1UL << (int)(pg & 63))) != 0; }
    void SetKnownAotFrame(uint frame) { uint pg = frame >> 12; if ((pg >> 6) < (uint)aotCodeFrames.Length) aotCodeFrames[pg >> 6] |= 1UL << (int)(pg & 63); }
    void ClearKnownAotFrame(uint frame) { uint pg = frame >> 12; if ((pg >> 6) < (uint)aotCodeFrames.Length) aotCodeFrames[pg >> 6] &= ~(1UL << (int)(pg & 63)); }
    static int AotRejectIdx(uint paddr) => (int)(((paddr * 0x9e3779b1U) >> 16) & AotRejectMask);
    static ulong AotRejectTag(uint paddr, uint fgen) => ((ulong)(fgen + 1U) << 32) | paddr;
    internal bool IsAotRejected(uint paddr, uint fgen) => aotRejectKeys[AotRejectIdx(paddr)] == AotRejectTag(paddr, fgen);
    void MarkAotRejected(uint paddr, uint fgen) => aotRejectKeys[AotRejectIdx(paddr)] = AotRejectTag(paddr, fgen);
    internal uint VcpuId { get; set; }
    internal ulong AotSteps;
    internal ulong AotEntries;
    internal ulong AotFallbacks;
    internal ulong AotTlbWalks;
    long aotRunTicks;

    static AotLibrary? TryLoadAot(string? explicitPath)
    {
        nint h = IntPtr.Zero;
        if (explicitPath != null)
        {
            if (!File.Exists(explicitPath) || !NativeLibrary.TryLoad(explicitPath, out h)) return null;
        }
        else
        {
            string local = Path.Combine(AppContext.BaseDirectory, "chrix-aot.dll");
            if (!File.Exists(local) || !NativeLibrary.TryLoad(local, out h)) return null;
        }
        try
        {
            var abi = Marshal.GetDelegateForFunctionPointer<AotU32Fn>(NativeLibrary.GetExport(h, "chrix_aot_abi_version"));
            if (abi() != 1u) { NativeLibrary.Free(h); return null; }
            var pages = Marshal.GetDelegateForFunctionPointer<AotU32Fn>(NativeLibrary.GetExport(h, "chrix_aot_page_count"))();
            var entries = Marshal.GetDelegateForFunctionPointer<AotU32Fn>(NativeLibrary.GetExport(h, "chrix_aot_entry_count"))();
            var run = Marshal.GetDelegateForFunctionPointer<AotRunFn>(NativeLibrary.GetExport(h, "chrix_aot_run"));
            var mark = Marshal.GetDelegateForFunctionPointer<AotMarkFn>(NativeLibrary.GetExport(h, "chrix_aot_mark_code_frame"));
            var inv = Marshal.GetDelegateForFunctionPointer<AotInvFn>(NativeLibrary.GetExport(h, "chrix_aot_invalidate_frame"));
            return new AotLibrary(h, run, mark, inv, pages, entries);
        }
        catch
        {
            NativeLibrary.Free(h);
            return null;
        }
    }

    internal bool EnableAot(string? explicitPath = null)
    {
        if (!OperatingSystem.IsWindows() || M.RamOrigin == IntPtr.Zero) return false;
        AotLibrary? lib;
        if (explicitPath != null)
        {
            lib = TryLoadAot(explicitPath);
        }
        else
        {
            lock (AotLoadLock)
            {
                if (!SharedAotTried) { SharedAot = TryLoadAot(null); SharedAotTried = true; }
                lib = SharedAot;
            }
        }
        if (lib == null) return false;
        aotLib = lib;
        M.OnMarkCodeFrame = frame => lib.MarkCode(VcpuId, frame);
        M.OnInvalidateCodeFrame = frame => { ClearKnownAotFrame(frame); lib.Invalidate(frame); };
        return true;
    }

    const ulong AotMinBudget = 2048UL;

    // Attempt to run from current rip inside the verified Clang -O2/-O3 AOT DLL.
    // Returns: 0 = continue in C# (fallback/budget/SMC), 1 = return terminal Kind in outKind.
    int TryRunAot(out Kind outKind)
    {
        outKind = Kind.Budget;
        var lib = aotLib;
        ulong aotPoll = Math.Max(pollAt, AotMinBudget);
        if (lib == null || Left <= aotPoll) return 0;
        bool hasEntryPa = M.TryPeekExec(rip, out uint entryPa);
        uint entryFrame = hasEntryPa ? (entryPa & ~4095U) : 0U;
        uint entryGen = hasEntryPa ? M.FrameGen(entryFrame) : 0U;
        if (hasEntryPa && IsAotRejected(entryPa, entryGen)) return 0;

        var s = aotState;
        EnsureXmm(false);
        r.AsSpan(0, 16).CopyTo(s.AsSpan(0, 16));
        s[16] = rip;
        s[17] = fs;
        s[18] = gs;
        s[19] = flags | ((ulong)mxcsr << 32);
        s[20] = trapAbi;
        MemoryMarshal.Cast<Vector128<byte>, ulong>(xmm.AsSpan(0, 16)).CopyTo(s.AsSpan(21, 32));
        s[85] = Left;
        s[86] = aotPoll;
        s[87] = 0; // steps_done
        s[88] = 0; // fault_va
        s[89] = 0; // fault_access | misaligned
        s[90] = M.CurrentRoot;
        s[91] = M.CurrentEpoch;
        s[92] = (ulong)M.RamOrigin;
        s[93] = M.Ram.First | ((ulong)M.Ram.End << 32);
        s[94] = M.RamZero | ((ulong)(uint)M.WritesToCode << 32);
        s[95] = (V3Active ? 1UL : 0UL) << 32; // new_code_frame=0 | v3_active
        s[96] = ((ulong)VcpuId << 32);         // xmm_dirty=0 | vcpu_id

        bool diag = diagnoseStats;
        int rc;
        ulong totalDone = 0;
        while (true)
        {
            long t0 = diag ? Stopwatch.GetTimestamp() : 0;
            rc = lib.Run(s);
            if (diag) aotRunTicks += Stopwatch.GetTimestamp() - t0;

            ulong done = s[87];
            if (done != 0)
            {
                if (done > Left) throw new InvalidDataException($"AOT budget overrun: done={done} left={Left}");
                Left -= done;
                Count += done;
                Steps += done;
                AotSteps += done;
                totalDone += done;
                s[87] = 0;
            }
            if (rc == AotExitMarkCode)
            {
                uint frame = (uint)s[95];
                SetKnownAotFrame(frame);
                M.MarkCodeFrameFromAot(frame);
                s[95] = (V3Active ? 1UL : 0UL) << 32;
                s[85] = Left;
                aotPoll = Math.Max(pollAt, AotMinBudget);
                s[86] = aotPoll;
                if (Left > aotPoll) continue;
                rc = AotExitBudget;
            }
            break;
        }

        s.AsSpan(0, 16).CopyTo(r.AsSpan(0, 16));
        rip = s[16];
        flags = (uint)s[19];
        uint newMx = (uint)(s[19] >> 32);
        if (newMx != mxcsr) PutMxcsr(newMx);
        if ((uint)s[96] != 0) // xmm_dirty
        {
            s.AsSpan(21, 32).CopyTo(MemoryMarshal.Cast<Vector128<byte>, ulong>(xmm.AsSpan(0, 16)));
            xmmDirty = true;
        }
        AotEntries = s[98];
        AotFallbacks = s[99];
        AotTlbWalks = s[100];
        if (DiagnoseAotTrace && (++aotTraceCounter % 5000 == 0))
            Console.Error.WriteLine($"[aot-trace] n={aotTraceCounter} rc={rc} rip=0x{rip:x} steps={Steps} aot={AotSteps} ent={AotEntries} fb={AotFallbacks} r0=0x{r[0]:x} r4=0x{r[4]:x}");

        if (totalDone != 0)
        {
            if (hasEntryPa) SetKnownAotFrame(entryFrame);
            if (rc == AotExitFallback && M.TryPeekExec(rip, out uint endPa))
                MarkAotRejected(endPa, M.FrameGen(endPa & ~4095U));
        }
        else if (rc == AotExitFallback || rc == AotExitBudget)
        {
            if (hasEntryPa) MarkAotRejected(entryPa, entryGen);
            else if (M.TryPeekExec(rip, out uint missPa)) MarkAotRejected(missPa, M.FrameGen(missPa & ~4095U));
        }

        if (rc == AotExitSmc)
        {
            ClearKnownAotFrame((uint)s[88]);
            M.NotifySmcFromAot((uint)s[88]);
            return 0;
        }
        if (rc == AotExitFault)
        {
            Address = s[88];
            Direction = (uint)s[89];
            outKind = Kind.Fault;
            return 1;
        }
        if (rc == AotExitAlign)
        {
            Address = s[88];
            Direction = (uint)s[89];
            outKind = Kind.Misaligned;
            return 1;
        }
        if (rc == AotExitDe)
        {
            Address = rip;
            Instruction = 0x5844363444450000UL;
            outKind = Kind.Illegal;
            return 1;
        }
        if (rc == AotExitSyscall)
        {
            if (DiagnoseSyscalls && reportedSyscalls.Count < 128 && reportedSyscalls.Add((long)r[0]))
                Console.Error.WriteLine($"[x64-syscall] nr={(long)r[0]} (first use)");
            nint nb = nativeBox;
            if (nb != IntPtr.Zero)
            {
                Marshal.WriteInt64(nb, 64, (long)r[0]);
                Marshal.WriteInt64(nb, 8, (long)r[6]);
                Marshal.WriteInt64(nb, 16, (long)r[2]);
                Marshal.WriteInt64(nb, 24, (long)r[10]);
                Marshal.WriteInt64(nb, 32, (long)r[8]);
                Marshal.WriteInt64(nb, 40, (long)r[9]);
            }
            else
            {
                Put(8 * 8, r[0]); Put(8, r[6]); Put(16, r[2]); Put(24, r[10]); Put(32, r[8]); Put(40, r[9]);
            }
            r[0] = r[7];
            outKind = Kind.Syscall;
            return 1;
        }
        return 0;
    }
}
