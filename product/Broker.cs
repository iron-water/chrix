// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
using Chrix.Devices;
namespace Chrix.Product;

internal sealed record BootPlan(
    string Runtime,
    string Initrd,
    string Digest,
    string Cmdline,
    uint Ram,
    string Mode,
    string? Lower,
    string? LowerHash,
    string? Upper,
    string? Share,
    bool ShareWrite,
    bool Network,
    string[] Forwards,
    int Timeout,
    string Arch = "arm64",
    bool Observe = false,
    string? InstanceId = null,
    string? RangeManifest = null,
    string? RangeUrl = null,
    string[]? AllowHostCmds = null,
    bool AllowShm = false,
    uint Cpus = 1,
    string? KernelPath = null,
    string? KernelSha256 = null,
    bool AdminOptIn = false,
    bool LargePages = false,
    string? CpuAffinity = null,
    string? Priority = null,
    uint CpuRateCapPct = 0,
    bool FastNetwork = false,
    bool AdminFirewall = false,
    string? EtwDir = null,
    string? SharedAotName = null);

internal static class Broker
{
    [StructLayout(LayoutKind.Sequential)]
    struct ChrixLaunchOpts
    {
        internal uint Size;
        internal uint Flags;
        internal nint RamSection;
        internal ulong AffinityMask;
        internal uint PriorityClass;
        internal uint CpuRateCapPct;
        internal uint IoPriority;
        internal uint MemPriority;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct SecurityAttributes
    {
        internal int Length;
        internal nint SecurityDescriptor;
        internal int InheritHandle;
    }

    [DllImport("chrix-job", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern nint chrix_launch_owned_ex(in Guid session, SafeProcessHandle guardian, nuint ownerJob, string arguments, uint ram, uint machine, nint input, nint output, nint requests, nint responses, in ChrixLaunchOpts opts);

    [DllImport("chrix-job", ExactSpelling = true)]
    static extern int chrix_query_worker_metrics(nint session, out ulong affinityOut, out uint priorityOut, out uint elevatedOut, out uint pidOut);

    [DllImport("chrix-job", ExactSpelling = true)]
    static extern uint chrix_wait(nint session, uint milliseconds, out uint code);

    [DllImport("chrix-job", ExactSpelling = true)]
    static extern void chrix_close(nint session);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileMappingW(nint file, ref SecurityAttributes sa, uint protect, uint maxHigh, uint maxLow, string? name);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern nuint GetLargePageMinimum();

    static SafeFileHandle? TryCreateLargePageSection(uint ramMiB)
    {
        if (!OperatingSystem.IsWindows()) return null;
        if (!HostCapabilities.TryEnablePrivilege("SeLockMemoryPrivilege")) return null;
        ulong lpMin = (ulong)GetLargePageMinimum();
        if (lpMin < 4096) return null;
        ulong rawBytes = (ulong)ramMiB << 20;
        ulong aligned = (rawBytes + lpMin - 1UL) & ~(lpMin - 1UL);
        var sa = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), SecurityDescriptor = 0, InheritHandle = 1 };
        const uint pageReadWrite = 0x04;
        const uint secCommit = 0x08000000;
        const uint secLargePages = 0x80000000;
        var h = CreateFileMappingW(-1, ref sa, pageReadWrite | secCommit | secLargePages, (uint)(aligned >> 32), (uint)aligned, null);
        if (h.IsInvalid) { h.Dispose(); return null; }
        return h;
    }

    internal static int Run(BootPlan p, Stream input, Stream output, Control? control = null, CancellationToken cancel = default)
    {
        if (p.Mode is not ("interp" or "jit") || p.Ram is < 48 or > 1536 || p.Cpus is < 1 or > 8 || p.Timeout is < 1 or > 86400 || p.Cmdline.Length > 450 || p.Cmdline.Any(c => c < ' ' || c > '~' || c == '"' || c == '\\') || p.Digest.Length != 64)
            throw new ArgumentException("invalid launch parameters");
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new PlatformNotSupportedException("requires Windows x64");

        var (brokerElevated, _) = HostCapabilities.QueryElevation();
        if (brokerElevated && !p.AdminOptIn)
            throw new UnauthorizedAccessException("elevated broker requires explicit --admin-opt-in (Worker still remains in non-elevated zero-capability AppContainer)");

        var sched = AdminScheduler.Resolve(p.CpuAffinity, p.Priority, p.CpuRateCapPct, p.AdminOptIn, p.Cpus);
        if (sched.Degraded)
            Console.Error.WriteLine($"[scheduler] degraded priority={sched.PriorityName} reason={sched.DegradedReason}");

        string? sharedAotPath = null;
        if (p.Arch == "amd64")
        {
            if (!string.IsNullOrWhiteSpace(p.SharedAotName))
                sharedAotPath = SharedCacheService.TryResolveReadOnlyArtifact("aot", p.SharedAotName, "amd64");
            else if (!File.Exists(Path.Combine(Path.GetDirectoryName(Path.GetFullPath(p.Runtime)) ?? p.Runtime, "x64", "chrix-aot.dll")))
                sharedAotPath = SharedCacheService.TryResolveReadOnlyArtifact("aot", "default", "amd64");
        }

        using var admission = Admission.Take(p.Ram);
        using var init = File.OpenRead(p.Initrd);
        if (!Convert.ToHexString(SHA256.HashData(init)).Equals(p.Digest, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("initramfs digest mismatch");

        IBlock? roBlock = null; RangeBlock? rangeBlock = null;
        try
        {
            if (p.RangeManifest != null && p.RangeUrl != null)
            {
                string cacheDir = Path.Combine(Workspace.Home, ".range-cache-v1", "adhoc-" + Program.Hash(p.RangeManifest)[..16]);
                rangeBlock = RangeImageStore.OpenBlockFromManifest(p.RangeManifest, p.RangeUrl, cacheDir); roBlock = rangeBlock;
            }
            else if (p.Lower != null && p.Lower.StartsWith("range:", StringComparison.Ordinal))
            {
                rangeBlock = RangeImageStore.OpenBlock(p.Lower[6..]); roBlock = rangeBlock;
            }
            else if (p.Lower != null)
            {
                var ro = new FileStream(p.Lower, FileMode.Open, FileAccess.Read, FileShare.Read);
                try
                {
                    if (!Convert.ToHexString(SHA256.HashData(ro)).Equals(p.LowerHash, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("root image digest mismatch");
                    roBlock = new FileBlock(ro, true);
                }
                catch { ro.Dispose(); throw; }
            }

            if (p.Upper != null && (Path.GetFileName(p.Upper) != "overlay.ext4" || File.GetAttributes(p.Upper).HasFlag(FileAttributes.ReparsePoint)))
                throw new InvalidDataException("not an owned upper disk");
            using var rw = p.Upper == null ? null : new FileStream(p.Upper, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            if (rw != null)
            {
                Span<byte> sb = stackalloc byte[136]; rw.Position = 1024; rw.ReadExactly(sb);
                if (rw.Length % 512 != 0 || sb[56] != 0x53 || sb[57] != 0xef || !sb.Slice(120, 12).SequenceEqual("chrix-g1-rw\0"u8))
                    throw new InvalidDataException("not a Chrix ext4 upper");
            }

            uint machine = p.Arch switch { "arm64" => 183u, "amd64" => 62u, _ => throw new ArgumentException("unsupported guest ISA / CPU mode") };
            if (p.KernelPath != null)
            {
                if (p.KernelSha256 == null || p.KernelSha256.Length != 64 || !Program.Hash(p.KernelPath).Equals(p.KernelSha256, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("staged kernel digest mismatch");
            }

            // Optional Broker-owned 2 MiB large-page section: Worker gets ONLY this anonymous RAM handle, zero SeLockMemoryPrivilege.
            bool wantLargePages = p.LargePages || HostCapabilities.HasPrivilege("SeLockMemoryPrivilege");
            using var ramSection = wantLargePages ? TryCreateLargePageSection(p.Ram) : null;
            bool largePageBacked = ramSection != null;
            if (p.LargePages && !largePageBacked)
                Console.Error.WriteLine("[memory] large-pages requested but SeLockMemoryPrivilege unavailable; falling back to 4 KiB pages (Tier 0 baseline)");

            using var owner = RuntimeOwner.Start(p.Runtime, p.Initrd, machine, p.InstanceId, p.KernelPath, sharedAotPath, brokerElevated && p.AdminOptIn);
            using var share = p.Share == null ? null : new NinePShare(p.Share, p.ShareWrite);

            string netExe = Path.Combine(p.Runtime, "chrix-net.exe");
            using var adminFw = p.Network ? AdminNetworkScope.Activate(owner.Id, netExe, p.Forwards, p.AdminFirewall, p.AdminOptIn) : null;
            bool fastNet = p.FastNetwork || (brokerElevated && p.AdminOptIn);
            using var net = p.Network ? new NetworkBackend(netExe, p.Forwards, fastNet) : null;

            using var hostCmd = p.AllowHostCmds != null ? new HostCommandBroker() : null;
            if (hostCmd != null) foreach (var spec in p.AllowHostCmds!) hostCmd.RegisterSpec(spec);
            using var shm = p.AllowShm ? new ShmStore() : null;
            using var etw = !string.IsNullOrWhiteSpace(p.EtwDir) ? AdminEtwSession.Start(p.EtwDir, p.InstanceId ?? owner.Id.ToString("N")[..8]) : null;

            using var cin = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable);
            using var cout = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
            using var req = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
            using var rsp = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable);

            Guid epoch = Guid.NewGuid();
            var session = new ResourceSession(roBlock, rw == null ? null : new FileBlock(rw, false), share, epoch, control != null ? control.Service : b => b.AsSpan().SequenceEqual("G3-CONTROL-PING"u8) ? b : "DENY"u8.ToArray(), net, hostCmd != null ? hostCmd.DispatchGuest : null, shm != null ? b => shm.Handle(b, fromGuest: true) : null, p.Cpus);
            if (hostCmd != null) session.OnRevokeHostCmd = hostCmd.RevokeAll;
            if (shm != null) session.OnRevokeShm = shm.Revoke;
            if (control != null)
            {
                control.Revoke = kind => { if (kind == "network") adminFw?.Dispose(); session.Revoke(kind); };
                control.Resize = session.Resize; control.HostCmd = hostCmd; control.Shm = shm;
            }
            if (control != null && p.Observe)
            {
                string kernel = Program.Hash(Path.Combine(p.Runtime, "chrix-kernel.dll"));
                byte[]? sample = null; session.Observe = z => Volatile.Write(ref sample, z);
                control.Observation = () => { var z = Volatile.Read(ref sample); return session.Observe == null || z == null ? null : System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new { kernelSha256 = kernel, executionExits = BinaryPrimitives.ReadUInt64LittleEndian(z), syscalls = BinaryPrimitives.ReadUInt64LittleEndian(z.AsSpan(8)), pageFaults = BinaryPrimitives.ReadUInt64LittleEndian(z.AsSpan(16)) }); };
            }

            var launchOpts = new ChrixLaunchOpts
            {
                Size = (uint)Marshal.SizeOf<ChrixLaunchOpts>(),
                Flags = (brokerElevated && p.AdminOptIn) ? 1u : 0u,
                RamSection = ramSection != null ? ramSection.DangerousGetHandle() : 0,
                AffinityMask = sched.AffinityMask,
                PriorityClass = sched.PriorityClass,
                CpuRateCapPct = sched.CpuRateCapPct,
                IoPriority = sched.IoPriority,
                MemPriority = sched.MemPriority
            };

            string args = $"{p.Digest} \"{p.Cmdline}\" {p.Ram} {p.Mode} {epoch:N} {machine}";
            nint job = chrix_launch_owned_ex(owner.Id, owner.Guardian, owner.RemoteJob, args, p.Ram, machine, cin.ClientSafePipeHandle.DangerousGetHandle(), cout.ClientSafePipeHandle.DangerousGetHandle(), req.ClientSafePipeHandle.DangerousGetHandle(), rsp.ClientSafePipeHandle.DangerousGetHandle(), in launchOpts);
            if (job == 0) throw new IOException("isolated worker launch refused");
            // Release broker copy of large-page section handle immediately; worker holds its inherited mapping.
            ramSection?.Dispose();

            ulong appliedAff = 0; uint appliedPrio = 0, workerElev = 0, workerPid = 0;
            chrix_query_worker_metrics(job, out appliedAff, out appliedPrio, out workerElev, out workerPid);

            Task? rpc = null, reader = null; uint exit = 255;
            try
            {
                cin.DisposeLocalCopyOfClientHandle(); cout.DisposeLocalCopyOfClientHandle(); req.DisposeLocalCopyOfClientHandle(); rsp.DisposeLocalCopyOfClientHandle();
                rpc = Task.Run(() => session.Serve(req, rsp));
                reader = Task.Run(() => cout.CopyTo(output));
                bool keys = !Console.IsInputRedirected; bool old = false;
                if (keys) { old = Console.TreatControlCAsInput; Console.TreatControlCAsInput = true; }
                try
                {
                    if (!keys) _ = Task.Run(async () => { try { await input.CopyToAsync(cin); cin.Close(); } catch (Exception ex) when (ex is IOException or ObjectDisposedException) { } });
                    long deadline = Environment.TickCount64 + p.Timeout * 1000L;
                    for (; ; )
                    {
                        cancel.ThrowIfCancellationRequested();
                        if (rpc.IsFaulted) rpc.GetAwaiter().GetResult();
                        if (reader.IsFaulted) reader.GetAwaiter().GetResult();
                        if (keys)
                        {
                            if (!Console.IsOutputRedirected) session.Resize(Math.Clamp(Console.WindowWidth, 1, 1024), Math.Clamp(Console.WindowHeight, 1, 1024));
                            while (Console.KeyAvailable)
                            {
                                var k = Console.ReadKey(true);
                                string text = k.Key switch { ConsoleKey.Enter => "\r", ConsoleKey.Backspace => "\x7f", ConsoleKey.UpArrow => "\x1b[A", ConsoleKey.DownArrow => "\x1b[B", ConsoleKey.RightArrow => "\x1b[C", ConsoleKey.LeftArrow => "\x1b[D", _ => k.KeyChar.ToString() };
                                cin.Write(System.Text.Encoding.UTF8.GetBytes(text)); cin.Flush();
                            }
                        }
                        uint result = chrix_wait(job, keys ? 15u : 100u, out exit);
                        if (result == 0) break;
                        if (result != 258) throw new IOException("wait failed");
                        if (Environment.TickCount64 >= deadline) throw new TimeoutException("guest deadline");
                    }
                }
                finally { if (keys) Console.TreatControlCAsInput = old; }
            }
            finally
            {
                chrix_close(job); // Closing the job wakes the pipe services and cannot leave a detached worker.
                if (reader != null && !reader.Wait(10000)) throw new IOException("output drain timed out");
                if (rpc != null && !rpc.Wait(10000)) throw new IOException("resource drain timed out");
                if (etw != null) etw.StopAndWriteRedactedSummary(new { workerPid, cpus = p.Cpus, ramMiB = p.Ram, mode = p.Mode, exit });
            }

            if (rangeBlock != null) Console.Error.WriteLine($"[range] fetchedChunks={rangeBlock.FetchedChunks} cacheHits={rangeBlock.CacheHitChunks} fetchedBytes={rangeBlock.FetchedBytes} sparse={rangeBlock.IsSparseFile}");
            if (hostCmd != null || shm != null) Console.Error.WriteLine($"[ipc] hostCmdAllowed={hostCmd?.AllowedCalls ?? 0} hostCmdDenied={hostCmd?.DeniedCalls ?? 0} shmOps={shm?.GuestOps ?? 0} shmDenied={shm?.DeniedOps ?? 0}");
            string tier = (brokerElevated && p.AdminOptIn)
                ? "admin-accelerated"
                : ((largePageBacked || sharedAotPath != null || sched.AffinityMask != 0) ? "userspace-with-1a-prep" : "userspace-baseline");
            Console.Error.WriteLine($"[broker] appContainer=true capabilities=0 workerElevated={workerElev != 0} jobLimit=1 tier={tier} largePages={largePageBacked} affinity=0x{appliedAff:x} priority=0x{appliedPrio:x} cpuCapPct={sched.CpuRateCapPct} netFast={fastNet} fwRules={adminFw?.ActiveRules ?? 0} sharedAot={sharedAotPath != null} calls={session.Calls} denied={session.Denied} exit={exit}");
            return unchecked((int)exit);
        }
        finally { roBlock?.Dispose(); }
    }
}
