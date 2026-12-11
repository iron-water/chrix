// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace Chrix.Product;

internal sealed class AdminEtwSession : IDisposable
{
    const uint WnodeFlagTracedGuid = 0x00020000u;
    const uint EventTraceFileModeCircular = 0x00000002u;
    const uint EventTraceSystemLoggerMode = 0x02000000u;
    const uint EventTraceControlQuery = 0u;
    const uint EventTraceControlStop = 1u;
    const uint EventControlCodeEnableProvider = 1u;
    const uint TraceLevelInformational = 4u;
    const uint ProcessTraceModeEventRecord = 0x10000000u;

    // .NET Runtime ETW provider GUID: {E13C0D23-CCEC-4E57-931B-9CC2EEE27E43}
    static readonly Guid DotNetRuntimeProvider = new("E13C0D23-CCEC-4E57-931B-9CC2EEE27E43");
    // Windows 11 SystemTrace ETW providers (usable in named private system-logger sessions without NT Kernel Logger conflict)
    static readonly Guid SystemMemoryProvider = new("D1D93EF7-E1F2-4F45-9943-03D245FE6C00");
    static readonly Guid SystemIoProvider = new("3D5C43E3-0F1C-4202-B817-174C0070DC79");
    static readonly Guid SystemProcessProvider = new("151F55DC-467D-471F-83B5-5F889D46FF66");
    // Microsoft-Windows-Windows Defender operational/scan ETW provider
    static readonly Guid WindowsDefenderProvider = new("11CD958A-C507-4EF3-B3F2-5FD9DFBD2C78");

    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    static extern uint StartTraceW(out ulong traceHandle, string instanceName, [In, Out] byte[] properties);

    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    static extern uint ControlTraceW(ulong traceHandle, string? instanceName, [In, Out] byte[] properties, uint controlCode);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    static extern uint EnableTraceEx2(ulong traceHandle, ref Guid providerId, uint controlCode, byte level, ulong matchAnyKeyword, ulong matchAllKeyword, uint timeout, nint enableParameters);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate void EventRecordCallback(nint eventRecord);

    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    static extern ulong OpenTraceW([In, Out] byte[] logfile);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    static extern uint ProcessTrace([In] ulong[] handleArray, uint handleCount, nint startTime, nint endTime);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    static extern uint CloseTrace(ulong traceHandle);

    readonly ulong handle;
    readonly string sessionName;
    readonly string etlPath;
    readonly string metaPath;
    readonly string profile;
    readonly string[] enabledProviders;
    readonly DateTime startedUtc;
    bool stopped;

    internal string SessionName => sessionName;
    internal string EtlPath => etlPath;
    internal string MetadataPath => metaPath;

    AdminEtwSession(ulong handle, string sessionName, string etlPath, string metaPath, string profile, string[] enabledProviders)
    {
        this.handle = handle;
        this.sessionName = sessionName;
        this.etlPath = etlPath;
        this.metaPath = metaPath;
        this.profile = profile;
        this.enabledProviders = enabledProviders;
        startedUtc = DateTime.UtcNow;
    }

    static byte[] BuildPropertiesBuffer(string sessionName, string? logFilePath, uint maxFileMiB = 64, bool systemLogger = false)
    {
        // EVENT_TRACE_PROPERTIES (120 bytes on x64) + LogFileName + LoggerName (UTF-16LE NUL-terminated).
        const int headerSize = 120;
        byte[] nameBytes = Encoding.Unicode.GetBytes(sessionName + "\0");
        byte[] fileBytes = string.IsNullOrEmpty(logFilePath) ? [] : Encoding.Unicode.GetBytes(logFilePath + "\0");
        int total = headerSize + Math.Max(nameBytes.Length, 256) + Math.Max(fileBytes.Length, 1024);
        byte[] buf = new byte[total];
        int logOff = headerSize;
        int nameOff = logOff + Math.Max(fileBytes.Length, 1024);

        // WNODE_HEADER (48 bytes): BufferSize(0), Flags(44)
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0), (uint)total);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(44), WnodeFlagTracedGuid);
        // EVENT_TRACE_PROPERTIES fields:
        // BufferSize(48)=64 KiB, MinimumBuffers(52)=4, MaximumBuffers(56)=32, MaxFileSize(60)=64 MiB,
        // LogFileMode(64)=Circular(|SystemLogger), FlushTimer(68)=1s, LogFileNameOffset(112), LoggerNameOffset(116)
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(48), 64u);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(52), 4u);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(56), 32u);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(60), Math.Clamp(maxFileMiB, 4u, 128u));
        uint mode = EventTraceFileModeCircular | (systemLogger ? EventTraceSystemLoggerMode : 0u);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(64), mode);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(68), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(112), fileBytes.Length > 0 ? (uint)logOff : 0u);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(116), (uint)nameOff);
        if (fileBytes.Length > 0) fileBytes.CopyTo(buf, logOff);
        nameBytes.CopyTo(buf, nameOff);
        return buf;
    }

    internal static object Status()
    {
        var caps = HostCapabilities.Probe();
        bool authorized = caps.IsElevated || caps.HasSystemProfilePrivilege;
        return new
        {
            defaultEnabled = false,
            authorizedForKernelEtw = authorized,
            isElevated = caps.IsElevated,
            hasSystemProfilePrivilege = caps.HasSystemProfilePrivilege,
            profiles = new[] { "clr", "kernel", "full" },
            supportedProviders = new[] { "DotNetRuntime(JIT/GC/Contention/Exceptions)", "SystemMemory(PageFaults)", "SystemIo(Disk/File/Filter)", "SystemProcess", "WindowsDefender" },
            localOnlyStorage = true,
            autoUploadAllowed = false,
            redactionPolicy = "Strips environment variables, usernames, command arguments, file paths, and guest payloads; emits only PIDs, vCPU count, tier, provider event totals, buffer counters, and local .etl SHA-256.",
            fallbackWhenNonElevated = "Use 'chrix start <env> --observe' or 'chrix.x64-stats=1' for zero-privilege user-mode telemetry."
        };
    }

    internal static AdminEtwSession Start(string outDir, string tag, uint maxFileMiB = 64, string profile = "full")
    {
        var caps = HostCapabilities.Probe();
        if (!caps.IsElevated && !caps.HasSystemProfilePrivilege)
            throw new UnauthorizedAccessException("ETW profiling requires elevation or SeSystemProfilePrivilege (default off; use --observe for non-elevated telemetry)");
        HostCapabilities.TryEnablePrivilege("SeSystemProfilePrivilege");

        string normProf = string.IsNullOrWhiteSpace(profile) ? "full" : profile.Trim().ToLowerInvariant();
        if (normProf is not ("clr" or "kernel" or "full"))
            throw new ArgumentException("invalid ETW profile (expected clr|kernel|full)");

        string dir = Path.GetFullPath(outDir);
        Directory.CreateDirectory(dir);
        string stamp = DateTime.UtcNow.ToString("yyyyMMddHHmmss") + "-" + Guid.NewGuid().ToString("N")[..6];
        string name = $"Chrix-DevTrace-{tag}-{stamp}";
        string etl = Path.Combine(dir, $"{name}.etl");
        string meta = Path.Combine(dir, $"{name}.redacted.json");

        bool wantSystem = normProf is "kernel" or "full" && caps.IsElevated;
        byte[] props = BuildPropertiesBuffer(name, etl, maxFileMiB, systemLogger: wantSystem);
        uint rc = StartTraceW(out ulong h, name, props);
        if (rc != 0 && wantSystem)
        {
            // Fallback to standard user-mode ETW logger if private system logger mode is unsupported.
            wantSystem = false;
            props = BuildPropertiesBuffer(name, etl, maxFileMiB, systemLogger: false);
            rc = StartTraceW(out h, name, props);
        }
        if (rc != 0) throw new IOException($"ETW StartTraceW failed (win32={rc})");

        var enabled = new List<string>();
        try
        {
            void TryEnable(string label, Guid guid, ulong keywords, bool required)
            {
                Guid p = guid;
                uint erc = EnableTraceEx2(h, ref p, EventControlCodeEnableProvider, (byte)TraceLevelInformational, keywords, 0UL, 0, 0);
                if (erc == 0) enabled.Add(label);
                else if (required) throw new IOException($"ETW EnableTraceEx2({label}) failed (win32={erc})");
            }

            if (normProf is "clr" or "full")
            {
                // .NET Runtime: GC(0x1) | JIT(0x10) | Contention(0x4000) | Exception(0x8000)
                TryEnable("DotNetRuntime", DotNetRuntimeProvider, 0xC011UL, required: normProf == "clr");
            }
            if (wantSystem)
            {
                // SystemMemory: hard faults (0x02) + all page faults (0x04) + virtual alloc (0x20)
                TryEnable("SystemMemory", SystemMemoryProvider, 0x26UL, required: false);
                // SystemIo: disk I/O (0x01) + file I/O (0x04) + file init (0x10)
                TryEnable("SystemIo", SystemIoProvider, 0x15UL, required: false);
                // SystemProcess: process + thread + image load (0x07)
                TryEnable("SystemProcess", SystemProcessProvider, 0x07UL, required: false);
            }
            if (normProf is "kernel" or "full")
            {
                // Best-effort Windows Defender operational scan provider (detects WdFilter stalls)
                TryEnable("WindowsDefender", WindowsDefenderProvider, ulong.MaxValue, required: false);
            }
            if (enabled.Count == 0)
                TryEnable("DotNetRuntime", DotNetRuntimeProvider, 0x8011UL, required: true);

            return new AdminEtwSession(h, name, etl, meta, normProf, enabled.ToArray());
        }
        catch
        {
            byte[] stopProps = BuildPropertiesBuffer(name, null);
            ControlTraceW(h, name, stopProps, EventTraceControlStop);
            throw;
        }
    }

    internal static object AnalyzeRedacted(string etlPath)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows required");
        string full = Path.GetFullPath(etlPath);
        if (!File.Exists(full)) throw new FileNotFoundException("ETL file not found", full);

        var counts = new Dictionary<string, long>(StringComparer.Ordinal);
        long totalEvents = 0;
        long firstTs = long.MaxValue, lastTs = 0;
        EventRecordCallback cb = recPtr =>
        {
            if (recPtr == 0) return;
            // EVENT_RECORD -> EventHeader (offset 0): Size(0), HeaderType(2), Flags(4), EventProperty(6),
            // ThreadId(8), ProcessId(12), TimeStamp(16, int64), ProviderId(24, 16 bytes Guid)
            long ts = Marshal.ReadInt64(recPtr, 16);
            if (ts > 0)
            {
                if (ts < firstTs) firstTs = ts;
                if (ts > lastTs) lastTs = ts;
            }
            byte[] gb = new byte[16];
            Marshal.Copy(recPtr + 24, gb, 0, 16);
            var prov = new Guid(gb);
            string bucket = prov == DotNetRuntimeProvider ? "DotNetRuntime"
                : prov == SystemMemoryProvider ? "SystemMemory"
                : prov == SystemIoProvider ? "SystemIo"
                : prov == SystemProcessProvider ? "SystemProcess"
                : prov == WindowsDefenderProvider ? "WindowsDefender"
                : "Other:" + prov.ToString("D")[..8];
            counts.TryGetValue(bucket, out long cur);
            counts[bucket] = cur + 1;
            totalEvents++;
        };

        // EVENT_TRACE_LOGFILEW on x64 is 448 bytes:
        // LogFileName(0, ptr), LoggerName(8, ptr), ProcessTraceMode(28, uint), EventRecordCallback(424, ptr)
        byte[] logfile = new byte[448];
        nint pathPtr = Marshal.StringToHGlobalUni(full);
        nint cbPtr = Marshal.GetFunctionPointerForDelegate(cb);
        try
        {
            MemoryMarshal.Write(logfile.AsSpan(0), in pathPtr);
            BinaryPrimitives.WriteUInt32LittleEndian(logfile.AsSpan(28), ProcessTraceModeEventRecord);
            MemoryMarshal.Write(logfile.AsSpan(424), in cbPtr);
            ulong th = OpenTraceW(logfile);
            if (th == ulong.MaxValue) throw new IOException($"OpenTraceW failed (win32={Marshal.GetLastWin32Error()})");
            try
            {
                uint prc = ProcessTrace([th], 1, 0, 0);
                if (prc != 0 && prc != 1223) throw new IOException($"ProcessTrace failed (win32={prc})");
            }
            finally { CloseTrace(th); }
        }
        finally
        {
            Marshal.FreeHGlobal(pathPtr);
            GC.KeepAlive(cb);
        }

        double spanMs = (lastTs > firstTs && firstTs != long.MaxValue) ? Math.Round((lastTs - firstTs) / 10000.0, 2) : 0.0;
        return new
        {
            redacted = true,
            etlFile = Path.GetFileName(full),
            etlBytes = new FileInfo(full).Length,
            etlSha256 = Program.Hash(full),
            totalEvents,
            spanMs,
            eventsByProvider = counts.OrderByDescending(kv => kv.Value).ToDictionary(kv => kv.Key, kv => kv.Value)
        };
    }

    internal object StopAndWriteRedactedSummary(object? correlation = null)
    {
        if (stopped) return new { session = sessionName, stopped = true, metadataPath = metaPath };
        stopped = true;
        byte[] props = BuildPropertiesBuffer(sessionName, etlPath);
        uint qrc = ControlTraceW(handle, sessionName, props, EventTraceControlQuery);
        uint buffersWritten = qrc == 0 ? BinaryPrimitives.ReadUInt32LittleEndian(props.AsSpan(92)) : 0u;
        uint eventsLost = qrc == 0 ? BinaryPrimitives.ReadUInt32LittleEndian(props.AsSpan(88)) : 0u;

        byte[] stopProps = BuildPropertiesBuffer(sessionName, etlPath);
        ControlTraceW(handle, sessionName, stopProps, EventTraceControlStop);

        long bytes = File.Exists(etlPath) ? new FileInfo(etlPath).Length : 0;
        string sha = File.Exists(etlPath) ? Program.Hash(etlPath) : "";
        object? breakdown = null;
        if (bytes > 0) { try { breakdown = AnalyzeRedacted(etlPath); } catch { } }
        var summary = new
        {
            version = 2,
            session = sessionName,
            profile,
            enabledProviders,
            redacted = true,
            localOnlyNeverUpload = true,
            startedUtc = startedUtc.ToString("O"),
            stoppedUtc = DateTime.UtcNow.ToString("O"),
            etlFile = Path.GetFileName(etlPath),
            etlBytes = bytes,
            etlSha256 = sha,
            buffersWritten,
            eventsLost,
            analysis = breakdown,
            correlation
        };
        File.WriteAllBytes(metaPath, JsonSerializer.SerializeToUtf8Bytes(summary, Workspace.Json));
        return summary;
    }

    public void Dispose()
    {
        if (!stopped) { try { StopAndWriteRedactedSummary(); } catch { } }
    }
}
