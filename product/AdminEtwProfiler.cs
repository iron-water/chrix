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
    const uint EventTraceControlQuery = 0u;
    const uint EventTraceControlStop = 1u;
    const uint EventControlCodeEnableProvider = 1u;
    const uint TraceLevelInformational = 4u;

    // .NET Runtime ETW provider GUID: {E13C0D23-CCEC-4E57-931B-9CC2EEE27E43}
    static readonly Guid DotNetRuntimeProvider = new("E13C0D23-CCEC-4E57-931B-9CC2EEE27E43");

    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    static extern uint StartTraceW(out ulong traceHandle, string instanceName, [In, Out] byte[] properties);

    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    static extern uint ControlTraceW(ulong traceHandle, string? instanceName, [In, Out] byte[] properties, uint controlCode);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    static extern uint EnableTraceEx2(ulong traceHandle, ref Guid providerId, uint controlCode, byte level, ulong matchAnyKeyword, ulong matchAllKeyword, uint timeout, nint enableParameters);

    readonly ulong handle;
    readonly string sessionName;
    readonly string etlPath;
    readonly string metaPath;
    readonly DateTime startedUtc;
    bool stopped;

    internal string SessionName => sessionName;
    internal string EtlPath => etlPath;
    internal string MetadataPath => metaPath;

    AdminEtwSession(ulong handle, string sessionName, string etlPath, string metaPath)
    {
        this.handle = handle;
        this.sessionName = sessionName;
        this.etlPath = etlPath;
        this.metaPath = metaPath;
        startedUtc = DateTime.UtcNow;
    }

    static byte[] BuildPropertiesBuffer(string sessionName, string? logFilePath, uint maxFileMiB = 64)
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
        // LogFileMode(64)=Circular, FlushTimer(68)=1s, LogFileNameOffset(112), LoggerNameOffset(116)
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(48), 64u);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(52), 4u);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(56), 32u);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(60), Math.Clamp(maxFileMiB, 4u, 128u));
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(64), EventTraceFileModeCircular);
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
            localOnlyStorage = true,
            autoUploadAllowed = false,
            redactionPolicy = "Strips environment variables, usernames, command arguments, and guest payloads; emits only PIDs, vCPU count, tier, buffer counters, and local .etl SHA-256.",
            fallbackWhenNonElevated = "Use 'chrix start <env> --observe' or 'chrix.x64-stats=1' for zero-privilege user-mode telemetry."
        };
    }

    internal static AdminEtwSession Start(string outDir, string tag, uint maxFileMiB = 64)
    {
        var caps = HostCapabilities.Probe();
        if (!caps.IsElevated && !caps.HasSystemProfilePrivilege)
            throw new UnauthorizedAccessException("ETW profiling requires elevation or SeSystemProfilePrivilege (default off; use --observe for non-elevated telemetry)");
        HostCapabilities.TryEnablePrivilege("SeSystemProfilePrivilege");

        string dir = Path.GetFullPath(outDir);
        Directory.CreateDirectory(dir);
        string stamp = DateTime.UtcNow.ToString("yyyyMMddHHmmss") + "-" + Guid.NewGuid().ToString("N")[..6];
        string name = $"Chrix-DevTrace-{tag}-{stamp}";
        string etl = Path.Combine(dir, $"{name}.etl");
        string meta = Path.Combine(dir, $"{name}.redacted.json");

        byte[] props = BuildPropertiesBuffer(name, etl, maxFileMiB);
        uint rc = StartTraceW(out ulong h, name, props);
        if (rc != 0) throw new IOException($"ETW StartTraceW failed (win32={rc})");

        try
        {
            // Enable .NET Runtime JIT + GC + Exception keywords (0x1 | 0x10 | 0x8000).
            Guid prov = DotNetRuntimeProvider;
            uint erc = EnableTraceEx2(h, ref prov, EventControlCodeEnableProvider, (byte)TraceLevelInformational, 0x8011UL, 0UL, 0, 0);
            if (erc != 0) throw new IOException($"ETW EnableTraceEx2 failed (win32={erc})");
            return new AdminEtwSession(h, name, etl, meta);
        }
        catch
        {
            byte[] stopProps = BuildPropertiesBuffer(name, null);
            ControlTraceW(h, name, stopProps, EventTraceControlStop);
            throw;
        }
    }

    internal object StopAndWriteRedactedSummary(object? correlation = null)
    {
        if (stopped) return new { session = sessionName, stopped = true, metadataPath = metaPath };
        stopped = true;
        byte[] props = BuildPropertiesBuffer(sessionName, etlPath);
        uint qrc = ControlTraceW(handle, sessionName, props, EventTraceControlQuery);
        uint buffersWritten = qrc == 0 ? BinaryPrimitives.ReadUInt32LittleEndian(props.AsSpan(84)) : 0u;
        uint eventsLost = qrc == 0 ? BinaryPrimitives.ReadUInt32LittleEndian(props.AsSpan(96)) : 0u;

        byte[] stopProps = BuildPropertiesBuffer(sessionName, etlPath);
        ControlTraceW(handle, sessionName, stopProps, EventTraceControlStop);

        long bytes = File.Exists(etlPath) ? new FileInfo(etlPath).Length : 0;
        string sha = File.Exists(etlPath) ? Program.Hash(etlPath) : "";
        var summary = new
        {
            version = 1,
            session = sessionName,
            redacted = true,
            localOnlyNeverUpload = true,
            startedUtc = startedUtc.ToString("O"),
            stoppedUtc = DateTime.UtcNow.ToString("O"),
            etlFile = Path.GetFileName(etlPath),
            etlBytes = bytes,
            etlSha256 = sha,
            buffersWritten,
            eventsLost,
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
