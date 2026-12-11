// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Chrix.Product;

internal sealed record SharedArtifact(string Kind, string Name, string Architecture, string Sha256, long Bytes, string RelativePath, string PublishedUtc);
internal sealed record SharedCacheManifest(int Version, string Root, string UpdatedUtc, List<SharedArtifact> Artifacts);

internal static class SharedCacheService
{
    static readonly string[] ValidKinds = ["image", "aot", "range", "template"];
    static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    static string ManifestPath(string root) => Path.Combine(root, "manifest.json");
    static string CleanName(string s)
    {
        if (!Regex.IsMatch(s, "^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$", RegexOptions.CultureInvariant))
            throw new ArgumentException("invalid artifact name: " + s);
        return s;
    }

    static string CleanKind(string k)
    {
        string low = k.ToLowerInvariant();
        if (!ValidKinds.Contains(low)) throw new ArgumentException("kind must be image|aot|range|template");
        return low;
    }

    static SharedCacheManifest LoadManifest(string root)
    {
        string p = ManifestPath(root);
        if (!File.Exists(p)) return new SharedCacheManifest(1, Path.GetFullPath(root), DateTime.UtcNow.ToString("O"), []);
        return JsonSerializer.Deserialize<SharedCacheManifest>(File.ReadAllBytes(p))
            ?? throw new InvalidDataException("corrupt shared cache manifest");
    }

    static void SaveManifest(string root, SharedCacheManifest m)
    {
        string p = ManifestPath(root);
        string tmp = p + "." + Guid.NewGuid().ToString("N") + ".part";
        try
        {
            File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(m, Json));
            File.Move(tmp, p, true);
        }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }
    }

    static void ApplyReadOnlySharedAcl(string path, bool isDir)
    {
        var (elevated, _) = HostCapabilities.QueryElevation();
        if (!elevated) return; // Non-elevated test roots keep ordinary user ownership without failing.
        string grantArgs = isDir
            ? "\"*S-1-5-18:(OI)(CI)F\" \"*S-1-5-32-544:(OI)(CI)F\" \"*S-1-5-32-545:(OI)(CI)RX\" \"*S-1-15-2-1:(OI)(CI)RX\""
            : "\"*S-1-5-18:F\" \"*S-1-5-32-544:F\" \"*S-1-5-32-545:RX\" \"*S-1-15-2-1:RX\"";
        var si = new ProcessStartInfo("icacls.exe")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            Arguments = $"\"{path}\" /inheritance:r /grant:r {grantArgs}"
        };
        using var p = Process.Start(si);
        p?.WaitForExit(15000);
    }

    internal static object Init(string? rootOverride = null)
    {
        string root = Path.GetFullPath(rootOverride ?? HostCapabilities.DefaultSharedCacheRoot);
        Directory.CreateDirectory(root);
        foreach (string k in ValidKinds) Directory.CreateDirectory(Path.Combine(root, k));
        var m = LoadManifest(root) with { Root = root, UpdatedUtc = DateTime.UtcNow.ToString("O") };
        SaveManifest(root, m);
        ApplyReadOnlySharedAcl(root, isDir: true);
        return new { initialized = true, root, readOnlyDistribution = true, artifactCount = m.Artifacts.Count };
    }

    internal static object Publish(string kind, string name, string sourcePath, string arch = "amd64", string? rootOverride = null)
    {
        string k = CleanKind(kind);
        string n = CleanName(name);
        if (arch is not ("amd64" or "arm64")) throw new ArgumentException("arch must be amd64 or arm64");
        string src = Path.GetFullPath(sourcePath);
        if (!File.Exists(src) || File.GetAttributes(src).HasFlag(FileAttributes.ReparsePoint))
            throw new FileNotFoundException("regular source artifact required", src);

        string root = Path.GetFullPath(rootOverride ?? HostCapabilities.DefaultSharedCacheRoot);
        Directory.CreateDirectory(Path.Combine(root, k));
        string sha = Program.Hash(src);
        string ext = Path.GetExtension(src);
        if (string.IsNullOrEmpty(ext)) ext = ".bin";
        string rel = Path.Combine(k, $"{n}-{sha[..16]}{ext}");
        string dst = Path.Combine(root, rel);

        if (!File.Exists(dst) || Program.Hash(dst) != sha)
        {
            string tmp = dst + "." + Guid.NewGuid().ToString("N") + ".part";
            try
            {
                File.Copy(src, tmp, true);
                if (Program.Hash(tmp) != sha) throw new IOException("artifact changed during copy");
                File.Move(tmp, dst, true);
            }
            finally { if (File.Exists(tmp)) File.Delete(tmp); }
        }
        File.SetAttributes(dst, FileAttributes.ReadOnly);
        ApplyReadOnlySharedAcl(dst, isDir: false);

        var m = LoadManifest(root);
        m.Artifacts.RemoveAll(a => a.Kind == k && a.Name.Equals(n, StringComparison.OrdinalIgnoreCase) && a.Architecture == arch);
        var entry = new SharedArtifact(k, n, arch, sha, new FileInfo(dst).Length, rel.Replace('\\', '/'), DateTime.UtcNow.ToString("O"));
        m.Artifacts.Add(entry);
        SaveManifest(root, m with { Root = root, UpdatedUtc = DateTime.UtcNow.ToString("O") });
        return new { published = true, root, artifact = entry, fullPath = dst };
    }

    static byte[] ReadFrame(Stream s)
    {
        byte[] hdr = new byte[4];
        s.ReadExactly(hdr);
        int len = BinaryPrimitives.ReadInt32LittleEndian(hdr);
        if (len is < 1 or > 65536) throw new IOException("bad cache frame");
        byte[] body = new byte[len];
        s.ReadExactly(body);
        return body;
    }

    static void WriteFrame(Stream s, byte[] payload)
    {
        byte[] hdr = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(hdr, payload.Length);
        s.Write(hdr);
        s.Write(payload);
        s.Flush();
    }

    internal static object HandleReadOnlyRequest(string root, JsonElement req)
    {
        string op = req.TryGetProperty("op", out var opEl) ? (opEl.GetString() ?? "") : "";
        var m = LoadManifest(root);
        if (op == "status")
        {
            long totalBytes = m.Artifacts.Sum(a => a.Bytes);
            return new { ok = true, readOnly = true, root, service = HostCapabilities.DefaultCacheServiceName, artifactCount = m.Artifacts.Count, totalBytes, updatedUtc = m.UpdatedUtc };
        }
        if (op == "list")
        {
            return new { ok = true, readOnly = true, root, artifacts = m.Artifacts };
        }
        if (op == "resolve")
        {
            string kind = CleanKind(req.GetProperty("kind").GetString() ?? "");
            string query = req.GetProperty("query").GetString() ?? "";
            string? arch = req.TryGetProperty("arch", out var aEl) ? aEl.GetString() : null;
            var hit = m.Artifacts.FirstOrDefault(a =>
                a.Kind == kind
                && (string.IsNullOrEmpty(arch) || a.Architecture == arch)
                && (a.Name.Equals(query, StringComparison.OrdinalIgnoreCase) || a.Sha256.Equals(query, StringComparison.OrdinalIgnoreCase)));
            if (hit == null) return new { ok = false, error = "artifact not found" };
            string full = Path.GetFullPath(Path.Combine(root, hit.RelativePath.Replace('/', Path.DirectorySeparatorChar)));
            if (!full.StartsWith(Path.GetFullPath(root) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                return new { ok = false, error = "path escape rejected" };
            if (!File.Exists(full) || File.GetAttributes(full).HasFlag(FileAttributes.ReparsePoint))
                return new { ok = false, error = "artifact missing or reparse point" };
            // Verify on-disk integrity before returning path to non-elevated consumer.
            if (!Program.Hash(full).Equals(hit.Sha256, StringComparison.OrdinalIgnoreCase))
                return new { ok = false, error = "artifact digest mismatch on disk" };
            return new { ok = true, readOnly = true, artifact = hit, fullPath = full };
        }
        // Strictly reject any write/mutate/delete opcode over IPC: the cache service is read-only infrastructure.
        return new { ok = false, error = $"operation '{op}' rejected: shared cache pipe is strictly read-only" };
    }

    internal static int ServeForeground(string? rootOverride, string? pipeNameOverride, CancellationToken cancel)
    {
        string root = Path.GetFullPath(rootOverride ?? HostCapabilities.DefaultSharedCacheRoot);
        string pipe = pipeNameOverride ?? Environment.GetEnvironmentVariable("CHRIX_CACHE_PIPE") ?? HostCapabilities.DefaultCachePipeName;
        if (!Directory.Exists(root)) Init(root);

        var (elevated, _) = HostCapabilities.QueryElevation();
        var active = new List<Task>();
        Console.WriteLine(JsonSerializer.Serialize(new { serving = true, readOnly = true, pipe, root, elevated }, Json));
        Console.Out.Flush();

        try
        {
            while (!cancel.IsCancellationRequested)
            {
                active.RemoveAll(t => t.IsCompleted);
                if (active.Count >= 16) { Task.WaitAny(active.ToArray(), cancel); continue; }
                // Non-elevated daemon binds CurrentUserOnly; elevated Windows Service allows cross-user read-only clients.
                var opts = PipeOptions.Asynchronous | (elevated ? PipeOptions.None : PipeOptions.CurrentUserOnly);
                var server = new NamedPipeServerStream(pipe, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, opts);
                try { server.WaitForConnectionAsync(cancel).GetAwaiter().GetResult(); }
                catch { server.Dispose(); if (cancel.IsCancellationRequested) break; continue; }
                active.Add(Task.Run(() =>
                {
                    using (server)
                    {
                        try
                        {
                            byte[] raw = ReadFrame(server);
                            using var doc = JsonDocument.Parse(raw);
                            object reply = HandleReadOnlyRequest(root, doc.RootElement);
                            WriteFrame(server, JsonSerializer.SerializeToUtf8Bytes(reply));
                        }
                        catch (Exception ex)
                        {
                            try { WriteFrame(server, JsonSerializer.SerializeToUtf8Bytes(new { ok = false, error = ex.Message })); } catch { }
                        }
                    }
                }));
            }
        }
        catch (OperationCanceledException) { }
        finally { try { Task.WaitAll(active.ToArray(), 3000); } catch { } }
        return 0;
    }

    internal static JsonElement RequestPipe(object request, string? pipeNameOverride = null, int timeoutMs = 2000)
    {
        string pipe = pipeNameOverride ?? Environment.GetEnvironmentVariable("CHRIX_CACHE_PIPE") ?? HostCapabilities.DefaultCachePipeName;
        using var client = new NamedPipeClientStream(".", pipe, PipeDirection.InOut, PipeOptions.None);
        client.Connect(timeoutMs);
        WriteFrame(client, JsonSerializer.SerializeToUtf8Bytes(request));
        byte[] reply = ReadFrame(client);
        using var doc = JsonDocument.Parse(reply);
        return doc.RootElement.Clone();
    }

    internal static string? TryResolveReadOnlyArtifact(string kind, string query, string arch = "amd64", string? pipeNameOverride = null)
    {
        try
        {
            string pipe = pipeNameOverride ?? Environment.GetEnvironmentVariable("CHRIX_CACHE_PIPE") ?? HostCapabilities.DefaultCachePipeName;
            if (HostCapabilities.IsNamedPipeReachable(pipe))
            {
                var rep = RequestPipe(new { op = "resolve", kind, query, arch }, pipe, 800);
                if (rep.TryGetProperty("ok", out var ok) && ok.GetBoolean() && rep.TryGetProperty("fullPath", out var fp))
                {
                    string? p = fp.GetString();
                    if (!string.IsNullOrEmpty(p) && File.Exists(p)) return p;
                }
            }
            string root = HostCapabilities.DefaultSharedCacheRoot;
            if (File.Exists(ManifestPath(root)))
            {
                using var doc = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(new { op = "resolve", kind, query, arch }));
                var resJson = JsonSerializer.SerializeToUtf8Bytes(HandleReadOnlyRequest(root, doc.RootElement));
                using var rd = JsonDocument.Parse(resJson);
                if (rd.RootElement.TryGetProperty("ok", out var ok) && ok.GetBoolean() && rd.RootElement.TryGetProperty("fullPath", out var fp))
                    return fp.GetString();
            }
        }
        catch { }
        return null;
    }

    internal static object StatusOrList(string op, string? rootOverride, string? pipeNameOverride)
    {
        string pipe = pipeNameOverride ?? Environment.GetEnvironmentVariable("CHRIX_CACHE_PIPE") ?? HostCapabilities.DefaultCachePipeName;
        if (HostCapabilities.IsNamedPipeReachable(pipe))
        {
            return new { transport = "named-pipe", pipe, reply = RequestPipe(new { op }, pipe) };
        }
        string root = Path.GetFullPath(rootOverride ?? HostCapabilities.DefaultSharedCacheRoot);
        using var doc = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(new { op }));
        return new { transport = "local-manifest", pipe, serviceState = HostCapabilities.QueryServiceState(HostCapabilities.DefaultCacheServiceName), reply = HandleReadOnlyRequest(root, doc.RootElement) };
    }

    internal static object InstallOrUninstallService(bool install, string? rootOverride, string? pipeNameOverride)
    {
        var (elevated, _) = HostCapabilities.QueryElevation();
        string root = Path.GetFullPath(rootOverride ?? HostCapabilities.DefaultSharedCacheRoot);
        string pipe = pipeNameOverride ?? HostCapabilities.DefaultCachePipeName;
        string exe = Environment.ProcessPath ?? throw new IOException("missing executable path");
        if (!elevated)
            throw new UnauthorizedAccessException($"chrix admin-cache {(install ? "install-service" : "uninstall-service")} requires an Administrator session");
        if (install)
        {
            Init(root);
            string binPath = $"\"{exe}\" admin-cache --service-run --root \"{root}\" --pipe \"{pipe}\"";
            RunSc(["create", HostCapabilities.DefaultCacheServiceName, $"binPath= {binPath}", "start= auto", "DisplayName= Chrix Shared Read-Only Cache Service"]);
            RunSc(["start", HostCapabilities.DefaultCacheServiceName]);
            return new { installed = true, service = HostCapabilities.DefaultCacheServiceName, state = HostCapabilities.QueryServiceState(HostCapabilities.DefaultCacheServiceName), root, pipe };
        }
        else
        {
            try { RunSc(["stop", HostCapabilities.DefaultCacheServiceName]); } catch { }
            RunSc(["delete", HostCapabilities.DefaultCacheServiceName]);
            return new { uninstalled = true, service = HostCapabilities.DefaultCacheServiceName };
        }
    }

    static void RunSc(string[] args)
    {
        var si = new ProcessStartInfo("sc.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string a in args) si.ArgumentList.Add(a);
        using var p = Process.Start(si) ?? throw new IOException("failed to start sc.exe");
        string o = p.StandardOutput.ReadToEnd();
        string e = p.StandardError.ReadToEnd();
        p.WaitForExit(20000);
        if (p.ExitCode != 0) throw new IOException($"sc.exe failed ({p.ExitCode}): {e} {o}".Trim());
    }

    // Minimal Win32 Windows Service Control Manager dispatch (zero external packages, zero unsafe).
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate void ServiceMainFn(uint argc, nint argv);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate uint ServiceCtrlHandlerExFn(uint control, uint eventType, nint eventData, nint context);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct ServiceTableEntry { internal nint ServiceName; internal nint ServiceProc; }
    [StructLayout(LayoutKind.Sequential)]
    struct ServiceStatusWin { internal uint Type, State, ControlsAccepted, Win32ExitCode, SpecificExitCode, CheckPoint, WaitHint; }

    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool StartServiceCtrlDispatcherW([In] ServiceTableEntry[] table);
    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern nint RegisterServiceCtrlHandlerExW(string serviceName, ServiceCtrlHandlerExFn handler, nint context);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool SetServiceStatus(nint statusHandle, ref ServiceStatusWin status);

    static CancellationTokenSource? s_svcCts;
    static nint s_svcStatusHandle;
    static string? s_svcRoot, s_svcPipe;
    static ServiceCtrlHandlerExFn? s_ctrlHandler;

    static void ReportSvcState(uint state, uint exitCode = 0)
    {
        if (s_svcStatusHandle == 0) return;
        var st = new ServiceStatusWin
        {
            Type = 0x10, // SERVICE_WIN32_OWN_PROCESS
            State = state,
            ControlsAccepted = state == 4 ? 0x5u /* STOP|SHUTDOWN */ : 0u,
            Win32ExitCode = exitCode
        };
        SetServiceStatus(s_svcStatusHandle, ref st);
    }

    static uint OnServiceCtrl(uint control, uint eventType, nint eventData, nint context)
    {
        if (control is 1 /* STOP */ or 5 /* SHUTDOWN */)
        {
            ReportSvcState(3 /* STOP_PENDING */);
            s_svcCts?.Cancel();
            return 0;
        }
        return 0;
    }

    static void OnServiceMain(uint argc, nint argv)
    {
        s_ctrlHandler = OnServiceCtrl;
        s_svcStatusHandle = RegisterServiceCtrlHandlerExW(HostCapabilities.DefaultCacheServiceName, s_ctrlHandler, 0);
        if (s_svcStatusHandle == 0) return;
        ReportSvcState(2 /* START_PENDING */);
        s_svcCts = new CancellationTokenSource();
        ReportSvcState(4 /* RUNNING */);
        try { ServeForeground(s_svcRoot, s_svcPipe, s_svcCts.Token); }
        finally { ReportSvcState(1 /* STOPPED */); s_svcCts.Dispose(); s_svcCts = null; }
    }

    internal static int RunAsWindowsService(string? root, string? pipe)
    {
        s_svcRoot = root;
        s_svcPipe = pipe;
        ServiceMainFn mainFn = OnServiceMain;
        nint namePtr = Marshal.StringToHGlobalUni(HostCapabilities.DefaultCacheServiceName);
        try
        {
            var table = new ServiceTableEntry[2];
            table[0] = new ServiceTableEntry { ServiceName = namePtr, ServiceProc = Marshal.GetFunctionPointerForDelegate(mainFn) };
            table[1] = default;
            bool ok = StartServiceCtrlDispatcherW(table);
            GC.KeepAlive(mainFn);
            return ok ? 0 : Marshal.GetLastWin32Error();
        }
        finally { Marshal.FreeHGlobal(namePtr); }
    }
}
