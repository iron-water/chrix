// SPDX-License-Identifier: GPL-2.0-or-later
// Default-deny Broker allowlist for guest -> host commands over vsock port 4041.
// Only explicitly allowlisted command names can run; no shell expansion; bounded args/stdio/timeout.
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Chrix.Product;

internal sealed class HostCommandBroker : IDisposable
{
    const int MaxCommands = 32, MaxArgs = 32, MaxPayload = 64 * 1024, MaxTimeoutSec = 15;
    static readonly Regex NameRx = new("^[A-Za-z0-9_+][A-Za-z0-9._+-]{0,63}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    static readonly HashSet<string> ReservedNames = new(StringComparer.OrdinalIgnoreCase)
        { "kwcmd", "kwbox", "chrix-host", "sh", "bash", "cmd", "powershell", "pwsh" };

    sealed record Entry(string Name, string Kind, string? Target);
    sealed record PendingCall(uint Id, string Name, string[] Args, string Cwd, string StdinBase64, TaskCompletionSource<HostCmdReply> Tcs);
    internal sealed record HostCmdRequest(string Name, string[]? Args = null, string? Cwd = null, string? StdinBase64 = null);
    internal sealed record HostCmdReply(int Exit, string StdoutBase64, string StderrBase64, bool Denied = false);

    readonly ConcurrentDictionary<string, Entry> allowlist = new(StringComparer.Ordinal);
    readonly ConcurrentQueue<PendingCall> callbackQueue = [];
    readonly ConcurrentDictionary<uint, PendingCall> inflight = [];
    readonly SemaphoreSlim callbackSignal = new(0);
    int nextId;
    volatile bool revoked;

    internal long AllowedCalls { get; private set; }
    internal long DeniedCalls { get; private set; }
    internal bool Enabled => !revoked;

    internal static void ValidateName(string name)
    {
        if (string.IsNullOrEmpty(name) || !NameRx.IsMatch(name) || ReservedNames.Contains(name))
            throw new ArgumentException("invalid or reserved host command name: " + name);
    }

    internal void RegisterSpec(string spec)
    {
        if (revoked) throw new UnauthorizedAccessException("host commands revoked");
        int eq = spec.IndexOf('=');
        string name = eq < 0 ? spec : spec[..eq];
        string target = eq < 0 ? "callback" : spec[(eq + 1)..];
        ValidateName(name);
        if (allowlist.Count >= MaxCommands && !allowlist.ContainsKey(name))
            throw new InvalidOperationException("host command allowlist limit reached");
        if (target == "callback")
            allowlist[name] = new Entry(name, "callback", null);
        else if (target.StartsWith("builtin:", StringComparison.Ordinal))
        {
            string b = target[8..];
            if (b is not ("echo" or "upper" or "sha256" or "time"))
                throw new ArgumentException("unknown builtin host command: " + b);
            allowlist[name] = new Entry(name, "builtin", b);
        }
        else if (target.StartsWith("exe:", StringComparison.Ordinal))
        {
            string exe = Path.GetFullPath(target[4..]);
            if (!File.Exists(exe)) throw new FileNotFoundException("allowlisted host executable not found", exe);
            allowlist[name] = new Entry(name, "exe", exe);
        }
        else
            throw new ArgumentException("host command spec must be NAME=callback | NAME=builtin:{echo|upper|sha256|time} | NAME=exe:PATH");
    }

    internal bool Unregister(string name) => allowlist.TryRemove(name, out _);

    internal string[] ListAllowed() => allowlist.Keys.OrderBy(k => k, StringComparer.Ordinal).ToArray();

    internal void RevokeAll()
    {
        revoked = true;
        allowlist.Clear();
        while (callbackQueue.TryDequeue(out var c))
            c.Tcs.TrySetResult(DenyReply("host commands revoked"));
        foreach (var kv in inflight)
            if (inflight.TryRemove(kv.Key, out var c))
                c.Tcs.TrySetResult(DenyReply("host commands revoked"));
    }

    static HostCmdReply DenyReply(string msg) =>
        new(126, "", Convert.ToBase64String(Encoding.UTF8.GetBytes(msg + "\n")), Denied: true);

    static byte[] Encode(HostCmdReply reply) => JsonSerializer.SerializeToUtf8Bytes(reply);

    // Called from Control pipe by SDK to pull the next callback-backed invocation.
    internal byte[] PollCallback(int timeoutMs, CancellationToken cancel)
    {
        if (revoked) return JsonSerializer.SerializeToUtf8Bytes(new { pending = false, revoked = true });
        if (!callbackQueue.TryDequeue(out var item))
        {
            try { callbackSignal.Wait(Math.Clamp(timeoutMs, 50, 5000), cancel); }
            catch (OperationCanceledException) { return JsonSerializer.SerializeToUtf8Bytes(new { pending = false }); }
            if (!callbackQueue.TryDequeue(out item))
                return JsonSerializer.SerializeToUtf8Bytes(new { pending = false });
        }
        return JsonSerializer.SerializeToUtf8Bytes(new
        {
            pending = true,
            id = item.Id,
            name = item.Name,
            args = item.Args,
            cwd = item.Cwd,
            stdinBase64 = item.StdinBase64,
        });
    }

    // Called from Control pipe by SDK to complete a polled callback invocation.
    internal bool CompleteCallback(uint id, int exit, string stdoutB64, string stderrB64)
    {
        if (!inflight.TryRemove(id, out var item)) return false;
        if (stdoutB64.Length > 90000 || stderrB64.Length > 90000)
        {
            item.Tcs.TrySetResult(DenyReply("callback output exceeded 64 KiB limit"));
            return false;
        }
        item.Tcs.TrySetResult(new HostCmdReply(exit, stdoutB64, stderrB64, false));
        return true;
    }

    // Called by ResourceSession on vsock port 4041 (RPC op 12).
    internal byte[] DispatchGuest(byte[] frame)
    {
        if (revoked) { DeniedCalls++; return Encode(DenyReply("host commands revoked")); }
        if (frame.Length is <= 0 or > 128 * 1024) { DeniedCalls++; return Encode(DenyReply("request frame limit exceeded")); }
        HostCmdRequest? req;
        try { req = JsonSerializer.Deserialize<HostCmdRequest>(frame); }
        catch (JsonException) { DeniedCalls++; return Encode(DenyReply("malformed host command JSON")); }
        if (req == null || string.IsNullOrEmpty(req.Name) || !NameRx.IsMatch(req.Name))
        {
            DeniedCalls++; return Encode(DenyReply("invalid host command name"));
        }
        if (!allowlist.TryGetValue(req.Name, out var entry))
        {
            DeniedCalls++; return Encode(DenyReply($"denied: host command '{req.Name}' is not allowlisted"));
        }
        string[] args = req.Args ?? [];
        if (args.Length > MaxArgs || args.Any(a => a == null || a.Length > 4096 || a.Contains('\0')))
        {
            DeniedCalls++; return Encode(DenyReply("invalid host command arguments"));
        }
        byte[] stdinBytes;
        try { stdinBytes = string.IsNullOrEmpty(req.StdinBase64) ? [] : Convert.FromBase64String(req.StdinBase64); }
        catch (FormatException) { DeniedCalls++; return Encode(DenyReply("invalid stdin base64")); }
        if (stdinBytes.Length > MaxPayload) { DeniedCalls++; return Encode(DenyReply("stdin exceeds 64 KiB limit")); }

        AllowedCalls++;
        if (entry.Kind == "builtin") return Encode(RunBuiltin(entry.Target!, args, stdinBytes));
        if (entry.Kind == "exe") return Encode(RunExecutable(entry.Target!, args, stdinBytes));

        // Callback relay: wait for host SDK handler to respond over Control pipe.
        uint id = checked((uint)Interlocked.Increment(ref nextId));
        var tcs = new TaskCompletionSource<HostCmdReply>(TaskCreationOptions.RunContinuationsAsynchronously);
        var pending = new PendingCall(id, req.Name, args, req.Cwd ?? "/", req.StdinBase64 ?? "", tcs);
        inflight[id] = pending;
        callbackQueue.Enqueue(pending);
        callbackSignal.Release();
        try
        {
            var reply = tcs.Task.WaitAsync(TimeSpan.FromSeconds(MaxTimeoutSec)).GetAwaiter().GetResult();
            return Encode(reply);
        }
        catch (TimeoutException)
        {
            inflight.TryRemove(id, out _);
            return Encode(new HostCmdReply(124, "", Convert.ToBase64String("host command callback timed out\n"u8)));
        }
    }

    static HostCmdReply RunBuiltin(string kind, string[] args, byte[] stdin)
    {
        if (kind == "echo")
            return new(0, Convert.ToBase64String(Encoding.UTF8.GetBytes(string.Join(" ", args) + "\n")), "");
        if (kind == "upper")
        {
            string input = stdin.Length > 0 ? Encoding.UTF8.GetString(stdin) : string.Join(" ", args);
            return new(0, Convert.ToBase64String(Encoding.UTF8.GetBytes(input.ToUpperInvariant())), "");
        }
        if (kind == "sha256")
        {
            byte[] data = stdin.Length > 0 ? stdin : Encoding.UTF8.GetBytes(string.Join(" ", args));
            return new(0, Convert.ToBase64String(Encoding.ASCII.GetBytes(Convert.ToHexStringLower(SHA256.HashData(data)) + "\n")), "");
        }
        // time
        return new(0, Convert.ToBase64String(Encoding.ASCII.GetBytes(DateTime.UtcNow.ToString("O") + "\n")), "");
    }

    static HostCmdReply RunExecutable(string exePath, string[] args, byte[] stdin)
    {
        var psi = new ProcessStartInfo
        {
            FileName = exePath,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var proc = Process.Start(psi) ?? throw new IOException("failed to start allowlisted host executable");
        var outMs = new MemoryStream();
        var errMs = new MemoryStream();
        var outTask = CopyBounded(proc.StandardOutput.BaseStream, outMs, MaxPayload);
        var errTask = CopyBounded(proc.StandardError.BaseStream, errMs, MaxPayload);
        try
        {
            if (stdin.Length > 0) proc.StandardInput.BaseStream.Write(stdin);
            proc.StandardInput.Close();
        }
        catch (IOException) { }
        if (!proc.WaitForExit(MaxTimeoutSec * 1000))
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            return new(124, "", Convert.ToBase64String("allowlisted host executable timed out\n"u8));
        }
        Task.WaitAll(outTask, errTask);
        return new(proc.ExitCode, Convert.ToBase64String(outMs.ToArray()), Convert.ToBase64String(errMs.ToArray()));
    }

    static async Task CopyBounded(Stream src, MemoryStream dst, int limit)
    {
        byte[] buf = new byte[4096];
        int left = limit;
        while (left > 0)
        {
            int n = await src.ReadAsync(buf.AsMemory(0, Math.Min(buf.Length, left)));
            if (n <= 0) break;
            dst.Write(buf, 0, n);
            left -= n;
        }
    }

    public void Dispose()
    {
        RevokeAll();
        callbackSignal.Dispose();
    }
}
