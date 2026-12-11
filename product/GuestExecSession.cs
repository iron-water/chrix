// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Chrix.Product;

// Long-lived host<->guest execution session reusing one keep-alive Broker NamedPipe
// (eliminating per-call chrix.exe cold spawn + NamedPipe connect overhead) and
// optionally one persistent in-guest POSIX shell PTY (eliminating per-call /bin/sh
// fork+exec startup while delimiting output with per-command 128-bit random nonces).
internal sealed class GuestExecSession : IDisposable
{
    const int MaxShellOutputBytes = 65536;
    readonly string envName;
    readonly string instanceId;
    readonly Control.PersistentClient client;
    readonly object shellLock = new();
    string? ptyHandle;
    bool disposed;

    internal GuestExecSession(string name, string? expectedId = null, Control.PersistentClient? sharedClient = null)
    {
        var inst = Workspace.Get(name, expectedId);
        envName = inst.Name;
        instanceId = inst.Id;
        client = sharedClient ?? new Control.PersistentClient(Workspace.Pipe(inst));
        ownsClient = sharedClient == null;
    }

    readonly bool ownsClient;
    internal bool HasPersistentShell { get { lock (shellLock) return ptyHandle != null; } }

    internal Outcome Call(Operation op, CancellationToken cancel = default)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        // Re-verify instance identity has not been replaced on disk before dispatching.
        _ = Workspace.Get(envName, instanceId);
        return client.Request(op, cancel);
    }

    byte[] PtyRpc(string op, string path, byte[] data, CancellationToken cancel)
    {
        var r = Call(new(op, path, Convert.ToBase64String(data), 10), cancel);
        if (r.Exit != 0) throw new IOException($"{op}: guest error {r.Exit}");
        return Convert.FromBase64String(r.Base64);
    }

    internal void OpenPersistentShell(CancellationToken cancel = default)
    {
        lock (shellLock)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (ptyHandle != null) return;
            string h = GuestTerminal.Token(PtyRpc("pty-open", "/bin/bash", GuestTerminal.Geometry(200, 40), cancel));
            ptyHandle = h;
            try
            {
                string initNonce = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
                string initMarker = $"__CHRIX_INIT_{initNonce}__";
                // Split literal prefix/nonce across printf args so PTY echo before `stty -echo` can NEVER match initMarker.
                string initCmd = $"stty -echo -onlcr 2>/dev/null; PS1=''; PS2=''; PROMPT_COMMAND=''; printf '%s%s\\n' '__CHRIX_INIT_' '{initNonce}__'\n";
                SendAllAndWaitMarker(h, initCmd, initMarker, 15, cancel);
            }
            catch
            {
                ClosePersistentShellLocked();
                throw;
            }
        }
    }

    string SendAllAndWaitMarker(string h, string script, string marker, int timeoutSeconds, CancellationToken cancel)
    {
        byte[] pending = Encoding.UTF8.GetBytes(script);
        int sentTotal = 0;
        var acc = new MemoryStream(4096);
        long deadline = Environment.TickCount64 + Math.Clamp(timeoutSeconds, 1, 120) * 1000L;
        while (true)
        {
            cancel.ThrowIfCancellationRequested();
            if (Environment.TickCount64 >= deadline)
                throw new TimeoutException("persistent guest shell command timed out");
            int chunkLen = Math.Min(pending.Length - sentTotal, 4000);
            byte[] chunk = chunkLen > 0 ? pending[sentTotal..(sentTotal + chunkLen)] : [];
            var batch = GuestTerminal.Parse(PtyRpc("pty-io", h, chunk, cancel), chunk.Length);
            sentTotal += batch.Accepted;
            if (batch.Output.Length > 0)
            {
                if (acc.Length + batch.Output.Length > MaxShellOutputBytes + 256)
                    throw new IOException("persistent guest shell output exceeded 64 KiB limit");
                acc.Write(batch.Output);
                string text = Encoding.UTF8.GetString(acc.GetBuffer(), 0, (int)acc.Length);
                int idx = text.IndexOf(marker, StringComparison.Ordinal);
                if (idx >= 0)
                {
                    // Ensure trailing newline after marker (including exit code suffix) has arrived.
                    int nl = text.IndexOf('\n', idx + marker.Length);
                    if (nl >= 0) return text;
                }
            }
            if (batch.Exit is int exited)
            {
                ClosePersistentShellLocked();
                throw new IOException($"persistent guest shell exited unexpectedly ({exited})");
            }
        }
    }

    static string SingleQuoteSh(string s) => "'" + s.Replace("'", "'\\''") + "'";

    internal (int Exit, string Output, double ElapsedMs) Exec(string command, int timeout = 60, bool? usePersistentShell = null, string? cwd = null, CancellationToken cancel = default)
    {
        if (string.IsNullOrEmpty(command) || command.Contains('\0'))
            throw new ArgumentException("invalid guest command");
        if (timeout is < 1 or > 120)
            throw new ArgumentException("exec timeout 1..120 seconds");
        if (cwd != null && (!cwd.StartsWith('/') || cwd.Contains('\0')))
            throw new ArgumentException("cwd must be an absolute Linux path");
        var sw = Stopwatch.StartNew();
        bool wantShell = usePersistentShell ?? HasPersistentShell;
        if (wantShell)
        {
            lock (shellLock)
            {
                if (ptyHandle == null) OpenPersistentShell(cancel);
                string h = ptyHandle!;
                string nonce = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
                string startMark = $"__CHRIX_S_{nonce}__";
                string endMark = $"__CHRIX_E_{nonce}__:";
                string body = cwd != null ? $"( cd -- {SingleQuoteSh(cwd)} && {{ {command}\n}} )" : $"{{ {command}\n}}";
                // Split prefix/nonce across printf args so even if a command re-enables PTY echo, echoed input never matches markers.
                string script = $"printf '%s%s\\n' '__CHRIX_S_' '{nonce}__'; {body}; __cxs=$?; printf '%s%s:%d\\n' '__CHRIX_E_' '{nonce}__' \"$__cxs\"\n";
                if (Encoding.UTF8.GetByteCount(script) > 3900)
                {
                    // Oversized command falls back cleanly to framed exec on the same persistent NamedPipe.
                    wantShell = false;
                }
                else
                {
                    string raw = SendAllAndWaitMarker(h, script, endMark, timeout, cancel);
                    int sIdx = raw.IndexOf(startMark, StringComparison.Ordinal);
                    int eIdx = raw.IndexOf(endMark, sIdx >= 0 ? sIdx + startMark.Length : 0, StringComparison.Ordinal);
                    if (sIdx < 0 || eIdx < 0) throw new IOException("corrupted persistent shell frame");
                    int contentStart = raw.IndexOf('\n', sIdx + startMark.Length);
                    if (contentStart < 0 || contentStart > eIdx) contentStart = sIdx + startMark.Length;
                    else contentStart++;
                    int nlEnd = raw.IndexOf('\n', eIdx + endMark.Length);
                    string exitStr = raw[(eIdx + endMark.Length)..(nlEnd >= 0 ? nlEnd : raw.Length)].Trim();
                    int code = int.TryParse(exitStr, out int parsed) ? parsed : 1;
                    string output = raw[contentStart..eIdx];
                    return (code, output, Math.Round(sw.Elapsed.TotalMilliseconds, 3));
                }
            }
        }
        string effCmd = cwd != null ? $"cd -- {SingleQuoteSh(cwd)} && {command}" : command;
        var res = Call(new("exec", effCmd, Timeout: timeout), cancel);
        return (res.Exit, Encoding.UTF8.GetString(Convert.FromBase64String(res.Base64)), Math.Round(sw.Elapsed.TotalMilliseconds, 3));
    }

    internal (int Exit, byte[] Stdout, byte[] Stderr, double ElapsedMs) Run(string path, string[] args, string cwd = "/", byte[]? stdin = null, int timeout = 120, string abi = "native", CancellationToken cancel = default)
    {
        var sw = Stopwatch.StartNew();
        var op = GuestProgram.ForAbi(abi, path, args, cwd, stdin ?? [], timeout);
        var res = Call(op, cancel);
        var streams = GuestProgram.Split(res);
        return (res.Exit, streams.Out, streams.Err, Math.Round(sw.Elapsed.TotalMilliseconds, 3));
    }

    void ClosePersistentShellLocked()
    {
        if (ptyHandle == null) return;
        string h = ptyHandle;
        ptyHandle = null;
        try { PtyRpc("pty-close", h, [], CancellationToken.None); } catch { }
    }

    internal void ClosePersistentShell() { lock (shellLock) ClosePersistentShellLocked(); }

    public void Dispose()
    {
        if (disposed) return;
        ClosePersistentShell();
        disposed = true;
        if (ownsClient) client.Dispose();
    }

    internal static object McpTool() => new
    {
        name = "guest_session",
        description = "Open, execute commands in, inspect, or close a persistent long-lived guest execution session reusing one Broker NamedPipe and optional persistent guest shell (eliminates per-call CLI spawn, pipe handshake, and /bin/sh startup latency).",
        inputSchema = new
        {
            type = "object",
            properties = new
            {
                environment = new { type = "string" },
                action = new { type = "string", @enum = new[] { "open", "exec", "run", "status", "close" } },
                persistentShell = new { type = "boolean" },
                command = new { type = "string" },
                path = new { type = "string" },
                args = new { type = "array", items = new { type = "string" }, maxItems = 64 },
                cwd = new { type = "string" },
                abi = new { type = "string", @enum = new[] { "native", "amd64", "i386" } },
                stdinBase64 = new { type = "string", maxLength = 65536 },
                timeout = new { type = "integer", minimum = 1, maximum = 120 }
            },
            required = new[] { "environment", "action" },
            additionalProperties = false
        }
    };

    // NDJSON host session CLI: `chrix session NAME [--shell]`
    internal static int Cli(string[] a)
    {
        if (a.Length < 2 || a.Length > 3)
            throw new ArgumentException("session NAME [--shell]");
        bool openShell = a.Length == 3 && a[2] == "--shell";
        if (a.Length == 3 && !openShell)
            throw new ArgumentException("unknown session option: " + a[2]);
        using var session = new GuestExecSession(a[1]);
        if (openShell) session.OpenPersistentShell();
        using var input = Console.OpenStandardInput();
        var buf = new List<byte>(4096);
        static void Reply(object obj) { Console.WriteLine(JsonSerializer.Serialize(obj)); Console.Out.Flush(); }
        for (;;)
        {
            int c = input.ReadByte();
            if (c < 0) return buf.Count == 0 ? 0 : 2;
            if (c != 10)
            {
                if (c != 13) buf.Add((byte)c);
                if (buf.Count > 128 * 1024) return 2;
                continue;
            }
            if (buf.Count == 0) continue;
            JsonElement? id = null;
            try
            {
                using var doc = JsonDocument.Parse(buf.ToArray());
                var root = doc.RootElement;
                if (root.TryGetProperty("id", out var idEl)) id = idEl.Clone();
                string op = root.GetProperty("op").GetString() ?? "";
                if (op == "ping")
                {
                    Reply(new { id, ok = true, env = session.envName, persistentShell = session.HasPersistentShell });
                }
                else if (op == "open-shell")
                {
                    session.OpenPersistentShell();
                    Reply(new { id, ok = true, persistentShell = true });
                }
                else if (op == "close-shell")
                {
                    session.ClosePersistentShell();
                    Reply(new { id, ok = true, persistentShell = false });
                }
                else if (op == "close")
                {
                    session.ClosePersistentShell();
                    Reply(new { id, ok = true, closed = true });
                    return 0;
                }
                else if (op == "exec")
                {
                    string cmd = root.GetProperty("command").GetString() ?? "";
                    int to = root.TryGetProperty("timeout", out var tv) ? tv.GetInt32() : 60;
                    bool? useSh = root.TryGetProperty("shell", out var sv) ? sv.GetBoolean() : null;
                    string? cwd = root.TryGetProperty("cwd", out var cv) ? cv.GetString() : null;
                    var (code, output, ms) = session.Exec(cmd, to, useSh, cwd);
                    Reply(new { id, exit = code, output, elapsedMs = ms });
                }
                else if (op == "run")
                {
                    string path = root.GetProperty("path").GetString() ?? "";
                    string[] args = root.TryGetProperty("args", out var av)
                        ? av.EnumerateArray().Select(e => e.GetString() ?? throw new ArgumentException("null arg")).ToArray()
                        : [];
                    string cwd = root.TryGetProperty("cwd", out var cv) ? cv.GetString() ?? "/" : "/";
                    byte[] stdin = root.TryGetProperty("stdinBase64", out var sb) ? Convert.FromBase64String(sb.GetString() ?? "") : [];
                    int to = root.TryGetProperty("timeout", out var tv) ? tv.GetInt32() : 120;
                    string abi = root.TryGetProperty("abi", out var abv) ? abv.GetString() ?? "native" : "native";
                    var (code, so, se, ms) = session.Run(path, args, cwd, stdin, to, abi);
                    Reply(new { id, exit = code, stdoutBase64 = Convert.ToBase64String(so), stderrBase64 = Convert.ToBase64String(se), elapsedMs = ms });
                }
                else if (op == "read")
                {
                    string path = root.GetProperty("path").GetString() ?? "";
                    var r = session.Call(new("get", path));
                    Reply(new { id, exit = r.Exit, base64 = r.Base64 });
                }
                else if (op == "write")
                {
                    string path = root.GetProperty("path").GetString() ?? "";
                    string b64 = root.GetProperty("base64").GetString() ?? "";
                    var r = session.Call(new("put", path, b64));
                    Reply(new { id, exit = r.Exit });
                }
                else
                {
                    Reply(new { id, error = "unknown session op: " + op });
                }
            }
            catch (Exception ex)
            {
                Reply(new { id, error = ex.GetBaseException().Message });
            }
            finally
            {
                buf.Clear();
            }
        }
    }
}
