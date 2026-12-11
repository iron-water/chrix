// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Chrix.Product;

internal sealed record VsCodeRecord(int Version, string Environment, string Commit, string TarSha256, long TarBytes,
    long UploadMs, long ExtractMs, long PrewarmMs, string State, string UpdatedUtc);

/*
 * `chrix vscode prep` — the third measured blocker of Remote-SSH: the VS Code server tarball is
 * ~224 MiB / 677 MB unpacked, the guest default disk was 256 MiB, and the only transport the
 * extension used was `scp` at ~150 KB/s (23 min). This command removes all three:
 *   - capacity: refuses to start without free space and points at `chrix storage grow`;
 *   - transport: the tarball is cached on the host once and streamed through the broker control
 *     channel (48 KiB blocks) instead of the guest's network stack;
 *   - cold start: the pre-seeded server is started once (`--start-server`) and awaited, which is the
 *     only reliable way to fit Remote-SSH's ~15 s traditional installer window until W1.3's offline
 *     AOT node cache lands. The measured cold start is reported, never assumed.
 */
internal static class VsCodePrep
{
    const int RecordVersion = 1;
    const long MinFreeBytes = 1200L << 20;
    const long MaxTarball = 900L << 20;

    static string Home => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Chrix", "vscode");
    static string CacheDir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Chrix", "cache", "vscode-server");
    static string RecordPath(string name) => Path.Combine(Home, Workspace.Name(name) + ".json");

    internal static int Cli(string[] a)
    {
        if (a.Length < 3) throw new ArgumentException("vscode prep|status NAME [--commit ID] [--tar FILE] [--no-prewarm]");
        string action = a[1], name = a[2];
        Workspace.Name(name);
        return action switch
        {
            "status" => Emit(Status(name)),
            "prep" => Emit(Prep(name, a)),
            _ => throw new ArgumentException("unknown vscode action: " + action),
        };
    }

    static int Emit(object value) { Console.WriteLine(JsonSerializer.Serialize(value, Workspace.Json)); return 0; }

    // A local VS Code installation publishes the exact commit of its own server; using it means the
    // pre-seeded server matches the client that will connect (a mismatch triggers another download).
    internal static string? LocalCommit()
    {
        string? local = Environment.GetEnvironmentVariable("LOCALAPPDATA");
        if (local == null) return null;
        foreach (string product in new[]
        {
            Path.Combine(local, "Programs", "Microsoft VS Code", "resources", "app", "product.json"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Microsoft VS Code", "resources", "app", "product.json"),
        })
        {
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllBytes(product));
                if (doc.RootElement.TryGetProperty("commit", out var commit)) return commit.GetString();
            }
            catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException) { }
        }
        return null;
    }

    internal static object Status(string name)
    {
        var instance = Workspace.Get(name);
        var record = Read(name);
        long? free = null;
        bool serverPresent = false;
        string? commit = record?.Commit ?? LocalCommit();
        if (commit != null)
        {
            try
            {
                var stream = new GuestStream(Workspace.Pipe(instance));
                var test = stream.Run("/bin/sh", ["-c", "test -x \"$1\"/bin/code-server && echo yes || echo no", "sh", ServerDir(commit)]);
                serverPresent = Encoding.UTF8.GetString(test.Stdout).Trim() == "yes";
                free = FreeBytes(stream);
            }
            catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException) { }
        }
        return new
        {
            environment = name,
            commit,
            cachedTarball = commit == null ? null : CachedTarball(commit),
            guestServer = serverPresent,
            guestFreeBytes = free,
            state = record?.State,
            prewarmMs = record?.PrewarmMs,
            uploadMs = record?.UploadMs,
        };
    }

    static string ServerDir(string commit) => "/root/.vscode-server/bin/" + commit;

    static string? CachedTarball(string commit)
    {
        if (commit.Length is < 8 or > 64 || !commit.All(char.IsAsciiLetterOrDigit)) return null;
        string path = Path.Combine(CacheDir, commit + ".tar.gz");
        return File.Exists(path) ? path : null;
    }

    internal static object Prep(string name, string[] a)
    {
        string? commit = null, tar = null;
        bool prewarm = true, force = false;
        int prewarmTimeout = 150;
        for (int i = 3; i < a.Length; i++)
            switch (a[i])
            {
                case "--commit" when i + 1 < a.Length: commit = a[++i]; break;
                case "--tar" when i + 1 < a.Length: tar = a[++i]; break;
                case "--no-prewarm": prewarm = false; break;
                case "--force": force = true; break;
                case "--prewarm-timeout" when i + 1 < a.Length: prewarmTimeout = int.Parse(a[++i]); break;
                default: throw new ArgumentException("unknown vscode prep option: " + a[i]);
            }
        if (prewarmTimeout is < 30 or > 600) throw new ArgumentException("prewarm timeout 30..600 seconds");
        var instance = Workspace.Get(name);
        if (instance.Architecture != "amd64") throw new PlatformNotSupportedException("vscode-server pre-seeding targets the amd64 guest");
        string? resolved = commit ?? LocalCommit();
        if (resolved == null) throw new ArgumentException("pass --commit <server commit> (or install VS Code locally so it can be detected)");
        if (resolved.Length is < 8 or > 64 || !resolved.All(char.IsAsciiLetterOrDigit)) throw new ArgumentException("commit must be alphanumeric");
        commit = resolved;

        string tarball = tar != null ? Path.GetFullPath(tar) : CachedTarball(commit) ?? Download(commit);
        long bytes = new FileInfo(tarball).Length;
        if (bytes is <= 0 or > MaxTarball) throw new IOException("unexpected vscode-server tarball size: " + bytes);
        string sha = Program.Hash(tarball);

        var stream = new GuestStream(Workspace.Pipe(instance));
        long? free = FreeBytes(stream);
        if (free is { } freeBytes && freeBytes < MinFreeBytes)
            throw new IOException($"guest has {freeBytes >> 20} MiB free; `chrix storage grow {name} --size {((freeBytes + (1800L << 20)) >> 20)}M` first (stopped), then retry");

        var record = Read(name);
        bool alreadyThere = record is { Commit: var previous } && previous == commit &&
            stream.Run("/bin/sh", ["-c", "test -x \"$1\"/bin/code-server", "sh", ServerDir(commit)]).Exit == 0;
        long uploadMs = record?.UploadMs ?? 0, extractMs = record?.ExtractMs ?? 0;
        string state = "reused";
        if (!alreadyThere || force)
        {
            Require(stream.Run("/bin/mkdir", ["-p", "/root/.chrix-cache"]), "prepare cache directory");
            string guestTar = "/root/.chrix-cache/vscode-server-" + commit + ".tar.gz";
            var watch = Stopwatch.StartNew();
            using (var input = new FileStream(tarball, FileMode.Open, FileAccess.Read, FileShare.Read))
                stream.WriteFileFrom(guestTar, input, bytes);
            uploadMs = watch.ElapsedMilliseconds;

            Require(stream.Run("/bin/mkdir", ["-p", ServerDir(commit)]), "prepare server directory");
            watch.Restart();
            var extract = stream.Run("/bin/tar", ["-xzf", guestTar, "-C", ServerDir(commit), "--strip-components=1"], 900);
            if (extract.Exit != 0) extract = stream.Run("/usr/bin/tar", ["-xzf", guestTar, "-C", ServerDir(commit), "--strip-components=1"], 900);
            if (extract.Exit != 0) throw new IOException($"guest tar failed ({extract.Exit}): {Encoding.UTF8.GetString(extract.Stderr).Trim()}");
            extractMs = watch.ElapsedMilliseconds;
            // Newer Remote-SSH resolves the server through the CLI layout as well.
            stream.Run("/bin/mkdir", ["-p", "/root/.vscode-server/cli/servers/Stable-" + commit]);
            stream.Run("/bin/ln", ["-sfn", ServerDir(commit), "/root/.vscode-server/cli/servers/Stable-" + commit + "/server"]);
            stream.Run("/bin/rm", ["-f", guestTar]);
            state = "installed";
        }

        long prewarmMs = 0;
        string? listening = null;
        if (prewarm)
        {
            string token = Guid.NewGuid().ToString("N");
            stream.WriteFile("/root/.vscode-server/." + commit + ".token", Encoding.ASCII.GetBytes(token));
            string log = "/root/.vscode-server/." + commit + ".log";
            var watch = Stopwatch.StartNew();
            // The agent relays argv only, so the server is backgrounded by a fixed shell snippet whose
            // only interpolated values are our own validated commit and data directory.
            var launch = stream.Run("/bin/sh", ["-c",
                "cd /root && nohup \"$1\" --start-server --server-data-dir /root/.vscode-server --host=127.0.0.1 "
                + "--accept-server-license-terms --enable-remote-auto-shutdown --port=0 --telemetry-level off "
                + "--connection-token-file \"$2\" > \"$3\" 2>&1 < /dev/null & echo $!",
                "sh", ServerDir(commit) + "/bin/code-server", "/root/.vscode-server/." + commit + ".token", log], 60);
            if (launch.Exit != 0) throw new IOException($"guest code-server launch failed ({launch.Exit}): {Encoding.UTF8.GetString(launch.Stderr).Trim()}");
            var deadline = Environment.TickCount64 + prewarmTimeout * 1000L;
            while (Environment.TickCount64 < deadline)
            {
                Thread.Sleep(1000);
                try
                {
                    string text = stream.ReadText(log, 4L << 20);
                    int at = text.IndexOf("Extension host agent listening on", StringComparison.Ordinal);
                    if (at >= 0)
                    {
                        int end = text.IndexOf('\n', at);
                        listening = (end < 0 ? text[at..] : text[at..end]).Trim();
                        break;
                    }
                    if (text.Contains("EADDRINUSE", StringComparison.Ordinal) || text.Contains("Failed to start server", StringComparison.Ordinal))
                        throw new IOException("guest code-server reported a start failure: " + text[^Math.Min(text.Length, 400)..].Trim());
                }
                catch (IOException) { }
            }
            prewarmMs = watch.ElapsedMilliseconds;
            if (listening == null) throw new TimeoutException($"code-server did not report a listener within {prewarmTimeout}s; see {log} inside the guest");
        }

        Write(name, new VsCodeRecord(RecordVersion, name, commit, sha, bytes, uploadMs, extractMs, prewarmMs,
            listening == null ? (prewarm ? "warm" : "installed") : "listening", DateTime.UtcNow.ToString("O")));
        return new
        {
            environment = name,
            commit,
            tarball,
            tarBytes = bytes,
            sha256 = sha,
            state,
            uploadMs,
            extractMs,
            prewarmMs,
            listening,
            guestFreeBytes = FreeBytes(stream),
            next = "chrix ssh enable " + name + " && chrix ssh config " + name + " --export <DIR>",
        };
    }

    static long? FreeBytes(GuestStream stream)
    {
        try
        {
            var df = stream.Run("/bin/df", ["-k", "/"]);
            if (df.Exit != 0) return null;
            string[] lines = Encoding.UTF8.GetString(df.Stdout).Split('\n', StringSplitOptions.RemoveEmptyEntries);
            if (lines.Length < 2) return null;
            string[] fields = lines[^1].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            return fields.Length >= 2 && long.TryParse(fields[1], NumberStyles.None, CultureInfo.InvariantCulture, out long kib) ? kib * 1024 : null;
        }
        catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException) { return null; }
    }

    // The only network step: one HTTPS fetch from the official update endpoint, cached by commit.
    static string Download(string commit)
    {
        Directory.CreateDirectory(CacheDir);
        string target = Path.Combine(CacheDir, commit + ".tar.gz");
        if (File.Exists(target)) return target;
        string url = $"https://update.code.visualstudio.com/commit:{commit}/server-linux-x64/stable";
        string partial = target + ".part";
        using var client = new HttpClient { Timeout = TimeSpan.FromMinutes(15) };
        try
        {
            using var response = client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead).GetAwaiter().GetResult();
            if (!response.IsSuccessStatusCode) throw new IOException($"vscode-server download failed: HTTP {(int)response.StatusCode}");
            using (var source = response.Content.ReadAsStreamAsync().GetAwaiter().GetResult())
            using (var file = new FileStream(partial, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                source.CopyTo(file);
                file.Flush(true);
            }
            File.Move(partial, target, true);
            return target;
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException)
        {
            try { if (File.Exists(partial)) File.Delete(partial); } catch (IOException) { }
            throw new IOException($"cannot download {url}: {e.Message}; pass --tar <vscode-server-linux-x64.tar.gz> for an offline machine");
        }
    }

    static VsCodeRecord? Read(string name)
    {
        string path = RecordPath(name);
        if (!File.Exists(path)) return null;
        try
        {
            var record = JsonSerializer.Deserialize<VsCodeRecord>(File.ReadAllBytes(path));
            return record is { Version: RecordVersion } && record.Environment == Workspace.Name(name) ? record : null;
        }
        catch (Exception e) when (e is IOException or JsonException) { return null; }
    }

    static void Write(string name, VsCodeRecord record)
    {
        Directory.CreateDirectory(Home);
        string path = RecordPath(name);
        string temp = path + "." + Guid.NewGuid().ToString("N") + ".part";
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(record, Workspace.Json);
        using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { file.Write(bytes); file.Flush(true); }
        File.Move(temp, path, true);
    }

    static void Require(GuestReply reply, string what)
    {
        if (reply.Exit != 0) throw new IOException($"guest {what} failed ({reply.Exit}): {Encoding.UTF8.GetString(reply.Stderr).Trim()}");
    }
}
