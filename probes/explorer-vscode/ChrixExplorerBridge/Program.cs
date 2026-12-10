// SPDX-License-Identifier: GPL-2.0-or-later
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace Chrix.ExplorerProbe;

internal static partial class CfNative
{
    private const string DllName = "cfbridge.dll";

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    internal delegate int FetchDirDelegate(string relPath, nint dirCtx);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    internal delegate int FetchDataDelegate(string relPath, long offset, long length, nint dataCtx);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    internal delegate void NotifyPathDelegate(string relPath, int flags);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    internal delegate void NotifyRenameDelegate(string oldRelPath, string newRelPath, int flags);

    [DllImport(DllName, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int chrix_cf_register(string rootPath, string providerName, string providerVersion);

    [DllImport(DllName, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int chrix_cf_unregister(string rootPath);

    [DllImport(DllName, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int chrix_cf_connect(
        string rootPath,
        FetchDirDelegate onFetchDir,
        FetchDataDelegate onFetchData,
        NotifyPathDelegate onClose,
        NotifyPathDelegate onDelete,
        NotifyRenameDelegate onRename,
        out nint handle);

    [DllImport(DllName, ExactSpelling = true)]
    internal static extern int chrix_cf_disconnect(nint handle);

    [DllImport(DllName, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int chrix_cf_add_dir_entry(
        nint dirCtx,
        string name,
        int isDir,
        long size,
        long mtimeFileTime,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string identityUtf8);

    [DllImport(DllName, ExactSpelling = true)]
    internal static extern int chrix_cf_transfer_data(nint dataCtx, nint buffer, long offset, long length);

    [DllImport(DllName, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int chrix_cf_get_sync_state(string fullPath, out int isPlaceholder, out int isInSync);

    [DllImport(DllName, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int chrix_cf_mark_in_sync(
        string fullPath,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string identityUtf8,
        long mtimeFileTime);
}

internal sealed class GuestClient
{
    private readonly string _chrixExe;
    private readonly string _envName;
    private readonly string _guestRoot;
    private readonly string _chrixHome;
    private readonly string? _runtimeDir;
    private readonly string? _assetsManifest;

    private const string ListScript =
        "import json, os, stat, sys\n" +
        "p = sys.argv[1]\n" +
        "out = []\n" +
        "with os.scandir(p) as it:\n" +
        "    for e in it:\n" +
        "        if e.name.startswith('.chrix-sync-'): continue\n" +
        "        try:\n" +
        "            st = e.stat(follow_symlinks=False)\n" +
        "        except OSError:\n" +
        "            continue\n" +
        "        if stat.S_ISLNK(st.st_mode): continue\n" +
        "        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)): continue\n" +
        "        out.append({'n': e.name, 'd': stat.S_ISDIR(st.st_mode), 's': 0 if stat.S_ISDIR(st.st_mode) else st.st_size, 'm': int(st.st_mtime)})\n" +
        "print(json.dumps(out))\n";

    private const string ReplaceScript =
        "import os, stat, sys\n" +
        "tmp, dst = sys.argv[1], sys.argv[2]\n" +
        "parent = os.path.dirname(dst)\n" +
        "os.makedirs(parent, exist_ok=True)\n" +
        "try:\n" +
        "    st = os.lstat(dst)\n" +
        "    if stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode):\n" +
        "        os.unlink(tmp)\n" +
        "        sys.exit(21)\n" +
        "except FileNotFoundError:\n" +
        "    pass\n" +
        "os.chmod(tmp, 0o644)\n" +
        "os.replace(tmp, dst)\n";

    private const string DeleteScript =
        "import os, shutil, stat, sys\n" +
        "dst = sys.argv[1]\n" +
        "try:\n" +
        "    st = os.lstat(dst)\n" +
        "except FileNotFoundError:\n" +
        "    sys.exit(0)\n" +
        "if stat.S_ISLNK(st.st_mode):\n" +
        "    sys.exit(1)\n" +
        "if stat.S_ISDIR(st.st_mode):\n" +
        "    shutil.rmtree(dst)\n" +
        "else:\n" +
        "    os.unlink(dst)\n";

    private const string RenameScript =
        "import os, stat, sys\n" +
        "src, dst = sys.argv[1], sys.argv[2]\n" +
        "st = os.lstat(src)\n" +
        "if stat.S_ISLNK(st.st_mode):\n" +
        "    sys.exit(1)\n" +
        "os.makedirs(os.path.dirname(dst), exist_ok=True)\n" +
        "os.replace(src, dst)\n";

    public GuestClient(string chrixExe, string envName, string guestRoot, string chrixHome, string? runtimeDir, string? assetsManifest)
    {
        _chrixExe = Path.GetFullPath(chrixExe);
        _envName = envName;
        _guestRoot = guestRoot.TrimEnd('/');
        if (string.IsNullOrEmpty(_guestRoot)) _guestRoot = "/";
        _chrixHome = Path.GetFullPath(chrixHome);
        _runtimeDir = runtimeDir;
        _assetsManifest = assetsManifest;
    }

    public string ToGuestPath(string relPath)
    {
        string clean = relPath.Replace('\\', '/').Trim('/');
        if (string.IsNullOrEmpty(clean)) return _guestRoot;
        foreach (string seg in clean.Split('/'))
        {
            if (string.IsNullOrEmpty(seg) || seg == "." || seg == ".." || seg.Contains('\0'))
                throw new InvalidDataException($"Unsafe relative path: {relPath}");
        }
        return _guestRoot == "/" ? "/" + clean : _guestRoot + "/" + clean;
    }

    private (int ExitCode, byte[] Stdout, string Stderr) RunChrix(params string[] args)
    {
        var psi = new ProcessStartInfo(_chrixExe)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        psi.Environment["CHRIX_HOME"] = _chrixHome;
        if (!string.IsNullOrEmpty(_runtimeDir)) psi.Environment["CHRIX_RUNTIME"] = _runtimeDir;
        if (!string.IsNullOrEmpty(_assetsManifest)) psi.Environment["CHRIX_ASSETS"] = _assetsManifest;
        foreach (string a in args) psi.ArgumentList.Add(a);

        using var p = Process.Start(psi) ?? throw new IOException("Failed to start chrix.exe");
        p.StandardInput.Close();
        using var outMs = new MemoryStream();
        var outTask = p.StandardOutput.BaseStream.CopyToAsync(outMs);
        var errTask = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(30000))
        {
            try { p.Kill(true); } catch { }
            throw new TimeoutException($"chrix.exe timed out: {string.Join(' ', args)}");
        }
        Task.WaitAll(outTask, errTask);
        return (p.ExitCode, outMs.ToArray(), errTask.Result);
    }

    public List<(string Name, bool IsDir, long Size, long MtimeFileTime)> ListDirectory(string relPath)
    {
        string guestDir = ToGuestPath(relPath);
        var (rc, stdoutBytes, stderr) = RunChrix("run", _envName, "--", "/usr/bin/python3", "-c", ListScript, guestDir);
        if (rc != 0) throw new IOException($"Guest list failed ({rc}) for {guestDir}: {stderr}");
        string json = Encoding.UTF8.GetString(stdoutBytes);
        using var doc = JsonDocument.Parse(json);
        var result = new List<(string, bool, long, long)>();
        foreach (var el in doc.RootElement.EnumerateArray())
        {
            string name = el.GetProperty("n").GetString() ?? "";
            bool isDir = el.GetProperty("d").GetBoolean();
            long size = el.GetProperty("s").GetInt64();
            long mtimeUnix = el.GetProperty("m").GetInt64();
            long ft = DateTimeOffset.FromUnixTimeSeconds(mtimeUnix).ToFileTime();
            result.Add((name, isDir, size, ft));
        }
        return result;
    }

    public byte[] ReadFile(string relPath)
    {
        string guestFile = ToGuestPath(relPath);
        string tmp = Path.Combine(Path.GetTempPath(), "chrix-cf-dl-" + Guid.NewGuid().ToString("N"));
        try
        {
            var (rc, _, stderr) = RunChrix("download", _envName, guestFile, tmp);
            if (rc != 0) throw new IOException($"Guest download failed ({rc}) for {guestFile}: {stderr}");
            return File.ReadAllBytes(tmp);
        }
        finally
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
        }
    }

    public void WriteFile(string relPath, byte[] content)
    {
        string guestFile = ToGuestPath(relPath);
        int slash = guestFile.LastIndexOf('/');
        string guestParent = slash <= 0 ? "/" : guestFile[..slash];
        string tmpGuest = (guestParent == "/" ? "" : guestParent) + "/.chrix-sync-" + Guid.NewGuid().ToString("N");
        string tmpLocal = Path.Combine(Path.GetTempPath(), "chrix-cf-ul-" + Guid.NewGuid().ToString("N"));
        try
        {
            File.WriteAllBytes(tmpLocal, content);
            // Ensure parent exists first if it's a nested newly created directory.
            var (rcMk, _, errMk) = RunChrix("run", _envName, "--", "/bin/mkdir", "-p", guestParent);
            if (rcMk != 0) throw new IOException($"mkdir failed ({rcMk}) {guestParent}: {errMk}");

            var (rcUp, _, errUp) = RunChrix("upload", _envName, tmpLocal, tmpGuest);
            if (rcUp != 0) throw new IOException($"upload failed ({rcUp}) {tmpGuest}: {errUp}");

            var (rcMv, _, errMv) = RunChrix("run", _envName, "--", "/usr/bin/python3", "-c", ReplaceScript, tmpGuest, guestFile);
            if (rcMv != 0) throw new IOException($"replace failed ({rcMv}) {guestFile}: {errMv}");
        }
        finally
        {
            try { if (File.Exists(tmpLocal)) File.Delete(tmpLocal); } catch { }
        }
    }

    public void CreateDirectory(string relPath)
    {
        string guestDir = ToGuestPath(relPath);
        var (rc, _, err) = RunChrix("run", _envName, "--", "/bin/mkdir", "-p", guestDir);
        if (rc != 0) throw new IOException($"mkdir failed ({rc}) {guestDir}: {err}");
    }

    public void DeletePath(string relPath)
    {
        string guestPath = ToGuestPath(relPath);
        var (rc, _, err) = RunChrix("run", _envName, "--", "/usr/bin/python3", "-c", DeleteScript, guestPath);
        if (rc != 0) throw new IOException($"delete failed ({rc}) {guestPath}: {err}");
    }

    public void RenamePath(string oldRelPath, string newRelPath)
    {
        string oldGuest = ToGuestPath(oldRelPath);
        string newGuest = ToGuestPath(newRelPath);
        var (rc, _, err) = RunChrix("run", _envName, "--", "/usr/bin/python3", "-c", RenameScript, oldGuest, newGuest);
        if (rc != 0) throw new IOException($"rename failed ({rc}) {oldGuest} -> {newGuest}: {err}");
    }
}

internal static class Program
{
    private static readonly ConcurrentDictionary<string, long> SyncTimers = new(StringComparer.OrdinalIgnoreCase);

    public static int Main(string[] args)
    {
        string? chrixExe = null, envName = null, guestRoot = "/root/workspace", syncRoot = null, chrixHome = null, runtimeDir = null, assetsManifest = null, readyFile = null;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--chrix": chrixExe = args[++i]; break;
                case "--env": envName = args[++i]; break;
                case "--guest-root": guestRoot = args[++i]; break;
                case "--sync-root": syncRoot = args[++i]; break;
                case "--chrix-home": chrixHome = args[++i]; break;
                case "--runtime": runtimeDir = args[++i]; break;
                case "--assets": assetsManifest = args[++i]; break;
                case "--ready-file": readyFile = args[++i]; break;
                default:
                    Console.Error.WriteLine($"Unknown arg: {args[i]}");
                    return 2;
            }
        }
        if (string.IsNullOrEmpty(chrixExe) || string.IsNullOrEmpty(envName) || string.IsNullOrEmpty(syncRoot) || string.IsNullOrEmpty(chrixHome))
        {
            Console.Error.WriteLine("Usage: ChrixExplorerBridge --chrix PATH --env NAME --chrix-home DIR --sync-root DIR [--guest-root /root/workspace] [--runtime DIR] [--assets FILE] [--ready-file FILE]");
            return 2;
        }

        string bridgeDllPath = Path.Combine(AppContext.BaseDirectory, "cfbridge.dll");
        if (File.Exists(bridgeDllPath)) NativeLibrary.Load(bridgeDllPath);

        syncRoot = Path.GetFullPath(syncRoot);
        var guest = new GuestClient(chrixExe, envName, guestRoot, chrixHome, runtimeDir, assetsManifest);

        int hr = CfNative.chrix_cf_register(syncRoot, "Chrix Linux", "0.1");
        if (hr < 0)
        {
            Console.Error.WriteLine($"chrix_cf_register failed: 0x{hr:X8}");
            return 1;
        }

        int OnFetchDir(string relPath, nint dirCtx)
        {
            try
            {
                var items = guest.ListDirectory(relPath);
                foreach (var (name, isDir, size, mtime) in items)
                {
                    string childRel = string.IsNullOrEmpty(relPath) ? name : relPath + "/" + name;
                    CfNative.chrix_cf_add_dir_entry(dirCtx, name, isDir ? 1 : 0, size, mtime, "chrix:" + childRel);
                }
                Console.WriteLine($"[sync] LIST '{relPath}' -> {items.Count} entries");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[sync] LIST error '{relPath}': {ex.Message}");
                return -1;
            }
        }

        int OnFetchData(string relPath, long offset, long length, nint dataCtx)
        {
            try
            {
                byte[] all = guest.ReadFile(relPath);
                long txLen = Math.Min(all.Length, Math.Max(0, all.Length));
                nint pinned = Marshal.AllocHGlobal(Math.Max(1, all.Length));
                try
                {
                    if (all.Length > 0) Marshal.Copy(all, 0, pinned, all.Length);
                    int txHr = CfNative.chrix_cf_transfer_data(dataCtx, pinned, 0, txLen);
                    Console.WriteLine($"[sync] READ '{relPath}' -> {all.Length} bytes (req off={offset} len={length}) hr=0x{txHr:X8}");
                    return txHr >= 0 ? 0 : -1;
                }
                finally
                {
                    Marshal.FreeHGlobal(pinned);
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[sync] READ error '{relPath}': {ex.Message}");
                return -1;
            }
        }

        void SyncLocalToGuest(string fullPath)
        {
            try
            {
                if (!File.Exists(fullPath) && !Directory.Exists(fullPath)) return;
                string relPath = Path.GetRelativePath(syncRoot, fullPath).Replace('\\', '/');
                if (string.IsNullOrEmpty(relPath) || relPath == "." || relPath.StartsWith("..")) return;

                if (Directory.Exists(fullPath))
                {
                    int stHr = CfNative.chrix_cf_get_sync_state(fullPath, out int isPh, out int inSync);
                    if (stHr == 0 && isPh == 1 && inSync == 1) return;
                    guest.CreateDirectory(relPath);
                    CfNative.chrix_cf_mark_in_sync(fullPath, "chrix:" + relPath, DateTimeOffset.UtcNow.ToFileTime());
                    Console.WriteLine($"[sync] MKDIR -> guest '{relPath}'");
                    return;
                }

                int hrState = CfNative.chrix_cf_get_sync_state(fullPath, out int isPlaceholder, out int isInSync);
                if (hrState == 0 && isPlaceholder == 1 && isInSync == 1)
                {
                    return;
                }

                byte[]? bytes = null;
                for (int attempt = 0; attempt < 10; attempt++)
                {
                    try
                    {
                        using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                        bytes = new byte[fs.Length];
                        fs.ReadExactly(bytes);
                        break;
                    }
                    catch (IOException) when (attempt < 9)
                    {
                        Thread.Sleep(40);
                    }
                }
                if (bytes == null) return;

                guest.WriteFile(relPath, bytes);
                CfNative.chrix_cf_mark_in_sync(fullPath, "chrix:" + relPath, DateTimeOffset.UtcNow.ToFileTime());
                Console.WriteLine($"[sync] WRITE -> guest '{relPath}' ({bytes.Length} bytes)");
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[sync] WRITE error '{fullPath}': {ex.Message}");
            }
        }

        void OnClose(string relPath, int flags)
        {
            string fullPath = Path.Combine(syncRoot, relPath.Replace('/', Path.DirectorySeparatorChar));
            SyncLocalToGuest(fullPath);
        }

        void OnDelete(string relPath, int flags)
        {
            try
            {
                guest.DeletePath(relPath);
                Console.WriteLine($"[sync] DELETE -> guest '{relPath}'");
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[sync] DELETE error '{relPath}': {ex.Message}");
            }
        }

        void OnRename(string oldRelPath, string newRelPath, int flags)
        {
            try
            {
                guest.RenamePath(oldRelPath, newRelPath);
                Console.WriteLine($"[sync] RENAME -> guest '{oldRelPath}' -> '{newRelPath}'");
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[sync] RENAME error '{oldRelPath}' -> '{newRelPath}': {ex.Message}");
            }
        }

        CfNative.FetchDirDelegate dDir = OnFetchDir;
        CfNative.FetchDataDelegate dData = OnFetchData;
        CfNative.NotifyPathDelegate dClose = OnClose;
        CfNative.NotifyPathDelegate dDel = OnDelete;
        CfNative.NotifyRenameDelegate dRen = OnRename;

        hr = CfNative.chrix_cf_connect(syncRoot, dDir, dData, dClose, dDel, dRen, out nint connHandle);
        if (hr < 0)
        {
            Console.Error.WriteLine($"chrix_cf_connect failed: 0x{hr:X8}");
            CfNative.chrix_cf_unregister(syncRoot);
            return 1;
        }

        using var stop = new ManualResetEventSlim(false);
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Set(); };

        // Catch brand-new files or edits from external editors cleanly via FileSystemWatcher + sync-state check.
        using var watcher = new FileSystemWatcher(syncRoot)
        {
            IncludeSubdirectories = true,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size,
            EnableRaisingEvents = true
        };
        void ScheduleSync(string path) => SyncTimers[path] = Environment.TickCount64 + 80;
        watcher.Created += (_, e) => ScheduleSync(e.FullPath);
        watcher.Changed += (_, e) => ScheduleSync(e.FullPath);
        watcher.Renamed += (_, e) =>
        {
            ScheduleSync(e.FullPath);
        };

        var pumpThread = new Thread(() =>
        {
            while (!stop.IsSet)
            {
                long now = Environment.TickCount64;
                foreach (var kv in SyncTimers.ToArray())
                {
                    if (now >= kv.Value && SyncTimers.TryRemove(kv.Key, out _))
                    {
                        SyncLocalToGuest(kv.Key);
                    }
                }
                Thread.Sleep(50);
            }
        }) { IsBackground = true };
        pumpThread.Start();

        Console.WriteLine($"READY syncRoot={syncRoot} guestRoot={guestRoot}");
        Console.Out.Flush();
        if (!string.IsNullOrEmpty(readyFile))
        {
            File.WriteAllText(readyFile, syncRoot);
        }

        // Wait until stdin closes or Ctrl+C / SIGTERM arrives.
        var stdinWait = Task.Run(() =>
        {
            while (Console.ReadLine() is { } line)
            {
                if (line.Trim().Equals("quit", StringComparison.OrdinalIgnoreCase))
                    break;
            }
            stop.Set();
        });

        stop.Wait();
        CfNative.chrix_cf_disconnect(connHandle);
        CfNative.chrix_cf_unregister(syncRoot);
        GC.KeepAlive(dDir);
        GC.KeepAlive(dData);
        GC.KeepAlive(dClose);
        GC.KeepAlive(dDel);
        GC.KeepAlive(dRen);
        Console.WriteLine("STOPPED");
        return 0;
    }
}
