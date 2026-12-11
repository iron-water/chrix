// SPDX-License-Identifier: GPL-2.0-or-later
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Chrix.ExplorerProbe;

internal static class CfNative
{
    private const string DllName = "cfbridge.dll";

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    internal delegate int FetchDirDelegate(string relPath, nint dirCtx);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    internal delegate int FetchDataDelegate(string relPath, long offset, long length, nint dataCtx);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    internal delegate void NotifyPathDelegate(string relPath, int flags);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    internal delegate int AckPathDelegate(string relPath, int flags);

    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    internal delegate int AckRenameDelegate(string oldRelPath, string newRelPath, int flags);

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
        AckPathDelegate onDelete,
        AckRenameDelegate onRename,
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

internal sealed class GuestClient : IDisposable
{
    private const int StreamBlockBytes = 49152;
    private const int InlineWriteLimit = 20 * 1024;
    private const int InlineReadLimit = 40 * 1024;

    private readonly string _pipeName;
    private readonly string _guestRoot;
    private readonly string _token;
    private readonly int _httpPort;

    private long _httpCalls;
    private long _streamReads;
    private long _streamWrites;

    public long ChildProcessSpawns => 0;
    public long HttpCalls => Volatile.Read(ref _httpCalls);
    public long StreamReads => Volatile.Read(ref _streamReads);
    public long StreamWrites => Volatile.Read(ref _streamWrites);

    private sealed record PipeOp(string Op, string Path, string? Base64 = null, int Timeout = 30);
    private sealed record PipeOutcome(int Exit, string Base64);

    // Compact persistent loopback daemon inside the guest; launched once via Control pipe `run`,
    // eliminating per-operation chrix.exe child spawns and guest python3 process forks.
    private const string GuestDaemonScript =
        "import base64, errno, http.server, json, os, shutil, stat, sys, uuid\n" +
        "TOKEN, ROOT = sys.argv[1], sys.argv[2].rstrip('/') or '/'\n" +
        "os.makedirs(ROOT, exist_ok=True)\n" +
        "def safe_path(rel):\n" +
        "    rel = (rel or '').replace('\\\\', '/').strip('/')\n" +
        "    if not rel:\n" +
        "        return ROOT\n" +
        "    parts = rel.split('/')\n" +
        "    cur = ROOT\n" +
        "    for seg in parts:\n" +
        "        if not seg or seg in ('.', '..') or '\\x00' in seg:\n" +
        "            raise PermissionError(errno.EINVAL, 'invalid path')\n" +
        "        cur = ('' if cur == '/' else cur) + '/' + seg\n" +
        "        try:\n" +
        "            st = os.lstat(cur)\n" +
        "            if stat.S_ISLNK(st.st_mode):\n" +
        "                raise PermissionError(errno.ELOOP, 'symlink denied')\n" +
        "        except FileNotFoundError:\n" +
        "            pass\n" +
        "    return cur\n" +
        "class H(http.server.BaseHTTPRequestHandler):\n" +
        "    def log_message(self, *a): pass\n" +
        "    def reply(self, code, obj):\n" +
        "        raw = json.dumps(obj).encode('utf-8')\n" +
        "        self.send_response(code)\n" +
        "        self.send_header('Content-Type', 'application/json')\n" +
        "        self.send_header('Content-Length', str(len(raw)))\n" +
        "        self.end_headers()\n" +
        "        self.wfile.write(raw)\n" +
        "    def do_POST(self):\n" +
        "        if self.headers.get('X-Chrix-Token') != TOKEN:\n" +
        "            self.reply(403, {'error': 'forbidden'}); return\n" +
        "        n = int(self.headers.get('Content-Length', '0'))\n" +
        "        req = json.loads(self.rfile.read(n).decode('utf-8')) if n else {}\n" +
        "        try:\n" +
        "            if self.path == '/list':\n" +
        "                p = safe_path(req.get('path', ''))\n" +
        "                offset = int(req.get('offset', 0))\n" +
        "                entries = []\n" +
        "                with os.scandir(p) as it:\n" +
        "                    rows = sorted((e for e in it if not e.name.startswith('.chrix-sync-')), key=lambda e: e.name)\n" +
        "                for idx in range(offset, len(rows)):\n" +
        "                    e = rows[idx]\n" +
        "                    try:\n" +
        "                        st = e.stat(follow_symlinks=False)\n" +
        "                    except OSError:\n" +
        "                        continue\n" +
        "                    if stat.S_ISLNK(st.st_mode) or not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):\n" +
        "                        continue\n" +
        "                    entries.append({'n': e.name, 'd': stat.S_ISDIR(st.st_mode), 's': 0 if stat.S_ISDIR(st.st_mode) else st.st_size, 'm': int(st.st_mtime)})\n" +
        "                    if len(entries) >= 200:\n" +
        "                        self.reply(200, {'entries': entries, 'next': idx + 1}); return\n" +
        "                self.reply(200, {'entries': entries, 'next': -1})\n" +
        "            elif self.path == '/read':\n" +
        "                p = safe_path(req['path'])\n" +
        "                fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)\n" +
        "                try:\n" +
        "                    st = os.fstat(fd)\n" +
        "                    if not stat.S_ISREG(st.st_mode): raise IsADirectoryError('not regular')\n" +
        "                    off = int(req.get('offset', 0))\n" +
        "                    os.lseek(fd, off, os.SEEK_SET)\n" +
        "                    data = os.read(fd, int(req.get('length', 40960)))\n" +
        "                    self.reply(200, {'size': st.st_size, 'eof': off + len(data) >= st.st_size, 'b64': base64.b64encode(data).decode('ascii')})\n" +
        "                finally:\n" +
        "                    os.close(fd)\n" +
        "            elif self.path == '/write':\n" +
        "                dst = safe_path(req['path'])\n" +
        "                data = base64.b64decode(req['b64'])\n" +
        "                parent = os.path.dirname(dst)\n" +
        "                os.makedirs(parent, exist_ok=True)\n" +
        "                tmp = os.path.join(parent, '.chrix-sync-' + uuid.uuid4().hex)\n" +
        "                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)\n" +
        "                try:\n" +
        "                    os.write(fd, data)\n" +
        "                    os.fsync(fd)\n" +
        "                finally:\n" +
        "                    os.close(fd)\n" +
        "                try:\n" +
        "                    st = os.lstat(dst)\n" +
        "                    if stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode):\n" +
        "                        os.unlink(tmp); raise PermissionError(errno.EISDIR, 'cannot replace dir/link')\n" +
        "                except FileNotFoundError:\n" +
        "                    pass\n" +
        "                os.replace(tmp, dst)\n" +
        "                self.reply(200, {'ok': True, 'bytes': len(data)})\n" +
        "            elif self.path == '/replace':\n" +
        "                tmp = safe_path(req['tmp'])\n" +
        "                dst = safe_path(req['dst'])\n" +
        "                try:\n" +
        "                    st = os.lstat(dst)\n" +
        "                    if stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode):\n" +
        "                        os.unlink(tmp); raise PermissionError(errno.EISDIR, 'cannot replace dir/link')\n" +
        "                except FileNotFoundError:\n" +
        "                    pass\n" +
        "                os.chmod(tmp, 0o644)\n" +
        "                os.replace(tmp, dst)\n" +
        "                self.reply(200, {'ok': True})\n" +
        "            elif self.path == '/mkdir':\n" +
        "                dst = safe_path(req['path'])\n" +
        "                os.makedirs(dst, exist_ok=True)\n" +
        "                self.reply(200, {'ok': True})\n" +
        "            elif self.path == '/delete':\n" +
        "                dst = safe_path(req['path'])\n" +
        "                st = os.lstat(dst)\n" +
        "                if stat.S_ISDIR(st.st_mode):\n" +
        "                    shutil.rmtree(dst)\n" +
        "                else:\n" +
        "                    os.unlink(dst)\n" +
        "                self.reply(200, {'ok': True})\n" +
        "            elif self.path == '/rename':\n" +
        "                src = safe_path(req['src'])\n" +
        "                dst = safe_path(req['dst'])\n" +
        "                os.lstat(src)\n" +
        "                os.makedirs(os.path.dirname(dst), exist_ok=True)\n" +
        "                os.replace(src, dst)\n" +
        "                self.reply(200, {'ok': True})\n" +
        "            elif self.path == '/shutdown':\n" +
        "                self.reply(200, {'ok': True})\n" +
        "                sys.exit(0)\n" +
        "            else:\n" +
        "                self.reply(404, {'error': 'not found'})\n" +
        "        except FileNotFoundError as ex:\n" +
        "            self.reply(404, {'error': str(ex)})\n" +
        "        except PermissionError as ex:\n" +
        "            self.reply(403, {'error': str(ex)})\n" +
        "        except OSError as ex:\n" +
        "            self.reply(409, {'error': str(ex), 'errno': ex.errno})\n" +
        "srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)\n" +
        "port = srv.server_address[1]\n" +
        "pid = os.fork()\n" +
        "if pid > 0:\n" +
        "    print(json.dumps({'port': port}), flush=True)\n" +
        "    os._exit(0)\n" +
        "os.setsid()\n" +
        "devnull = os.open('/dev/null', os.O_RDWR)\n" +
        "for fd in (0, 1, 2): os.dup2(devnull, fd)\n" +
        "if devnull > 2: os.close(devnull)\n" +
        "srv.serve_forever()\n";

    public GuestClient(string envName, string guestRoot, string chrixHome)
    {
        _guestRoot = guestRoot.TrimEnd('/');
        if (string.IsNullOrEmpty(_guestRoot)) _guestRoot = "/";

        string envJsonPath = Path.Combine(Path.GetFullPath(chrixHome), envName, "environment.json");
        using var envDoc = JsonDocument.Parse(File.ReadAllBytes(envJsonPath));
        string instanceId = envDoc.RootElement.GetProperty("Id").GetString()
            ?? throw new InvalidDataException("Missing Id in environment.json");
        _pipeName = "chrix-" + instanceId;
        _token = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(24));
        _httpPort = StartGuestDaemon();
    }

    private static byte[] PackStructuredRun(string program, string[] args, string cwd, byte[] stdinBytes)
    {
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms, Encoding.UTF8, true);
        w.Write("ARG1"u8);
        w.Write((ushort)args.Length);
        w.Write((ushort)stdinBytes.Length);
        void WriteText(string t)
        {
            byte[] b = Encoding.UTF8.GetBytes(t);
            w.Write((ushort)b.Length);
            w.Write(b);
        }
        WriteText(cwd);
        foreach (string a in args) WriteText(a);
        w.Write(stdinBytes);
        return ms.ToArray();
    }

    private PipeOutcome CallPipe(PipeOp req, int connectTimeoutMs = 3000)
    {
        using var pipe = new NamedPipeClientStream(".", _pipeName, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        pipe.Connect(connectTimeoutMs);
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(req);
        byte[] hdr = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(hdr, payload.Length);
        pipe.Write(hdr);
        pipe.Write(payload);
        pipe.Flush();

        pipe.ReadExactly(hdr);
        int rspLen = BinaryPrimitives.ReadInt32LittleEndian(hdr);
        if (rspLen is < 1 or > 100000) throw new IOException($"Invalid broker reply frame size: {rspLen}");
        byte[] buf = new byte[rspLen];
        pipe.ReadExactly(buf);
        return JsonSerializer.Deserialize<PipeOutcome>(buf) ?? throw new IOException("Empty broker reply");
    }

    private int StartGuestDaemon()
    {
        byte[] packed = PackStructuredRun("/usr/bin/python3", ["-", _token, _guestRoot], "/", Encoding.UTF8.GetBytes(GuestDaemonScript));
        PipeOutcome rr = CallPipe(new PipeOp("run", "/usr/bin/python3", Convert.ToBase64String(packed), 30), 5000);
        if (rr.Exit != 0) throw new IOException($"Guest daemon launch exited with {rr.Exit}");
        byte[] raw = Convert.FromBase64String(rr.Base64);
        int outLen = BinaryPrimitives.ReadInt32LittleEndian(raw);
        string stdout = Encoding.UTF8.GetString(raw.AsSpan(4, outLen));
        using var doc = JsonDocument.Parse(stdout);
        return doc.RootElement.GetProperty("port").GetInt32();
    }

    private JsonDocument CallGuestHttp(string route, object bodyObj)
    {
        Interlocked.Increment(ref _httpCalls);
        byte[] jsonBody = JsonSerializer.SerializeToUtf8Bytes(bodyObj);
        if (jsonBody.Length > 32 * 1024) throw new InvalidDataException($"HTTP JSON body exceeds 32 KiB: {jsonBody.Length}");

        var sb = new StringBuilder();
        sb.Append("POST ").Append(route).Append(" HTTP/1.1\r\n");
        sb.Append("Host: 127.0.0.1:").Append(_httpPort).Append("\r\n");
        sb.Append("Connection: close\r\n");
        sb.Append("X-Chrix-Token: ").Append(_token).Append("\r\n");
        sb.Append("Content-Type: application/json\r\n");
        sb.Append("Content-Length: ").Append(jsonBody.Length).Append("\r\n\r\n");
        byte[] head = Encoding.ASCII.GetBytes(sb.ToString());
        byte[] wireReq = new byte[head.Length + jsonBody.Length];
        head.CopyTo(wireReq, 0);
        jsonBody.CopyTo(wireReq, head.Length);

        PipeOutcome rr = CallPipe(new PipeOp("guest-http", _httpPort.ToString(), Convert.ToBase64String(wireReq), 15));
        if (rr.Exit != 0) throw new IOException($"guest-http {route} failed: errno={rr.Exit}");

        byte[] rawResp = Convert.FromBase64String(rr.Base64);
        int hdrEnd = rawResp.AsSpan().IndexOf("\r\n\r\n"u8);
        if (hdrEnd < 0) throw new IOException("Malformed guest HTTP response");
        string headText = Encoding.ASCII.GetString(rawResp.AsSpan(0, hdrEnd));
        int status = int.Parse(headText.Split('\r', '\n')[0].Split(' ')[1]);
        byte[] respBody = rawResp[(hdrEnd + 4)..];
        var doc = JsonDocument.Parse(respBody);
        if (status < 200 || status >= 300)
        {
            string err = doc.RootElement.TryGetProperty("error", out var ep) ? ep.GetString() ?? $"HTTP {status}" : $"HTTP {status}";
            doc.Dispose();
            throw new IOException($"Guest {route} rejected ({status}): {err}");
        }
        return doc;
    }

    private string PipeTransferString(PipeOutcome rr, string op)
    {
        if (rr.Exit != 0) throw new IOException($"{op} failed with exit {rr.Exit}");
        return rr.Base64;
    }

    private byte[] StreamReadLargeFile(string guestPath)
    {
        Interlocked.Increment(ref _streamReads);
        PipeOutcome hello = CallPipe(new PipeOp("file-read", guestPath, "", 30));
        byte[] helloBytes = Convert.FromBase64String(PipeTransferString(hello, "file-read"));
        if (helloBytes.Length != 24) throw new IOException("Invalid file-read handshake");
        string handle = Convert.ToHexStringLower(helloBytes.AsSpan(0, 16));
        long size = BinaryPrimitives.ReadInt64LittleEndian(helloBytes.AsSpan(16));
        byte[] output = new byte[size];
        try
        {
            long offset = 0;
            while (offset < size)
            {
                byte[] offBuf = new byte[8];
                BinaryPrimitives.WriteInt64LittleEndian(offBuf, offset);
                PipeOutcome chunk = CallPipe(new PipeOp("file-data", handle, Convert.ToBase64String(offBuf), 30));
                byte[] data = Convert.FromBase64String(PipeTransferString(chunk, "file-data"));
                if (data.Length == 0) throw new IOException("Unexpected EOF in streamed read");
                data.CopyTo(output, offset);
                offset += data.Length;
            }
            CallPipe(new PipeOp("file-seal", handle, "", 30));
            handle = "";
            return output;
        }
        finally
        {
            if (!string.IsNullOrEmpty(handle))
            {
                try { CallPipe(new PipeOp("file-abort", handle, "", 5)); } catch { }
            }
        }
    }

    private void StreamWriteLargeFile(string relPath, byte[] content)
    {
        Interlocked.Increment(ref _streamWrites);
        string clean = relPath.Replace('\\', '/').Trim('/');
        int slash = clean.LastIndexOf('/');
        string relParent = slash <= 0 ? "" : clean[..slash];
        if (!string.IsNullOrEmpty(relParent)) CreateDirectory(relParent);

        string tmpRel = (string.IsNullOrEmpty(relParent) ? "" : relParent + "/") + ".chrix-sync-" + Guid.NewGuid().ToString("N");
        string tmpGuest = ToGuestPath(tmpRel);
        byte[] sizeBuf = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(sizeBuf, content.Length);
        PipeOutcome hello = CallPipe(new PipeOp("file-write", tmpGuest, Convert.ToBase64String(sizeBuf), 30));
        byte[] helloBytes = Convert.FromBase64String(PipeTransferString(hello, "file-write"));
        if (helloBytes.Length != 24) throw new IOException("Invalid file-write handshake");
        string handle = Convert.ToHexStringLower(helloBytes.AsSpan(0, 16));
        try
        {
            long offset = 0;
            while (offset < content.Length)
            {
                int count = (int)Math.Min(StreamBlockBytes, content.Length - offset);
                byte[] frame = new byte[8 + count];
                BinaryPrimitives.WriteInt64LittleEndian(frame, offset);
                content.AsSpan((int)offset, count).CopyTo(frame.AsSpan(8));
                PipeOutcome wr = CallPipe(new PipeOp("file-data", handle, Convert.ToBase64String(frame), 30));
                if (wr.Exit != 0) throw new IOException($"file-data failed: {wr.Exit}");
                offset += count;
            }
            PipeOutcome seal = CallPipe(new PipeOp("file-seal", handle, "", 30));
            if (seal.Exit != 0) throw new IOException($"file-seal failed: {seal.Exit}");
            handle = "";
            using var _ = CallGuestHttp("/replace", new { tmp = tmpRel, dst = clean });
        }
        finally
        {
            if (!string.IsNullOrEmpty(handle))
            {
                try { CallPipe(new PipeOp("file-abort", handle, "", 5)); } catch { }
            }
        }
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

    public List<(string Name, bool IsDir, long Size, long MtimeFileTime)> ListDirectory(string relPath)
    {
        var result = new List<(string, bool, long, long)>();
        int offset = 0;
        while (offset >= 0)
        {
            using var doc = CallGuestHttp("/list", new { path = relPath, offset });
            foreach (var el in doc.RootElement.GetProperty("entries").EnumerateArray())
            {
                string name = el.GetProperty("n").GetString() ?? "";
                bool isDir = el.GetProperty("d").GetBoolean();
                long size = el.GetProperty("s").GetInt64();
                long mtimeUnix = el.GetProperty("m").GetInt64();
                long ft = DateTimeOffset.FromUnixTimeSeconds(mtimeUnix).ToFileTime();
                result.Add((name, isDir, size, ft));
            }
            offset = doc.RootElement.GetProperty("next").GetInt32();
        }
        return result;
    }

    public byte[] ReadFile(string relPath)
    {
        using var doc = CallGuestHttp("/read", new { path = relPath, offset = 0, length = InlineReadLimit });
        long size = doc.RootElement.GetProperty("size").GetInt64();
        bool eof = doc.RootElement.GetProperty("eof").GetBoolean();
        if (eof)
        {
            string b64 = doc.RootElement.GetProperty("b64").GetString() ?? "";
            return Convert.FromBase64String(b64);
        }
        return StreamReadLargeFile(ToGuestPath(relPath));
    }

    public void WriteFile(string relPath, byte[] content)
    {
        if (content.Length <= InlineWriteLimit)
        {
            using var _ = CallGuestHttp("/write", new { path = relPath, b64 = Convert.ToBase64String(content) });
            return;
        }
        StreamWriteLargeFile(relPath, content);
    }

    public void CreateDirectory(string relPath)
    {
        using var _ = CallGuestHttp("/mkdir", new { path = relPath });
    }

    public void DeletePath(string relPath)
    {
        using var _ = CallGuestHttp("/delete", new { path = relPath });
    }

    public void RenamePath(string oldRelPath, string newRelPath)
    {
        using var _ = CallGuestHttp("/rename", new { src = oldRelPath, dst = newRelPath });
    }

    public void Dispose()
    {
        try { CallGuestHttp("/shutdown", new { }).Dispose(); } catch { }
    }
}

internal static class Program
{
    private static readonly ConcurrentDictionary<string, long> SyncTimers = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> PathLocks = new(StringComparer.OrdinalIgnoreCase);
    private static long _syncWritesExecuted;
    private static long _duplicateSyncSkipped;

    public static int Main(string[] args)
    {
        string? envName = null, guestRoot = "/root/workspace", syncRoot = null, chrixHome = null, readyFile = null;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--chrix":
                case "--runtime":
                case "--assets":
                    ++i; // Accepted for CLI compatibility; persistent pipe+guest-http needs zero chrix.exe child spawns.
                    break;
                case "--env": envName = args[++i]; break;
                case "--guest-root": guestRoot = args[++i]; break;
                case "--sync-root": syncRoot = args[++i]; break;
                case "--chrix-home": chrixHome = args[++i]; break;
                case "--ready-file": readyFile = args[++i]; break;
                default:
                    Console.Error.WriteLine($"Unknown arg: {args[i]}");
                    return 2;
            }
        }
        if (string.IsNullOrEmpty(envName) || string.IsNullOrEmpty(syncRoot) || string.IsNullOrEmpty(chrixHome))
        {
            Console.Error.WriteLine("Usage: ChrixExplorerBridge --env NAME --chrix-home DIR --sync-root DIR [--guest-root /root/workspace] [--ready-file FILE]");
            return 2;
        }

        string bridgeDllPath = Path.Combine(AppContext.BaseDirectory, "cfbridge.dll");
        if (File.Exists(bridgeDllPath)) NativeLibrary.Load(bridgeDllPath);

        syncRoot = Path.GetFullPath(syncRoot);
        using var guest = new GuestClient(envName, guestRoot, chrixHome);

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
                nint pinned = Marshal.AllocHGlobal(Math.Max(1, all.Length));
                try
                {
                    if (all.Length > 0) Marshal.Copy(all, 0, pinned, all.Length);
                    int txHr = CfNative.chrix_cf_transfer_data(dataCtx, pinned, 0, all.Length);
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

        void SyncLocalToGuest(string fullPath, string source)
        {
            var gate = PathLocks.GetOrAdd(fullPath, _ => new SemaphoreSlim(1, 1));
            gate.Wait();
            try
            {
                SyncTimers.TryRemove(fullPath, out _);
                if (!File.Exists(fullPath) && !Directory.Exists(fullPath)) return;
                string relPath = Path.GetRelativePath(syncRoot, fullPath).Replace('\\', '/');
                if (string.IsNullOrEmpty(relPath) || relPath == "." || relPath.StartsWith("..")) return;

                if (Directory.Exists(fullPath))
                {
                    int stHr = CfNative.chrix_cf_get_sync_state(fullPath, out int isPh, out int inSync);
                    if (stHr == 0 && isPh == 1 && inSync == 1)
                    {
                        Interlocked.Increment(ref _duplicateSyncSkipped);
                        return;
                    }
                    guest.CreateDirectory(relPath);
                    CfNative.chrix_cf_mark_in_sync(fullPath, "chrix:" + relPath, DateTimeOffset.UtcNow.ToFileTime());
                    Console.WriteLine($"[sync:{source}] MKDIR -> guest '{relPath}'");
                    return;
                }

                int hrState = CfNative.chrix_cf_get_sync_state(fullPath, out int isPlaceholder, out int isInSync);
                if (hrState == 0 && isPlaceholder == 1 && isInSync == 1)
                {
                    Interlocked.Increment(ref _duplicateSyncSkipped);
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
                Interlocked.Increment(ref _syncWritesExecuted);
                Console.WriteLine($"[sync:{source}] WRITE -> guest '{relPath}' ({bytes.Length} bytes)");
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[sync:{source}] WRITE error '{fullPath}': {ex.Message}");
            }
            finally
            {
                gate.Release();
            }
        }

        void OnClose(string relPath, int flags)
        {
            string fullPath = Path.Combine(syncRoot, relPath.Replace('/', Path.DirectorySeparatorChar));
            SyncTimers.TryRemove(fullPath, out _);
            SyncLocalToGuest(fullPath, "close");
        }

        int OnDelete(string relPath, int flags)
        {
            string fullPath = Path.Combine(syncRoot, relPath.Replace('/', Path.DirectorySeparatorChar));
            var gate = PathLocks.GetOrAdd(fullPath, _ => new SemaphoreSlim(1, 1));
            gate.Wait();
            try
            {
                SyncTimers.TryRemove(fullPath, out _);
                guest.DeletePath(relPath);
                Console.WriteLine($"[sync] DELETE -> guest '{relPath}'");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[sync] DELETE veto '{relPath}': {ex.Message}");
                return -1;
            }
            finally
            {
                gate.Release();
            }
        }

        int OnRename(string oldRelPath, string newRelPath, int flags)
        {
            string oldFull = Path.Combine(syncRoot, oldRelPath.Replace('/', Path.DirectorySeparatorChar));
            var gate = PathLocks.GetOrAdd(oldFull, _ => new SemaphoreSlim(1, 1));
            gate.Wait();
            try
            {
                SyncTimers.TryRemove(oldFull, out _);
                guest.RenamePath(oldRelPath, newRelPath);
                Console.WriteLine($"[sync] RENAME -> guest '{oldRelPath}' -> '{newRelPath}'");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[sync] RENAME veto '{oldRelPath}' -> '{newRelPath}': {ex.Message}");
                return -1;
            }
            finally
            {
                gate.Release();
            }
        }

        CfNative.FetchDirDelegate dDir = OnFetchDir;
        CfNative.FetchDataDelegate dData = OnFetchData;
        CfNative.NotifyPathDelegate dClose = OnClose;
        CfNative.AckPathDelegate dDel = OnDelete;
        CfNative.AckRenameDelegate dRen = OnRename;

        hr = CfNative.chrix_cf_connect(syncRoot, dDir, dData, dClose, dDel, dRen, out nint connHandle);
        if (hr < 0)
        {
            Console.Error.WriteLine($"chrix_cf_connect failed: 0x{hr:X8}");
            CfNative.chrix_cf_unregister(syncRoot);
            return 1;
        }

        using var stop = new ManualResetEventSlim(false);
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Set(); };

        using var watcher = new FileSystemWatcher(syncRoot)
        {
            IncludeSubdirectories = true,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size,
            EnableRaisingEvents = true
        };
        void ScheduleFallbackSync(string path)
        {
            if (File.Exists(path) && CfNative.chrix_cf_get_sync_state(path, out int isPh, out int inSync) == 0 && isPh == 1 && inSync == 1)
            {
                return;
            }
            SyncTimers[path] = Environment.TickCount64 + 80;
        }
        watcher.Created += (_, e) => ScheduleFallbackSync(e.FullPath);
        watcher.Changed += (_, e) => ScheduleFallbackSync(e.FullPath);

        var pumpThread = new Thread(() =>
        {
            while (!stop.IsSet)
            {
                long now = Environment.TickCount64;
                foreach (var kv in SyncTimers.ToArray())
                {
                    if (now >= kv.Value && SyncTimers.TryRemove(kv.Key, out _))
                    {
                        SyncLocalToGuest(kv.Key, "fsw");
                    }
                }
                Thread.Sleep(50);
            }
        }) { IsBackground = true };
        pumpThread.Start();

        Console.WriteLine($"READY syncRoot={syncRoot} guestRoot={guestRoot} mode=persistent-pipe+guest-http");
        Console.Out.Flush();
        if (!string.IsNullOrEmpty(readyFile))
        {
            File.WriteAllText(readyFile, syncRoot);
        }

        _ = Task.Run(() =>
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
        Console.WriteLine($"STATS processSpawns={guest.ChildProcessSpawns} httpCalls={guest.HttpCalls} streamReads={guest.StreamReads} streamWrites={guest.StreamWrites} writeOps={Volatile.Read(ref _syncWritesExecuted)} dupSkipped={Volatile.Read(ref _duplicateSyncSkipped)}");
        Console.WriteLine("STOPPED");
        return 0;
    }
}
