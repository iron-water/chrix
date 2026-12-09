// SPDX-License-Identifier: GPL-2.0-or-later
// Broker-only fixed-size chunked HTTP Range image store backed by an NTFS/ReFS sparse file
// and per-chunk SHA-256 verification. The AppContainer worker stays zero-network and accesses
// sectors strictly through the existing RemoteBlock pipe RPC.
using System.Net;
using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Chrix.Devices;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

internal sealed record RangeManifest(
    int Version,
    string Name,
    string Architecture,
    string Format,
    long Bytes,
    int ChunkSize,
    string Sha256,
    string[] Chunks,
    string? SourceUrl = null);

internal static class RangeImageStore
{
    const long MaxImageBytes = 4L << 30;
    const int MinChunkSize = 64 * 1024, MaxChunkSize = 4 * 1024 * 1024;
    const uint FsctlSetSparse = 0x000900C4;

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, nint inBuf, int inSize, nint outBuf, int outSize, out int got, nint overlapped);

    static string CacheRoot => Path.Combine(Workspace.Home, ".range-cache-v1");
    static string EntryDir(string sha256) => Path.Combine(CacheRoot, sha256.ToLowerInvariant());
    static readonly Regex Hex64 = new("^[0-9a-f]{64}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    static readonly Regex SafeTag = new("^[a-z][a-z0-9._-]{0,39}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    static void NotLink(string path)
    {
        if (File.Exists(path) || Directory.Exists(path))
            if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
                throw new IOException("linked range cache path refused: " + path);
    }

    internal static void ValidateManifest(RangeManifest m, string? urlOverride = null)
    {
        if (m.Version != 1) throw new InvalidDataException("unsupported range manifest version");
        if (!SafeTag.IsMatch(m.Name)) throw new InvalidDataException("invalid range image name");
        if (m.Architecture is not ("arm64" or "amd64")) throw new InvalidDataException("unsupported architecture");
        if (m.Format is not ("erofs" or "squashfs")) throw new InvalidDataException("unsupported image format");
        if (m.Bytes is <= 0 or > MaxImageBytes || m.Bytes % 512 != 0) throw new InvalidDataException("invalid image byte length");
        if (m.ChunkSize is < MinChunkSize or > MaxChunkSize || (m.ChunkSize & (m.ChunkSize - 1)) != 0)
            throw new InvalidDataException("chunkSize must be a power of two in 64 KiB..4 MiB");
        if (!Hex64.IsMatch(m.Sha256)) throw new InvalidDataException("invalid full-image SHA-256");
        long expectedChunks = (m.Bytes + m.ChunkSize - 1) / m.ChunkSize;
        if (m.Chunks == null || m.Chunks.Length != expectedChunks) throw new InvalidDataException("chunk digest count mismatch");
        for (int i = 0; i < m.Chunks.Length; i++)
            if (!Hex64.IsMatch(m.Chunks[i])) throw new InvalidDataException($"invalid chunk SHA-256 at index {i}");
        string? url = urlOverride ?? m.SourceUrl;
        if (url != null) ValidateUrl(url);
    }

    internal static Uri ValidateUrl(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != "https" && uri.Scheme != "http"))
            throw new ArgumentException("range image URL must be absolute http:// or https://");
        if (!string.IsNullOrEmpty(uri.UserInfo))
            throw new ArgumentException("embedded URL credentials are not permitted");
        return uri;
    }

    internal static RangeManifest BuildIndex(string imagePath, string name, string arch, string format, int chunkSize, string? outPath = null)
    {
        if (chunkSize is < MinChunkSize or > MaxChunkSize || (chunkSize & (chunkSize - 1)) != 0)
            throw new ArgumentException("chunk-size must be a power of two in 64 KiB..4 MiB");
        using var fs = new FileStream(Path.GetFullPath(imagePath), FileMode.Open, FileAccess.Read, FileShare.Read);
        if (fs.Length is <= 0 or > MaxImageBytes || fs.Length % 512 != 0)
            throw new InvalidDataException("image size must be a positive multiple of 512 bytes");
        using var fullHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        int count = checked((int)((fs.Length + chunkSize - 1) / chunkSize));
        string[] chunks = new string[count];
        byte[] buf = new byte[chunkSize];
        for (int i = 0; i < count; i++)
        {
            int want = (int)Math.Min(chunkSize, fs.Length - (long)i * chunkSize);
            fs.ReadExactly(buf.AsSpan(0, want));
            fullHash.AppendData(buf, 0, want);
            chunks[i] = Convert.ToHexStringLower(SHA256.HashData(buf.AsSpan(0, want)));
        }
        var manifest = new RangeManifest(1, name, arch, format, fs.Length, chunkSize, Convert.ToHexStringLower(fullHash.GetHashAndReset()), chunks);
        ValidateManifest(manifest);
        if (outPath != null)
        {
            string full = Path.GetFullPath(outPath);
            string tmp = full + "." + Guid.NewGuid().ToString("N") + ".part";
            try
            {
                File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(manifest, Workspace.Json));
                File.Move(tmp, full, true);
            }
            finally { if (File.Exists(tmp)) File.Delete(tmp); }
        }
        return manifest;
    }

    internal static object Register(string manifestPath, string url)
    {
        var uri = ValidateUrl(url);
        byte[] raw = File.ReadAllBytes(Path.GetFullPath(manifestPath));
        if (raw.Length is <= 0 or > 16 * 1024 * 1024) throw new InvalidDataException("range manifest size limit");
        var m = JsonSerializer.Deserialize<RangeManifest>(raw) ?? throw new InvalidDataException("empty range manifest");
        var pinned = m with { SourceUrl = uri.AbsoluteUri };
        ValidateManifest(pinned);
        Directory.CreateDirectory(Workspace.Home); NotLink(Workspace.Home);
        Directory.CreateDirectory(CacheRoot); NotLink(CacheRoot);
        string dir = EntryDir(pinned.Sha256);
        Directory.CreateDirectory(dir); NotLink(dir);
        string metaPath = Path.Combine(dir, "manifest.json");
        string sparsePath = Path.Combine(dir, "image.sparse");
        string bmpPath = Path.Combine(dir, "chunks.bitmap");
        NotLink(metaPath); NotLink(sparsePath); NotLink(bmpPath);

        if (!File.Exists(sparsePath))
        {
            using var sparse = new FileStream(sparsePath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
            if (OperatingSystem.IsWindows())
                DeviceIoControl(sparse.SafeFileHandle, FsctlSetSparse, 0, 0, 0, 0, out _, 0);
            sparse.SetLength(pinned.Bytes);
            sparse.Flush(true);
        }
        if (!File.Exists(bmpPath))
        {
            int bmpLen = (pinned.Chunks.Length + 7) / 8;
            File.WriteAllBytes(bmpPath, new byte[bmpLen]);
        }
        string tmp = metaPath + "." + Guid.NewGuid().ToString("N") + ".part";
        try
        {
            File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(pinned, Workspace.Json));
            File.Move(tmp, metaPath, true);
        }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }
        return new
        {
            name = pinned.Name,
            architecture = pinned.Architecture,
            format = pinned.Format,
            sha256 = pinned.Sha256,
            bytes = pinned.Bytes,
            chunkSize = pinned.ChunkSize,
            chunks = pinned.Chunks.Length,
            url = pinned.SourceUrl,
            sparse = IsSparse(sparsePath),
        };
    }

    internal static bool TryLoad(string sha256, out RangeManifest? manifest, out string dir)
    {
        manifest = null; dir = "";
        if (!Hex64.IsMatch(sha256)) return false;
        if (!Directory.Exists(CacheRoot)) return false;
        NotLink(CacheRoot);
        string d = EntryDir(sha256);
        string mp = Path.Combine(d, "manifest.json");
        if (!File.Exists(mp)) return false;
        NotLink(d); NotLink(mp);
        var m = JsonSerializer.Deserialize<RangeManifest>(File.ReadAllBytes(mp));
        if (m == null || !m.Sha256.Equals(sha256, StringComparison.OrdinalIgnoreCase)) return false;
        ValidateManifest(m);
        manifest = m; dir = d;
        return true;
    }

    internal static RangeManifest? FindByName(string name, string arch)
    {
        if (!Directory.Exists(CacheRoot)) return null;
        NotLink(CacheRoot);
        foreach (var d in Directory.EnumerateDirectories(CacheRoot))
        {
            string mp = Path.Combine(d, "manifest.json");
            if (!File.Exists(mp)) continue;
            try
            {
                var m = JsonSerializer.Deserialize<RangeManifest>(File.ReadAllBytes(mp));
                if (m != null && m.Name == name && m.Architecture == arch) { ValidateManifest(m); return m; }
            }
            catch { }
        }
        return null;
    }

    internal static bool IsSparse(string path) =>
        File.Exists(path) && File.GetAttributes(path).HasFlag(FileAttributes.SparseFile);

    internal static object Status(string? sha256 = null)
    {
        List<object> items = [];
        if (Directory.Exists(CacheRoot))
        {
            NotLink(CacheRoot);
            foreach (var d in Directory.EnumerateDirectories(CacheRoot))
            {
                string mp = Path.Combine(d, "manifest.json");
                if (!File.Exists(mp)) continue;
                try
                {
                    var m = JsonSerializer.Deserialize<RangeManifest>(File.ReadAllBytes(mp));
                    if (m == null) continue;
                    if (sha256 != null && !m.Sha256.Equals(sha256, StringComparison.OrdinalIgnoreCase)) continue;
                    string bmpPath = Path.Combine(d, "chunks.bitmap");
                    string sparsePath = Path.Combine(d, "image.sparse");
                    byte[] bmp = File.Exists(bmpPath) ? File.ReadAllBytes(bmpPath) : [];
                    int cached = 0;
                    for (int i = 0; i < m.Chunks.Length && i / 8 < bmp.Length; i++)
                        if ((bmp[i / 8] & (1 << (i & 7))) != 0) cached++;
                    items.Add(new
                    {
                        m.Name, m.Architecture, m.Format, m.Sha256, m.Bytes, m.ChunkSize,
                        totalChunks = m.Chunks.Length, cachedChunks = cached,
                        complete = cached == m.Chunks.Length,
                        sparse = IsSparse(sparsePath), url = m.SourceUrl
                    });
                }
                catch { }
            }
        }
        return new { cacheRoot = CacheRoot, images = items };
    }

    internal static RangeBlock OpenBlock(string sha256)
    {
        if (!TryLoad(sha256, out var m, out var dir) || m == null)
            throw new IOException("range image manifest not registered: " + sha256);
        return new RangeBlock(m, dir);
    }

    internal static RangeBlock OpenBlockFromManifest(string manifestPath, string url, string cacheDir)
    {
        var uri = ValidateUrl(url);
        var m = JsonSerializer.Deserialize<RangeManifest>(File.ReadAllBytes(Path.GetFullPath(manifestPath)))
            ?? throw new InvalidDataException("empty range manifest");
        var pinned = m with { SourceUrl = uri.AbsoluteUri };
        ValidateManifest(pinned);
        Directory.CreateDirectory(cacheDir); NotLink(cacheDir);
        string sparsePath = Path.Combine(cacheDir, "image.sparse");
        string bmpPath = Path.Combine(cacheDir, "chunks.bitmap");
        if (!File.Exists(sparsePath))
        {
            using var sparse = new FileStream(sparsePath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
            if (OperatingSystem.IsWindows())
                DeviceIoControl(sparse.SafeFileHandle, FsctlSetSparse, 0, 0, 0, 0, out _, 0);
            sparse.SetLength(pinned.Bytes);
            sparse.Flush(true);
        }
        if (!File.Exists(bmpPath))
            File.WriteAllBytes(bmpPath, new byte[(pinned.Chunks.Length + 7) / 8]);
        return new RangeBlock(pinned, cacheDir);
    }
}

internal sealed class RangeBlock : IBlock
{
    readonly RangeManifest manifest;
    readonly FileStream sparse;
    readonly FileStream bitmapFile;
    readonly byte[] bitmap;
    readonly HttpClient http;
    readonly Uri sourceUri;
    readonly object gate = new();

    internal long FetchedChunks { get; private set; }
    internal long CacheHitChunks { get; private set; }
    internal long FetchedBytes { get; private set; }
    internal bool IsSparseFile => RangeImageStore.IsSparse(sparse.Name);

    internal RangeBlock(RangeManifest manifest, string cacheDir)
    {
        RangeImageStore.ValidateManifest(manifest);
        this.manifest = manifest;
        sourceUri = RangeImageStore.ValidateUrl(manifest.SourceUrl ?? throw new InvalidDataException("range manifest has no pinned URL"));
        string sparsePath = Path.Combine(cacheDir, "image.sparse");
        string bmpPath = Path.Combine(cacheDir, "chunks.bitmap");
        if (File.GetAttributes(sparsePath).HasFlag(FileAttributes.ReparsePoint) ||
            File.GetAttributes(bmpPath).HasFlag(FileAttributes.ReparsePoint))
            throw new IOException("linked range cache file refused");
        sparse = new FileStream(sparsePath, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
        if (sparse.Length != manifest.Bytes)
        {
            sparse.Dispose();
            throw new InvalidDataException("sparse cache length mismatch");
        }
        int expectedBmp = (manifest.Chunks.Length + 7) / 8;
        bitmapFile = new FileStream(bmpPath, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
        if (bitmapFile.Length != expectedBmp)
        {
            bitmapFile.Dispose(); sparse.Dispose();
            throw new InvalidDataException("chunk bitmap length mismatch");
        }
        bitmap = new byte[expectedBmp];
        bitmapFile.ReadExactly(bitmap);
        // Strictly no automatic redirects (prevents origin/scheme downgrade); no proxy bypass surprises.
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectTimeout = TimeSpan.FromSeconds(15),
        };
        http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
    }

    public long Length => manifest.Bytes;
    public bool ReadOnly => true;

    bool HasChunk(int idx) => (bitmap[idx >> 3] & (1 << (idx & 7))) != 0;

    void MarkChunk(int idx)
    {
        bitmap[idx >> 3] |= (byte)(1 << (idx & 7));
        bitmapFile.Position = idx >> 3;
        bitmapFile.WriteByte(bitmap[idx >> 3]);
        bitmapFile.Flush(true);
    }

    void FetchAndVerifyChunk(int idx)
    {
        long start = (long)idx * manifest.ChunkSize;
        int want = (int)Math.Min(manifest.ChunkSize, manifest.Bytes - start);
        long end = start + want - 1;

        using var req = new HttpRequestMessage(HttpMethod.Get, sourceUri);
        req.Headers.Range = new RangeHeaderValue(start, end);
        using var rsp = http.Send(req, HttpCompletionOption.ResponseHeadersRead);

        if (rsp.StatusCode == HttpStatusCode.PartialContent)
        {
            var cr = rsp.Content.Headers.ContentRange;
            if (cr == null || cr.Unit != "bytes" || cr.From != start || cr.To != end || (cr.Length.HasValue && cr.Length.Value != manifest.Bytes))
                throw new InvalidDataException($"HTTP Content-Range mismatch for chunk {idx}");
        }
        else if (rsp.StatusCode == HttpStatusCode.OK && start == 0 && want == manifest.Bytes)
        {
            // Allowed only if the entire image fits in a single chunk and exact length matches.
        }
        else
        {
            throw new IOException($"HTTP Range fetch refused for chunk {idx}: status {(int)rsp.StatusCode}");
        }

        if (rsp.Content.Headers.ContentLength is long cl && cl != want)
            throw new InvalidDataException($"HTTP Content-Length mismatch for chunk {idx}: expected {want}, got {cl}");

        byte[] chunk = new byte[want];
        using (var s = rsp.Content.ReadAsStream())
        {
            int got = 0;
            while (got < want)
            {
                int n = s.Read(chunk, got, want - got);
                if (n <= 0) throw new InvalidDataException($"truncated HTTP Range chunk {idx}: expected {want}, got {got}");
                got += n;
            }
            if (s.ReadByte() != -1)
                throw new InvalidDataException($"oversized HTTP Range chunk {idx}");
        }

        string actualHash = Convert.ToHexStringLower(SHA256.HashData(chunk));
        if (!actualHash.Equals(manifest.Chunks[idx], StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException($"SHA-256 mismatch for chunk {idx}: expected {manifest.Chunks[idx]}, got {actualHash}");

        sparse.Position = start;
        sparse.Write(chunk, 0, want);
        sparse.Flush(true);
        MarkChunk(idx);
        FetchedChunks++;
        FetchedBytes += want;
    }

    public void Read(long at, Span<byte> b)
    {
        if (at < 0 || b.Length < 0 || at > Length || b.Length > Length - at)
            throw new IOException("range block read out of bounds");
        if (b.Length == 0) return;
        lock (gate)
        {
            int offset = 0;
            while (offset < b.Length)
            {
                long pos = at + offset;
                int idx = (int)(pos / manifest.ChunkSize);
                int inChunk = (int)(pos % manifest.ChunkSize);
                int take = (int)Math.Min(b.Length - offset, manifest.ChunkSize - inChunk);
                if (!HasChunk(idx)) FetchAndVerifyChunk(idx);
                else CacheHitChunks++;
                sparse.Position = pos;
                sparse.ReadExactly(b.Slice(offset, take));
                offset += take;
            }
        }
    }

    public void Write(long at, ReadOnlySpan<byte> b) => throw new UnauthorizedAccessException("range image block is read-only");
    public void Flush() { }

    public void Dispose()
    {
        http.Dispose();
        bitmapFile.Dispose();
        sparse.Dispose();
    }
}
