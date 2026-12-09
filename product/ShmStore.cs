// SPDX-License-Identifier: GPL-2.0-or-later
// Broker-mediated controlled shared memory store (kwshm equivalent) for guest <-> host exchange.
// Bounded region count (16), per-region size (4 MiB), total size (16 MiB), explicit read-only /
// read-write permissions, atomic generation counters, and live revocation with memory zeroing.
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Chrix.Product;

internal sealed class ShmStore : IDisposable
{
    internal const int MaxRegions = 16;
    internal const int MaxRegionBytes = 4 * 1024 * 1024;
    internal const int MaxTotalBytes = 16 * 1024 * 1024;
    internal const int MaxTransferBytes = 64 * 1024;
    static readonly Regex NameRx = new("^[A-Za-z0-9._-]{1,64}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    sealed class Region
    {
        internal required string Name;
        internal required byte[] Buffer;
        internal bool GuestWritable;
        internal long Generation = 1;
    }

    internal sealed record ShmRequest(string Op, string? Name = null, int Size = 0, int Offset = 0, int Length = 0, bool Writable = true, string? DataBase64 = null);

    readonly object gate = new();
    readonly Dictionary<string, Region> regions = new(StringComparer.Ordinal);
    long totalBytes;
    bool revoked;

    internal bool Enabled => !revoked;
    internal long GuestOps { get; private set; }
    internal long DeniedOps { get; private set; }

    internal void Revoke()
    {
        lock (gate)
        {
            revoked = true;
            foreach (var r in regions.Values) Array.Clear(r.Buffer);
            regions.Clear();
            totalBytes = 0;
        }
    }

    static byte[] Ok(object payload) => JsonSerializer.SerializeToUtf8Bytes(payload);
    static byte[] Err(int errno, string error) => JsonSerializer.SerializeToUtf8Bytes(new { ok = false, errno, error });

    internal byte[] Handle(byte[] jsonBytes, bool fromGuest)
    {
        ShmRequest? req;
        try { req = JsonSerializer.Deserialize<ShmRequest>(jsonBytes); }
        catch (JsonException) { if (fromGuest) DeniedOps++; return Err(22, "malformed shm JSON"); }
        if (req == null || string.IsNullOrEmpty(req.Op)) { if (fromGuest) DeniedOps++; return Err(22, "missing shm op"); }
        lock (gate)
        {
            if (revoked) { if (fromGuest) DeniedOps++; return Err(13, "shm grant revoked"); }
            if (fromGuest) GuestOps++;
            switch (req.Op)
            {
                case "list":
                    return Ok(new
                    {
                        ok = true,
                        totalBytes,
                        maxTotalBytes = MaxTotalBytes,
                        regions = regions.Values.Select(r => new { name = r.Name, size = r.Buffer.Length, writable = r.GuestWritable, generation = r.Generation }).OrderBy(x => x.name).ToArray()
                    });
                case "create":
                {
                    if (req.Name == null || !NameRx.IsMatch(req.Name)) { if (fromGuest) DeniedOps++; return Err(22, "invalid region name"); }
                    if (req.Size is <= 0 or > MaxRegionBytes) { if (fromGuest) DeniedOps++; return Err(22, "region size must be 1..4 MiB"); }
                    if (regions.ContainsKey(req.Name)) { if (fromGuest) DeniedOps++; return Err(17, "region already exists"); }
                    if (regions.Count >= MaxRegions || totalBytes + req.Size > MaxTotalBytes) { if (fromGuest) DeniedOps++; return Err(28, "shm quota exceeded"); }
                    var reg = new Region { Name = req.Name, Buffer = new byte[req.Size], GuestWritable = fromGuest ? true : req.Writable, Generation = 1 };
                    regions[req.Name] = reg;
                    totalBytes += req.Size;
                    return Ok(new { ok = true, name = reg.Name, size = reg.Buffer.Length, writable = reg.GuestWritable, generation = reg.Generation });
                }
                case "stat":
                {
                    if (req.Name == null || !regions.TryGetValue(req.Name, out var reg)) { if (fromGuest) DeniedOps++; return Err(2, "region not found"); }
                    return Ok(new { ok = true, name = reg.Name, size = reg.Buffer.Length, writable = reg.GuestWritable, generation = reg.Generation });
                }
                case "read":
                {
                    if (req.Name == null || !regions.TryGetValue(req.Name, out var reg)) { if (fromGuest) DeniedOps++; return Err(2, "region not found"); }
                    if (req.Offset < 0 || req.Length < 0 || req.Length > MaxTransferBytes || req.Offset > reg.Buffer.Length || req.Length > reg.Buffer.Length - req.Offset)
                    {
                        if (fromGuest) DeniedOps++; return Err(22, "read range out of bounds");
                    }
                    return Ok(new { ok = true, name = reg.Name, offset = req.Offset, length = req.Length, generation = reg.Generation, dataBase64 = Convert.ToBase64String(reg.Buffer, req.Offset, req.Length) });
                }
                case "write":
                {
                    if (req.Name == null || !regions.TryGetValue(req.Name, out var reg)) { if (fromGuest) DeniedOps++; return Err(2, "region not found"); }
                    if (fromGuest && !reg.GuestWritable) { DeniedOps++; return Err(13, "region is read-only for guest"); }
                    byte[] data;
                    try { data = string.IsNullOrEmpty(req.DataBase64) ? [] : Convert.FromBase64String(req.DataBase64); }
                    catch (FormatException) { if (fromGuest) DeniedOps++; return Err(22, "invalid base64 payload"); }
                    if (data.Length > MaxTransferBytes || req.Offset < 0 || req.Offset > reg.Buffer.Length || data.Length > reg.Buffer.Length - req.Offset)
                    {
                        if (fromGuest) DeniedOps++; return Err(22, "write range out of bounds");
                    }
                    Buffer.BlockCopy(data, 0, reg.Buffer, req.Offset, data.Length);
                    reg.Generation++;
                    return Ok(new { ok = true, name = reg.Name, written = data.Length, generation = reg.Generation });
                }
                case "close":
                case "unlink":
                {
                    if (req.Name == null || !regions.TryGetValue(req.Name, out var reg)) { if (fromGuest) DeniedOps++; return Err(2, "region not found"); }
                    if (fromGuest && !reg.GuestWritable) { DeniedOps++; return Err(13, "guest cannot unlink host read-only region"); }
                    Array.Clear(reg.Buffer);
                    regions.Remove(req.Name);
                    totalBytes -= reg.Buffer.Length;
                    return Ok(new { ok = true, name = req.Name, closed = true });
                }
                default:
                    if (fromGuest) DeniedOps++;
                    return Err(22, "unknown shm op: " + req.Op);
            }
        }
    }

    public void Dispose() => Revoke();
}
