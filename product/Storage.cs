// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Chrix.Product;

internal sealed record StorageRecord(int Version, string Environment, long TargetBytes, string RequestedUtc, bool Pending);

/*
 * Tool-disk capacity: the default ext4 upper disk is intentionally small (256 MiB amd64 / 128 MiB
 * arm64), and one `vscode-server` unpack (677 MB measured) cannot fit in it. `chrix storage grow`
 * extends the *backing file* sparsely while the environment is stopped and leaves a one-shot marker;
 * the next `chrix start` runs `resize2fs` inside the guest once the control channel answers. Nothing
 * is ever shrunk, re-created or re-formatted, and the marker is cleared only after resize2fs succeeds.
 */
internal static class Storage
{
    const long MinBytes = 64L << 20;
    const long MaxBytes = 4L << 30;
    const int RecordVersion = 1;
    const uint FsctlSetSparse = 0x000900C4;

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle handle, uint code, nint input, int inSize, nint output, int outSize, out int returned, nint overlapped);

    static string Dir(string name) => Path.Combine(Workspace.Home, Workspace.Name(name));
    static string RecordPath(string name) => Path.Combine(Dir(name), "storage.json");

    internal static long ParseSize(string text)
    {
        string value = text.Trim().ToUpperInvariant();
        long multiplier = value.EndsWith("GIB", StringComparison.Ordinal) ? 1L << 30
            : value.EndsWith("MIB", StringComparison.Ordinal) ? 1L << 20
            : value.EndsWith('G') ? 1L << 30
            : value.EndsWith('M') ? 1L << 20
            : 1;
        string digits = value.TrimEnd('I', 'B', 'G', 'M');
        if (!long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out long amount)) throw new ArgumentException("size must look like 512M, 2G or a byte count");
        long bytes = amount * multiplier;
        if (bytes is < MinBytes or > MaxBytes) throw new ArgumentException("tool disk must be 64 MiB .. 4 GiB");
        return (bytes + (1L << 20) - 1) & ~((1L << 20) - 1);
    }

    internal static bool TryLease(string name)
    {
        try { using var lease = Workspace.AcquireLease(name); return true; }
        catch (IOException) { return false; }
    }

    internal static object Status(string name)
    {
        var x = Workspace.Get(name);
        long disk = new FileInfo(Path.Combine(Dir(name), "overlay.ext4")).Length;
        var record = Read(name);
        long? guestBytes = null;
        try
        {
            var stream = new GuestStream(Workspace.Pipe(x));
            var df = stream.Run("/bin/df", ["-k", "/"]);
            if (df.Exit == 0)
            {
                string[] lines = System.Text.Encoding.UTF8.GetString(df.Stdout).Split('\n', StringSplitOptions.RemoveEmptyEntries);
                if (lines.Length > 1)
                {
                    string[] fields = lines[^1].Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (fields.Length >= 2 && long.TryParse(fields[1], NumberStyles.None, CultureInfo.InvariantCulture, out long kib)) guestBytes = kib * 1024;
                }
            }
        }
        catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException) { }
        return new
        {
            environment = name,
            diskBytes = disk,
            diskMiB = disk >> 20,
            stopped = TryLease(name),
            pendingResize = record?.Pending == true,
            targetBytes = record?.TargetBytes,
            guestFilesystemBytes = guestBytes,
        };
    }

    // Extends the sparse backing file only. The ext4 superblock keeps its old size until the guest
    // runs e2fsck + resize2fs, so an interrupted grow is inert rather than a corrupt disk.
    internal static object Grow(string name, string size, bool finish)
    {
        long? target = size.Length == 0 ? PendingTarget(name) : ParseSize(size);
        if (target == null) throw new ArgumentException("--size SIZE is required when no resize is pending");
        if (!TryLease(name)) throw new IOException("stop the environment first (`chrix stop " + name + "`): the disk is in use");
        var x = Workspace.Get(name);
        string disk = Path.Combine(Dir(name), "overlay.ext4");
        long before = new FileInfo(disk).Length;
        if (size.Length != 0)
        {
            if (target.Value <= before) throw new ArgumentException($"target {target.Value} bytes is not larger than the current {before} bytes");
            SetLength(disk, target.Value);
            Write(name, new StorageRecord(RecordVersion, name, target.Value, DateTime.UtcNow.ToString("O"), true));
        }
        object? finishResult = finish ? FinishPending(name, x, target.Value) : null;
        return new
        {
            environment = name,
            architecture = x.Architecture,
            diskBytesBefore = before,
            diskBytes = new FileInfo(disk).Length,
            pendingResize = PendingTarget(name) != null,
            finished = finishResult,
            next = finish ? null : "chrix start " + name + " --safe  # or: chrix storage grow " + name + " --finish",
        };
    }

    internal static void MarkPending(string name, long target) => Write(name, new StorageRecord(RecordVersion, name, target, DateTime.UtcNow.ToString("O"), true));

    internal static long? PendingTarget(string name) => Read(name) is { Pending: true } record ? record.TargetBytes : null;

    static StorageRecord? Read(string name)
    {
        string path = RecordPath(name);
        if (!File.Exists(path)) return null;
        try
        {
            var record = System.Text.Json.JsonSerializer.Deserialize<StorageRecord>(File.ReadAllBytes(path));
            return record is { Version: RecordVersion, Environment: var env } && env == Workspace.Name(name) ? record : null;
        }
        catch (Exception e) when (e is IOException or System.Text.Json.JsonException) { return null; }
    }

    static void Write(string name, StorageRecord record)
    {
        string path = RecordPath(name);
        string temp = path + "." + Guid.NewGuid().ToString("N") + ".part";
        byte[] bytes = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(record, Workspace.Json);
        using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { file.Write(bytes); file.Flush(true); }
        File.Move(temp, path, true);
    }

    internal static void SetLength(string path, long bytes)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        if (bytes <= file.Length) throw new InvalidDataException("refusing to shrink a tool disk");
        // Mark the file sparse first: growing a sparse NTFS/ReFS file allocates metadata only.
        _ = DeviceIoControl(file.SafeFileHandle, FsctlSetSparse, 0, 0, 0, 0, out _, 0);
        long original = Math.Min(file.Length, 1L << 20);
        file.SetLength(bytes);
        file.Flush(true);
        // The ext4 superblock and the first MiB must stay readable after the call.
        if (file.Length != bytes || original == 0) throw new IOException("tool disk did not reach the requested length");
    }

    // A pending grow is *not* attempted from a normal boot: the ext4 upper is mounted and reachable
    // under no path there, so resize2fs can only fail. Announce the exact command instead of
    // printing a failure on every start.
    internal static void ScheduleResize(Instance instance, CancellationToken cancel)
    {
        long? target = PendingTarget(instance.Name);
        if (target == null) return;
        Console.Error.WriteLine($"[storage] {target.Value >> 20} MiB pending; run `chrix storage grow {instance.Name} --finish` while stopped to grow the guest filesystem");
    }

    // The guest init mounts the ext4 upper as the second virtio-blk device and then moves it
    // (so it never appears under a fixed mount point in /proc/mounts). Identify it by the ext4
    // superblock magic at offset 1080 instead of guessing, and never touch the read-only lower.
    static string? LocateExt4Upper(GuestStream stream)
    {
        foreach (string candidate in new[] { "/dev/vdb", "/dev/vda" })
        {
            var probe = stream.Run("/bin/sh", ["-c", "test -b \"$1\" || exit 9; od -An -tx1 -j1080 -N2 \"$1\"", "sh", candidate]);
            if (probe.Exit != 0) continue;
            string magic = System.Text.Encoding.ASCII.GetString(probe.Stdout).Replace(" ", "").Trim();
            if (magic.Equals("53ef", StringComparison.OrdinalIgnoreCase)) return candidate;
        }
        return null;
    }

    /*
     * Growing ext4 needs the filesystem quiescent. The normal guest init mounts the ext4 upper and
     * then moves it away, so it is reachable under no path at all and `resize2fs` sees either
     * EBUSY (device held by the mount) or "mounted on /mnt/old-upper" (read-only bind). The only
     * in-tree quiescent point is the W2.2 SAFE MODE boot: it mounts the real upper at /mnt/persist
     * plus a read-only bind at /mnt/old-upper, and nothing executes from it. Detach both lazily,
     * fsck, grow, verify by reading the superblock back, power off. A run that cannot finish leaves
     * the marker pending (never a partially grown filesystem claimed as success).
     */
    internal static object FinishPending(string name, Instance instance, long target)
    {
        var exe = Environment.ProcessPath ?? throw new IOException("missing executable path");
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            WorkingDirectory = AppContext.BaseDirectory,
        };
        foreach (string argument in new[] { "start", name, "jit", "--safe" }) psi.ArgumentList.Add(argument);
        psi.Environment["CHRIX_HOME"] = Workspace.Home;
        using var child = Process.Start(psi) ?? throw new IOException("failed to start the maintenance guest");
        child.StandardInput.Close();
        var drain = Task.Run(() => { try { child.StandardOutput.ReadToEnd(); } catch (IOException) { } });
        try
        {
            var stream = new GuestStream(Workspace.Pipe(instance));
            long deadline = Environment.TickCount64 + 180_000;
            bool ready = false;
            while (Environment.TickCount64 < deadline)
            {
                if (child.HasExited) throw new IOException($"maintenance guest exited ({child.ExitCode})");
                try { if (stream.Run("/bin/echo", ["ready"], 10).Exit == 0) { ready = true; break; } }
                catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException) { }
                Thread.Sleep(500);
            }
            if (!ready) throw new TimeoutException("maintenance guest did not answer");
            string? device = LocateExt4Upper(stream);
            if (device == null) throw new IOException("no ext4 upper detected in the maintenance guest");
            var detach = stream.Run("/bin/sh", ["-c", "umount -l /mnt/old-upper 2>/dev/null; umount -l /mnt/persist 2>/dev/null; sleep 2; exit 0"], 60);
            if (detach.Exit != 0) throw new IOException($"could not quiesce the upper ({detach.Exit})");
            var fsck = stream.Run("/sbin/e2fsck", ["-f", "-y", device], 120);
            if (fsck.Exit is > 3) throw new IOException($"guest e2fsck failed ({fsck.Exit}): {System.Text.Encoding.UTF8.GetString(fsck.Stdout).Trim()}");
            var resize = stream.Run("/sbin/resize2fs", [device], 120);
            if (resize.Exit != 0) resize = stream.Run("/usr/sbin/resize2fs", [device], 120);
            long grown = Blocks(stream, device) * 4096;
            bool complete = resize.Exit == 0 && grown >= target - (1L << 20);
            try { _ = stream.Call(new Operation("shutdown", "poweroff"), 30); } catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException) { }
            child.WaitForExit(180_000);
            if (complete) Write(name, new StorageRecord(RecordVersion, name, target, DateTime.UtcNow.ToString("O"), false));
            return new
            {
                grown = complete,
                device,
                filesystemBytes = grown,
                e2fsck = fsck.Exit,
                resize2fs = resize.Exit,
                detail = complete ? null : "resize2fs refused; the filesystem is now clean and a second `chrix storage grow " + name + " --finish` will succeed",
            };
        }
        finally
        {
            if (!child.HasExited)
            {
                try { Process.Start(new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, ArgumentList = { "stop", name } })?.WaitForExit(60_000); } catch (Exception e) when (e is IOException or InvalidOperationException or System.ComponentModel.Win32Exception) { }
                try { if (!child.WaitForExit(60_000)) child.Kill(true); } catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            }
            try { drain.Wait(5000); } catch (AggregateException) { }
        }
    }

    static long Blocks(GuestStream stream, string device)
    {
        var dump = stream.Run("/bin/sh", ["-c", "dumpe2fs -h \"$1\" 2>/dev/null | awk '/Block count/{print $3}'", "sh", device], 60);
        return dump.Exit == 0 && long.TryParse(System.Text.Encoding.ASCII.GetString(dump.Stdout).Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out long blocks) ? blocks : 0;
    }
}
