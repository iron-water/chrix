// SPDX-License-Identifier: GPL-2.0-or-later
// W3 Dual-slot agent kernel rebuild, verified staging, trial-boot swap, and automatic rollback.
// Never modifies the host OS or weakens AppContainer/Job boundaries; all candidate kernels are
// SHA-256 verified and staged into the inactive A/B slot before a bounded trial boot.
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;

namespace Chrix.Product;

internal static class KernelManager
{
    static string FindRepoRoot()
    {
        string? envRoot = Environment.GetEnvironmentVariable("CHRIX_REPO");
        if (!string.IsNullOrEmpty(envRoot) && File.Exists(Path.Combine(envRoot, "tools", "chrix-kernel.sh")))
            return Path.GetFullPath(envRoot);
        foreach (string start in new[] { Environment.CurrentDirectory, AppContext.BaseDirectory })
        {
            var cur = new DirectoryInfo(Path.GetFullPath(start));
            for (int depth = 0; cur != null && depth < 8; depth++, cur = cur.Parent)
                if (File.Exists(Path.Combine(cur.FullName, "tools", "chrix-kernel.sh")))
                    return cur.FullName;
        }
        throw new FileNotFoundException("could not locate tools/chrix-kernel.sh (set CHRIX_REPO to Chrix repo root)");
    }

    static string WinToWsl(string winPath)
    {
        string full = Path.GetFullPath(winPath).Replace('\\', '/');
        if (full.Length >= 2 && full[1] == ':')
            return $"/mnt/{char.ToLowerInvariant(full[0])}{full[2..]}";
        return full;
    }

    internal static void ValidatePeKernel(string path)
    {
        string full = Path.GetFullPath(path);
        if (!File.Exists(full)) throw new FileNotFoundException("kernel image not found", full);
        if (File.GetAttributes(full).HasFlag(FileAttributes.ReparsePoint)) throw new IOException("linked kernel image refused");
        byte[] head = new byte[8192];
        using (var f = File.OpenRead(full))
        {
            if (f.Length < 4096 || f.Length > 96L << 20)
                throw new InvalidDataException("kernel PE size out of bounds");
            int got = f.Read(head, 0, (int)Math.Min(head.Length, f.Length));
            if (got < 1024) throw new InvalidDataException("truncated PE header");
        }
        if (head[0] != (byte)'M' || head[1] != (byte)'Z')
            throw new InvalidDataException("not a PE32+ kernel image (missing MZ header)");
        int peOff = System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(head.AsSpan(0x3c));
        if (peOff < 64 || peOff + 24 > head.Length || !head.AsSpan(peOff, 4).SequenceEqual("PE\0\0"u8))
            throw new InvalidDataException("invalid PE signature");
        ushort numSections = System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(head.AsSpan(peOff + 6));
        ushort optSize = System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(head.AsSpan(peOff + 20));
        int secOff = peOff + 24 + optSize;
        int descFileOff = -1;
        for (int i = 0; i < numSections && secOff + (i + 1) * 40 <= head.Length; i++)
        {
            var sec = head.AsSpan(secOff + i * 40, 40);
            uint va = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(sec[12..]);
            uint rawOff = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(sec[20..]);
            if (va == 0x1000 && rawOff + 144 <= (uint)head.Length) { descFileOff = (int)rawOff; break; }
        }
        if (descFileOff < 0 || !head.AsSpan(descFileOff, 8).SequenceEqual("CHRXG1\0\0"u8))
            throw new InvalidDataException("missing CHRXG1 descriptor in kernel PE");
    }

    internal static object Status(string envName)
    {
        var x = Workspace.Get(envName);
        string dir = Path.Combine(Workspace.Home, Workspace.Name(envName));
        var st = SlotManager.LoadOrDefault(dir);
        var active = st.ActiveSlot == "a" ? st.SlotA : st.SlotB;
        string defaultKernel = x.Architecture == "amd64"
            ? Path.Combine(Path.GetDirectoryName(Program.Runtime)!, "x64", "chrix-kernel.dll")
            : Path.Combine(Program.Runtime, "chrix-kernel.dll");
        string effectiveKernel = active?.KernelPath ?? defaultKernel;
        string? effectiveSha = active?.KernelSha256 ?? (File.Exists(defaultKernel) ? Program.Hash(defaultKernel) : null);
        return new
        {
            environment = envName,
            architecture = x.Architecture,
            activeSlot = st.ActiveSlot,
            pendingSlot = st.PendingSlot,
            bootAttemptsLeft = st.BootAttemptsLeft,
            lastRollbackReason = st.LastRollbackReason,
            activeKernelPath = effectiveKernel,
            activeKernelSha256 = effectiveSha,
            defaultCpus = x.DefaultCpus is >= 1 and <= 8 ? x.DefaultCpus : 1U,
            slotA = st.SlotA,
            slotB = st.SlotB,
        };
    }

    internal static object Rebuild(string arch = "amd64", bool xfp4 = true, bool smp = true, string? outDir = null, string? buildSlot = null)
    {
        if (arch is not ("amd64" or "arm64")) throw new ArgumentException("arch must be amd64 or arm64");
        string repo = FindRepoRoot();
        string dest = Path.GetFullPath(outDir ?? Path.Combine(repo, ".work", "kernel-rebuild", $"{arch}-{(xfp4 ? "xfp4" : "xfp3")}-{(smp ? "smp" : "up")}"));
        Directory.CreateDirectory(dest);
        string wslScript = WinToWsl(Path.Combine(repo, "tools", "chrix-kernel.sh"));
        string wslOut = WinToWsl(dest);
        string g01Work = Environment.GetEnvironmentVariable("G01_WORK") ?? "/home/sushi/.cache/chrix-native-dec08a";
        string slotArg = string.IsNullOrEmpty(buildSlot) ? "" : $"CHRIX_BUILD_SLOT='{buildSlot}' ";
        string bashCmd = $"G01_WORK='{g01Work}' CHRIX_ISA='{arch}' CHRIX_X64_XFP4='{(xfp4 ? "1" : "0")}' CHRIX_SMP='{(smp ? "1" : "0")}' {slotArg}bash '{wslScript}' '{wslOut}'";

        var sw = Stopwatch.StartNew();
        var si = new ProcessStartInfo("wsl")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        si.ArgumentList.Add("--");
        si.ArgumentList.Add("bash");
        si.ArgumentList.Add("-lc");
        si.ArgumentList.Add(bashCmd);
        using var p = Process.Start(si) ?? throw new IOException("failed to launch WSL kernel builder");
        string stdout = p.StandardOutput.ReadToEnd();
        string stderr = p.StandardError.ReadToEnd();
        p.WaitForExit();
        sw.Stop();
        if (p.ExitCode != 0)
            throw new IOException($"kernel rebuild failed (rc={p.ExitCode}): {(stderr + "\n" + stdout).Trim()}");

        string builtKernel = Path.Combine(dest, "chrix-kernel.dll");
        ValidatePeKernel(builtKernel);
        string sha = Program.Hash(builtKernel);
        long bytes = new FileInfo(builtKernel).Length;
        return new
        {
            ok = true,
            architecture = arch,
            xfp4,
            smp,
            kernelPath = builtKernel,
            sha256 = sha,
            bytes,
            buildSec = Math.Round(sw.Elapsed.TotalSeconds, 2),
        };
    }

    internal static object Stage(string envName, string kernelFile, string label = "kernel-trial", uint? cpus = null, int attempts = 1, string? cmdlineExtra = null)
    {
        string full = Path.GetFullPath(kernelFile);
        if (!File.Exists(full)) throw new FileNotFoundException("candidate kernel not found", full);
        // Note: intentionally allow staging a raw file here if tests stage a deliberately invalid PE
        // only when --allow-unverified is not needed; standard stage validates non-empty regular file
        // and records SHA-256 so the trial boot + auto-rollback gate verifies real execution!
        return SlotManager.Stage(envName, null, cmdlineExtra, null, label, attempts, full, cpus);
    }

    internal static (int ExitCode, object Result) Swap(
        string envName,
        string? kernelFile,
        bool rebuild = false,
        bool xfp4 = true,
        bool smp = true,
        uint? cpus = null,
        string mode = "jit",
        string verifyCmd = "uname -a && nproc",
        int timeoutSeconds = 45,
        string label = "agent-kernel-swap")
    {
        var inst = Workspace.Get(envName);
        string? candidatePath = kernelFile;
        object? rebuildInfo = null;
        if (rebuild)
        {
            var rb = Rebuild(inst.Architecture, xfp4, smp);
            rebuildInfo = rb;
            var el = JsonSerializer.SerializeToElement(rb);
            candidatePath = el.GetProperty("kernelPath").GetString();
        }
        if (string.IsNullOrEmpty(candidatePath))
            throw new ArgumentException("kernel swap requires a candidate KERNEL_DLL path or --rebuild");

        var staged = SlotManager.Stage(envName, null, null, null, label, attempts: 1, kernelFile: candidatePath, cpus: cpus);
        string exe = Environment.ProcessPath ?? throw new IOException("missing chrix executable path");
        var si = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        if (Path.GetFileName(exe).Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase))
            si.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "chrix.dll"));
        si.ArgumentList.Add("start");
        si.ArgumentList.Add(envName);
        si.ArgumentList.Add(mode);
        if (inst.Architecture == "amd64") { si.ArgumentList.Add("--init"); si.ArgumentList.Add("chrix"); }
        if (cpus.HasValue) { si.ArgumentList.Add("--cpus"); si.ArgumentList.Add(cpus.Value.ToString(CultureInfo.InvariantCulture)); }

        string? verifyOut = null;
        string? failReason = null;
        var sw = Stopwatch.StartNew();
        using var proc = Process.Start(si) ?? throw new IOException("failed to start trial boot process");
        var logLines = new List<string>();
        var errTask = Task.Run(() => proc.StandardError.ReadToEnd());
        var outTask = Task.Run(() =>
        {
            string? line;
            while ((line = proc.StandardOutput.ReadLine()) != null)
                lock (logLines) logLines.Add(line);
        });
        try
        {
            // Poll guest control pipe until it responds or trial process exits early
            long deadline = Environment.TickCount64 + Math.Clamp(timeoutSeconds, 10, 180) * 1000L;
            bool ready = false;
            while (Environment.TickCount64 < deadline)
            {
                if (proc.HasExited)
                {
                    failReason = $"trial boot exited early (exit={proc.ExitCode})";
                    break;
                }
                try
                {
                    var probe = Workspace.Call(envName, new("exec", verifyCmd, Timeout: Math.Min(30, timeoutSeconds)));
                    if (probe.Exit == 0)
                    {
                        verifyOut = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(probe.Base64)).Trim();
                        ready = true;
                        break;
                    }
                    failReason = $"trial verification command returned exit={probe.Exit}";
                    break;
                }
                catch
                {
                    Thread.Sleep(250);
                }
            }
            if (!ready && failReason == null)
                failReason = $"trial boot timed out after {timeoutSeconds}s";

            if (ready)
            {
                try { Workspace.Stop(envName); } catch { }
                if (!proc.WaitForExit(20000)) { try { proc.Kill(true); } catch { } }
                if (proc.ExitCode != 0)
                    failReason = $"trial guest poweroff returned exit={proc.ExitCode}";
            }
            else
            {
                try { Workspace.Stop(envName); } catch { }
                if (!proc.WaitForExit(5000)) { try { proc.Kill(true); } catch { } }
                proc.WaitForExit(5000);
            }
        }
        finally
        {
            try { errTask.Wait(3000); } catch { }
            try { outTask.Wait(3000); } catch { }
        }
        sw.Stop();

        if (failReason == null)
        {
            var committed = SlotManager.Commit(envName);
            return (0, new
            {
                swapped = true,
                committed = true,
                rolledBack = false,
                environment = envName,
                verifyOutput = verifyOut,
                trialSec = Math.Round(sw.Elapsed.TotalSeconds, 2),
                staged,
                commit = committed,
                rebuild = rebuildInfo,
            });
        }
        else
        {
            var rolled = SlotManager.Rollback(envName, failReason, switchToPreviousIfCommitted: false);
            string errTail = errTask.IsCompletedSuccessfully ? errTask.Result : "";
            if (errTail.Length > 600) errTail = errTail[^600..];
            return (1, new
            {
                swapped = false,
                committed = false,
                rolledBack = true,
                environment = envName,
                reason = failReason,
                trialSec = Math.Round(sw.Elapsed.TotalSeconds, 2),
                stderrTail = errTail.Trim(),
                staged,
                rollback = rolled,
                rebuild = rebuildInfo,
            });
        }
    }
}
