// SPDX-License-Identifier: GPL-2.0-or-later
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;

namespace Chrix.Product;

internal sealed record AdminSetupOptions(
    bool StatusOnly,
    bool DryRun,
    bool Apply,
    bool DevDrive,
    string? VhdxPath,
    string? AttachExistingVhdx,
    string? DetachVhdx,
    int SizeGiB,
    string? MountTarget,
    bool EnableProjFs,
    bool DefenderExclusions,
    bool RevertDefenderExclusions,
    bool GrantLargePages,
    bool RevokeLargePages,
    bool GrantSymlink,
    bool RevokeSymlink,
    string? TargetUser,
    string? HomeDir);

internal static class AdminSetup
{
    [StructLayout(LayoutKind.Sequential)]
    struct LsaUnicodeString
    {
        internal ushort Length;
        internal ushort MaximumLength;
        internal nint Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct LsaObjectAttributes
    {
        internal uint Length;
        internal nint RootDirectory;
        internal nint ObjectName;
        internal uint Attributes;
        internal nint SecurityDescriptor;
        internal nint SecurityQualityOfService;
    }

    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ConvertStringSidToSidW(string stringSid, out nint sid);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern nint LocalFree(nint hMem);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    static extern int LsaOpenPolicy(nint systemName, ref LsaObjectAttributes objectAttributes, uint desiredAccess, out nint policyHandle);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    static extern int LsaAddAccountRights(nint policyHandle, nint accountSid, ref LsaUnicodeString userRights, uint countOfRights);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    static extern int LsaRemoveAccountRights(nint policyHandle, nint accountSid, [MarshalAs(UnmanagedType.U1)] bool allRights, ref LsaUnicodeString userRights, uint countOfRights);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    static extern uint LsaNtStatusToWinError(int status);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    static extern int LsaClose(nint objectHandle);

    static string ResolveUserSid(string? targetUser)
    {
        if (string.IsNullOrWhiteSpace(targetUser))
            return HostCapabilities.CurrentUserSidString();
        if (targetUser.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
            return targetUser;
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows required");
        var acct = new NTAccount(targetUser);
        return ((SecurityIdentifier)acct.Translate(typeof(SecurityIdentifier))).Value;
    }

    static void SetAccountPrivilege(string sidString, string rightName, bool grant)
    {
        const uint policyCreateAccount = 0x00000010;
        const uint policyLookupNames = 0x00000800;
        if (!ConvertStringSidToSidW(sidString, out nint pSid))
            throw new IOException($"ConvertStringSidToSidW failed for {sidString}: {Marshal.GetLastWin32Error()}");
        nint strBuf = Marshal.StringToHGlobalUni(rightName);
        nint policy = 0;
        try
        {
            var attrs = new LsaObjectAttributes { Length = (uint)Marshal.SizeOf<LsaObjectAttributes>() };
            int st = LsaOpenPolicy(0, ref attrs, policyCreateAccount | policyLookupNames, out policy);
            if (st != 0) throw new UnauthorizedAccessException($"LsaOpenPolicy failed (win32={LsaNtStatusToWinError(st)})");
            ushort bytes = (ushort)(rightName.Length * 2);
            var ustr = new LsaUnicodeString { Length = bytes, MaximumLength = (ushort)(bytes + 2), Buffer = strBuf };
            st = grant
                ? LsaAddAccountRights(policy, pSid, ref ustr, 1)
                : LsaRemoveAccountRights(policy, pSid, false, ref ustr, 1);
            if (st != 0) throw new IOException($"LSA {(grant ? "grant" : "revoke")} {rightName} failed (win32={LsaNtStatusToWinError(st)})");
        }
        finally
        {
            if (policy != 0) LsaClose(policy);
            Marshal.FreeHGlobal(strBuf);
            LocalFree(pSid);
        }
    }

    static (int Exit, string Stdout, string Stderr) RunProcess(string exe, string[] args, int timeoutMs = 180000)
    {
        var si = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string a in args) si.ArgumentList.Add(a);
        using var p = Process.Start(si) ?? throw new IOException("failed to start " + exe);
        p.StandardInput.Close();
        var o = p.StandardOutput.ReadToEndAsync();
        var e = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(timeoutMs)) { try { p.Kill(true); } catch { } throw new TimeoutException(exe + " timed out"); }
        Task.WaitAll(o, e);
        return (p.ExitCode, o.Result.Trim(), e.Result.Trim());
    }

    static string PsQuote(string s) => "'" + s.Replace("'", "''") + "'";

    static string BuildAllowProjFsFilterSnippet(string volExpr)
    {
        // Only apply on genuine Dev Drive volumes (fsutil devdrv query succeeds); ordinary ReFS volumes do not block PrjFlt.
        // Scoped per volume (/volume <vol>) and preserves existing ASCII filter tokens across Windows UI locales.
        return string.Join("; ",
            $"$drvVol = ({volExpr}).TrimEnd('\\')",
            "$projAllowed = $false",
            "try { $dq = & fsutil devdrv query $drvVol 2>&1; if ($LASTEXITCODE -eq 0) { " +
            "$flts = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); " +
            "[void]$flts.Add('WdFilter'); [void]$flts.Add('PrjFlt'); " +
            "foreach ($ln in $dq) { if ($ln -match ':\\s*(.+)$') { foreach ($tok in ($Matches[1] -split ',')) { $t = $tok.Trim(); if ($t -match '^[A-Za-z][A-Za-z0-9_.-]{1,31}$' -and $t -notin @('None','Yes','No','ReFS')) { [void]$flts.Add($t) } } } }; " +
            "$fltStr = ($flts | Sort-Object) -join ', '; " +
            "$null = & fsutil devdrv setFiltersAllowed /f /volume $drvVol $fltStr 2>&1; " +
            "if ($LASTEXITCODE -eq 0) { $projAllowed = $true } " +
            "} } catch {}");
    }

    static string BuildDevDriveCreateScript(string vhdxPath, int sizeGiB, string mountTarget, string userSid, bool attachExisting)
    {
        bool isDriveLetter = mountTarget.Length is 1 or 2 && char.IsAsciiLetter(mountTarget[0]) && (mountTarget.Length == 1 || mountTarget[1] == ':');
        string letter = isDriveLetter ? char.ToUpperInvariant(mountTarget[0]).ToString() : "";
        string mountLine = isDriveLetter
            ? $"$part | Set-Partition -NewDriveLetter '{letter}'; $root = '{letter}:\\'"
            : $"New-Item -ItemType Directory -Force -Path {PsQuote(mountTarget)} | Out-Null; $part | Add-PartitionAccessPath -AccessPath {PsQuote(mountTarget)}; $root = {PsQuote(mountTarget)}";
        if (attachExisting)
        {
            return string.Join("; ",
                "$ErrorActionPreference='Stop'",
                $"$vhd = Mount-VHD -Path {PsQuote(vhdxPath)} -Passthru",
                "$disk = $vhd | Get-Disk",
                "$part = $disk | Get-Partition | Where-Object { $_.Type -ne 'Reserved' -and $_.Size -gt 100MB } | Select-Object -First 1",
                "if (-not $part) { throw 'No usable partition found in existing VHDX' }",
                "$vol = $part | Get-Volume",
                "if (-not $vol.DriveLetter) { " + (isDriveLetter ? $"$part | Set-Partition -NewDriveLetter '{letter}'" : $"New-Item -ItemType Directory -Force -Path {PsQuote(mountTarget)} | Out-Null; $part | Add-PartitionAccessPath -AccessPath {PsQuote(mountTarget)}") + " }",
                "$vol = $part | Get-Volume",
                "$mount = if ($vol.DriveLetter) { ($vol.DriveLetter + ':\\') } else { " + PsQuote(mountTarget) + " }",
                BuildAllowProjFsFilterSnippet("$mount"),
                "Write-Output (ConvertTo-Json -Compress @{ attached=$true; vhdx=" + PsQuote(vhdxPath) + "; mountPath=$mount; fileSystem=$vol.FileSystemType; label=$vol.FileSystemLabel; sizeBytes=$vol.Size; projFsAllowed=$projAllowed })");
        }
        // Windows 11 -DevDrive requires >= 50 GiB; for smaller sizes format standard ReFS with 64 KiB cluster size (full FSCTL_DUPLICATE_EXTENTS_TO_FILE support).
        string formatCmd = sizeGiB >= 50
            ? "$vol = try { $part | Format-Volume -FileSystem ReFS -DevDrive -NewFileSystemLabel 'ChrixDev' -Confirm:$false -ErrorAction Stop } catch { $part | Format-Volume -FileSystem ReFS -AllocationUnitSize 65536 -NewFileSystemLabel 'ChrixReFS' -Confirm:$false }"
            : "$vol = $part | Format-Volume -FileSystem ReFS -AllocationUnitSize 65536 -NewFileSystemLabel 'ChrixReFS' -Confirm:$false";
        return string.Join("; ",
            "$ErrorActionPreference='Stop'",
            $"New-Item -ItemType Directory -Force -Path {PsQuote(Path.GetDirectoryName(vhdxPath)!)} | Out-Null",
            $"if (Test-Path -LiteralPath {PsQuote(vhdxPath)}) {{ throw 'VHDX already exists; pass --attach-existing to mount without formatting' }}",
            $"$sizeBytes = [uint64]{sizeGiB} * 1GB",
            // Create dynamic VHDX via diskpart (works even when Hyper-V PowerShell module is NOT installed!)
            "$dp = @(",
            $"  'create vdisk file=\"' + {PsQuote(vhdxPath)} + '\" maximum=' + ({sizeGiB} * 1024) + ' type=expandable',",
            "  'select vdisk file=\"' + " + PsQuote(vhdxPath) + " + '\"',",
            "  'attach vdisk',",
            "  'convert gpt',",
            "  'create partition primary'",
            ")",
            "$dpFile = [IO.Path]::GetTempFileName()",
            "try { Set-Content -LiteralPath $dpFile -Value ($dp -join \"`r`n\") -Encoding ASCII; $out = diskpart /s $dpFile 2>&1; if ($LASTEXITCODE -ne 0) { throw ('diskpart failed: ' + ($out -join ' ')) } } finally { Remove-Item -LiteralPath $dpFile -ErrorAction SilentlyContinue }",
            "Start-Sleep -Milliseconds 600",
            "$disk = Get-Disk | Where-Object { $_.Location -eq " + PsQuote(vhdxPath) + " -or $_.FriendlyName -like '*Virtual Disk*' } | Sort-Object Number -Descending | Select-Object -First 1",
            "if (-not $disk) { throw 'Attached VHDX disk not found' }",
            "$part = $disk | Get-Partition | Where-Object { $_.Type -ne 'Reserved' -and $_.Size -gt 100MB } | Select-Object -Last 1",
            "if (-not $part) { throw 'Partition not found on new VHDX' }",
            formatCmd,
            mountLine,
            $"$envDir = Join-Path $root 'chrix-home'",
            "New-Item -ItemType Directory -Force -Path $envDir | Out-Null",
            // Strict ACL: SYSTEM, Administrators, and the target ordinary user SID only (no Authenticated Users/Everyone).
            $"icacls $envDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*{userSid}:(OI)(CI)F' | Out-Null",
            "if ($LASTEXITCODE -ne 0) { throw 'icacls ACL setup failed' }",
            BuildAllowProjFsFilterSnippet("$root"),
            "$vol = $part | Get-Volume",
            "Write-Output (ConvertTo-Json -Compress @{ created=$true; vhdx=" + PsQuote(vhdxPath) + "; mountPath=$root; chrixHome=$envDir; fileSystem=$vol.FileSystemType; label=$vol.FileSystemLabel; sizeBytes=$vol.Size; projFsAllowed=$projAllowed })");
    }

    static string BuildDetachScript(string vhdxPath)
    {
        return string.Join("; ",
            "$ErrorActionPreference='Stop'",
            "$dp = @('select vdisk file=\"' + " + PsQuote(vhdxPath) + " + '\"', 'detach vdisk')",
            "$dpFile = [IO.Path]::GetTempFileName()",
            "try { Set-Content -LiteralPath $dpFile -Value ($dp -join \"`r`n\") -Encoding ASCII; $out = diskpart /s $dpFile 2>&1; if ($LASTEXITCODE -ne 0) { throw ('diskpart detach failed: ' + ($out -join ' ')) } } finally { Remove-Item -LiteralPath $dpFile -ErrorAction SilentlyContinue }",
            "Write-Output (ConvertTo-Json -Compress @{ detached=$true; vhdx=" + PsQuote(vhdxPath) + " })");
    }

    static string[] ScopedDefenderPaths(string homeDir)
    {
        string home = Path.GetFullPath(homeDir);
        return
        [
            home,
            Path.Combine(home, ".range-cache-v1"),
            HostCapabilities.DefaultSharedCacheRoot,
        ];
    }

    static void SaveReceipt(AdminPrepReceipt receipt)
    {
        string path = HostCapabilities.AdminPrepReceiptPath;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string tmp = path + "." + Guid.NewGuid().ToString("N") + ".part";
        try
        {
            File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(receipt, Workspace.Json));
            File.Move(tmp, path, true);
        }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }
    }

    internal static object Run(AdminSetupOptions opt)
    {
        var caps = HostCapabilities.Probe(opt.HomeDir);
        if (opt.StatusOnly)
        {
            return new
            {
                mode = "status",
                capabilities = caps,
                receiptPath = HostCapabilities.AdminPrepReceiptPath,
                securityRule = "Worker always stays in zero-capability AppContainer + private desktop + Job; 1A setup only prepares host storage, optional Windows features, and scoped user privileges once."
            };
        }

        string userSid = ResolveUserSid(opt.TargetUser);
        string homeDir = Path.GetFullPath(opt.HomeDir ?? Workspace.Home);
        string vhdxPath = Path.GetFullPath(opt.AttachExistingVhdx ?? opt.DetachVhdx ?? opt.VhdxPath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Chrix", "chrix-devdrive.vhdx"));
        string mountTarget = opt.MountTarget ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Chrix", "refs-home");
        int sizeGiB = Math.Clamp(opt.SizeGiB <= 0 ? 16 : opt.SizeGiB, 2, 2048);

        var actions = new List<object>();
        if (opt.DevDrive || opt.AttachExistingVhdx != null)
        {
            bool attach = opt.AttachExistingVhdx != null;
            actions.Add(new
            {
                step = attach ? "devdrive-attach" : "devdrive-create-refs-vhdx",
                vhdxPath,
                sizeGiB = attach ? (int?)null : sizeGiB,
                mountTarget,
                targetUserSid = userSid,
                formatMode = attach ? "preserve-existing" : (sizeGiB >= 50 ? "ReFS-DevDrive" : "ReFS-64K-CoW"),
                projFsFilterAllowlist = new[] { "PrjFlt", "WdFilter" },
                aclSddl = $"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{userSid})",
                requiresElevation = true
            });
        }
        if (opt.DetachVhdx != null)
            actions.Add(new { step = "devdrive-detach", vhdxPath, requiresElevation = true });
        if (opt.EnableProjFs)
            actions.Add(new { step = "enable-client-projfs", feature = "Client-ProjFS", alreadyRunning = caps.IsProjFsRunning, command = "dism.exe /Online /Enable-Feature /FeatureName:Client-ProjFS /NoRestart", devDriveFilterAllowlist = new[] { "PrjFlt", "WdFilter" }, requiresElevation = true });
        if (opt.DefenderExclusions || opt.RevertDefenderExclusions)
            actions.Add(new { step = opt.RevertDefenderExclusions ? "defender-remove-exclusions" : "defender-add-scoped-exclusions", paths = ScopedDefenderPaths(homeDir), realTimeProtectionTouched = false, requiresElevation = true });
        if (opt.GrantLargePages || opt.RevokeLargePages)
            actions.Add(new { step = opt.RevokeLargePages ? "revoke-large-pages" : "grant-large-pages", privilege = "SeLockMemoryPrivilege", targetUserSid = userSid, api = "LsaAddAccountRights/LsaRemoveAccountRights", note = "Requires new logon token for non-elevated sessions to reflect updated LSA rights.", requiresElevation = true });
        if (opt.GrantSymlink || opt.RevokeSymlink)
            actions.Add(new { step = opt.RevokeSymlink ? "revoke-symlink" : "grant-symlink", privilege = "SeCreateSymbolicLinkPrivilege", targetUserSid = userSid, api = "LsaAddAccountRights/LsaRemoveAccountRights", requiresElevation = true });

        if (actions.Count == 0)
            throw new ArgumentException("specify at least one 1A action (--devdrive, --attach-existing, --detach-devdrive, --enable-projfs, --defender-exclusions, --grant-large-pages, --grant-symlink) or --status");

        if (opt.DryRun || !opt.Apply)
        {
            return new
            {
                mode = "dry-run",
                isElevated = caps.IsElevated,
                targetUserSid = userSid,
                plannedActions = actions,
                howToApply = "Run the same command with '--apply' from an Administrator PowerShell (no UAC bypass is ever attempted automatically)."
            };
        }

        if (!caps.IsElevated)
            throw new UnauthorizedAccessException("chrix setup-admin --apply requires an Administrator (elevated) session; re-run with --dry-run to inspect the plan without elevation.");

        var results = new List<object>();
        var prev = caps.AdminPrep;
        string? recVhdx = prev?.DevDriveVhdxPath;
        string? recMount = prev?.DevDriveMountPath;
        long recSize = prev?.DevDriveSizeGiB ?? 0;
        bool recProj = caps.IsProjFsRunning || (prev?.ProjFsEnabled ?? false);
        bool recProjAllowed = prev?.DevDriveProjFsAllowed ?? false;
        bool recLp = prev?.LargePageGranted ?? false;
        bool recSym = prev?.SymlinkGranted ?? false;
        var recDef = new HashSet<string>(prev?.DefenderExclusionPaths ?? [], StringComparer.OrdinalIgnoreCase);

        if (opt.DevDrive || opt.AttachExistingVhdx != null)
        {
            string script = BuildDevDriveCreateScript(vhdxPath, sizeGiB, mountTarget, userSid, opt.AttachExistingVhdx != null);
            var (rc, stdout, stderr) = RunProcess("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script], 240000);
            if (rc != 0) throw new IOException($"DevDrive setup failed (rc={rc}): {stderr} {stdout}");
            using var doc = JsonDocument.Parse(stdout);
            recVhdx = vhdxPath;
            recMount = doc.RootElement.TryGetProperty("mountPath", out var mp) ? mp.GetString() : mountTarget;
            recSize = sizeGiB;
            if (doc.RootElement.TryGetProperty("projFsAllowed", out var pa) && pa.ValueKind == JsonValueKind.True)
                recProjAllowed = true;
            results.Add(new { step = opt.AttachExistingVhdx != null ? "devdrive-attach" : "devdrive-create", ok = true, output = JsonSerializer.Deserialize<JsonElement>(stdout) });
        }

        if (opt.DetachVhdx != null)
        {
            string script = BuildDetachScript(vhdxPath);
            var (rc, stdout, stderr) = RunProcess("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script], 120000);
            if (rc != 0) throw new IOException($"DevDrive detach failed (rc={rc}): {stderr} {stdout}");
            results.Add(new { step = "devdrive-detach", ok = true, vhdxPath });
        }

        if (opt.EnableProjFs)
        {
            if (caps.IsProjFsRunning)
            {
                recProj = true;
                results.Add(new { step = "enable-client-projfs", ok = true, alreadyRunning = true });
            }
            else
            {
                var (rc, stdout, stderr) = RunProcess("dism.exe", ["/Online", "/Enable-Feature", "/FeatureName:Client-ProjFS", "/NoRestart"], 300000);
                if (rc != 0 && rc != 3010) throw new IOException($"DISM Client-ProjFS failed (rc={rc}): {stderr} {stdout}");
                recProj = true;
                results.Add(new { step = "enable-client-projfs", ok = true, rebootRecommended = rc == 3010 });
            }
            foreach (var rv in HostCapabilities.EnumerateReFsVolumes())
            {
                if (string.IsNullOrWhiteSpace(rv.MountPath)) continue;
                string allowScript = BuildAllowProjFsFilterSnippet(PsQuote(rv.MountPath)) + "; Write-Output $projAllowed";
                var (arc, aout, _) = RunProcess("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", allowScript], 60000);
                if (arc == 0 && aout.Trim().Equals("True", StringComparison.OrdinalIgnoreCase))
                    recProjAllowed = true;
            }
        }

        if (opt.DefenderExclusions || opt.RevertDefenderExclusions)
        {
            string[] paths = ScopedDefenderPaths(homeDir);
            string verb = opt.RevertDefenderExclusions ? "Remove-MpPreference" : "Add-MpPreference";
            string psList = string.Join(",", paths.Select(PsQuote));
            string script = $"$ErrorActionPreference='Stop'; {verb} -ExclusionPath @({psList})";
            var (rc, _, stderr) = RunProcess("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script], 60000);
            if (rc != 0) throw new IOException($"{verb} failed (rc={rc}): {stderr}");
            if (opt.RevertDefenderExclusions) foreach (var p in paths) recDef.Remove(p);
            else foreach (var p in paths) recDef.Add(p);
            results.Add(new { step = opt.RevertDefenderExclusions ? "defender-remove" : "defender-add", ok = true, paths });
        }

        if (opt.GrantLargePages || opt.RevokeLargePages)
        {
            bool grant = opt.GrantLargePages && !opt.RevokeLargePages;
            SetAccountPrivilege(userSid, "SeLockMemoryPrivilege", grant);
            recLp = grant;
            results.Add(new { step = grant ? "grant-large-pages" : "revoke-large-pages", ok = true, targetUserSid = userSid, privilege = "SeLockMemoryPrivilege" });
        }

        if (opt.GrantSymlink || opt.RevokeSymlink)
        {
            bool grant = opt.GrantSymlink && !opt.RevokeSymlink;
            SetAccountPrivilege(userSid, "SeCreateSymbolicLinkPrivilege", grant);
            recSym = grant;
            results.Add(new { step = grant ? "grant-symlink" : "revoke-symlink", ok = true, targetUserSid = userSid, privilege = "SeCreateSymbolicLinkPrivilege" });
        }

        var receipt = new AdminPrepReceipt(1, DateTime.UtcNow.ToString("O"), recVhdx, recMount, recSize, recProj, recLp, recSym, recDef.OrderBy(s => s).ToArray(), recProjAllowed);
        SaveReceipt(receipt);
        return new { mode = "applied", ok = true, results, receipt, capabilitiesAfter = HostCapabilities.Probe(opt.HomeDir) };
    }
}
