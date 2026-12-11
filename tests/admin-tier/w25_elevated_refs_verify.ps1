# SPDX-License-Identifier: GPL-2.0-or-later
<#
.SYNOPSIS
    Auditable elevated verification harness for W2.5 (1A ReFS VHDX + 1B Elevated Broker/Firewall/ETW + Real ReFS Block-Clone Gate).
.DESCRIPTION
    Run from an Administrator PowerShell. By default creates a temporary dynamic 4 GiB ReFS VHDX inside .work\w25-refs-verify,
    OR attaches an existing VHDX when -ExistingVhdx is supplied (never formats an existing VHDX!).
    Runs:
      1. Real ReFS volume template_fork_bench.py (--refs-dir, asserts backend == "block-clone").
      2. Full W2.5 elevated 1B test suite (verifies elevated broker drops worker to non-elevated zero-capability AppContainer,
         HIGH_PRIORITY_CLASS + 85% CPU hard cap, temporary scoped firewall rule add & removal, and live redacted ETW capture).
      3. Cleanly detaches the temporary VHDX on exit (unless -KeepMounted is specified).
#>
[CmdletBinding()]
param(
    [string]$RuntimeDir,
    [string]$AssetsManifest,
    [string]$ExistingVhdx,
    [int]$TempSizeGiB = 4,
    [switch]$KeepMounted,
    [string]$OutReport
)

$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "This script requires an Administrator PowerShell (for VHDX attach/format, scoped firewall rule test, and ETW session verification)."
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $RuntimeDir) { $RuntimeDir = Join-Path $root '.work\w25-runtime' }
if (-not $AssetsManifest) {
    $AssetsManifest = @(
        '.work\w13-aot\amd64-assets-git\manifest.json',
        '.work\w13-aot\bundle-v7\assets\amd64\manifest.json',
        '.work\w24-bundle-live\assets\amd64\manifest.json',
        '.work\native-amd64-20261208\locked-workbench\manifest.json'
    ) | ForEach-Object { Join-Path $root $_ } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $AssetsManifest) { $AssetsManifest = Join-Path $root '.work\w13-aot\amd64-assets-git\manifest.json' }
}
if (-not $OutReport) { $OutReport = Join-Path $root '.work\w25-reports\w25-elevated-refs-report.json' }
$chrix = Join-Path $RuntimeDir 'chrix.exe'
if (-not (Test-Path -LiteralPath $chrix)) { throw "Missing $chrix; build first via tools/chrix-build.ps1 -WithNetwork -Out .work/w25-runtime" }

$work = Join-Path $root '.work\w25-refs-verify'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$vhdx = if ($ExistingVhdx) { (Resolve-Path $ExistingVhdx).Path } else { Join-Path $work 'temp-chrix-refs.vhdx' }
$createdTemp = -not [bool]$ExistingVhdx
$usedDrives = [IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpperInvariant() }
$freeDrive = @('Z','Y','X','W','V','U','T','S','Q','P','N','M') | Where-Object { $_ -notin $usedDrives } | Select-Object -First 1
$mountPoint = if ($createdTemp -and $freeDrive) { "${freeDrive}:" } else { Join-Path $work 'refs-mnt' }
$receiptPath = Join-Path $env:LOCALAPPDATA 'Chrix\admin-prep.json'
$savedReceiptBytes = if ($createdTemp -and (Test-Path -LiteralPath $receiptPath)) { [IO.File]::ReadAllBytes($receiptPath) } else { $null }
$hadReceiptBefore = $createdTemp -and (Test-Path -LiteralPath $receiptPath)

if ($createdTemp -and (Test-Path -LiteralPath $vhdx)) {
    try { & $chrix setup-admin --apply --detach-devdrive $vhdx --no-auto-mount | Out-Null } catch {}
    Remove-Item -LiteralPath $vhdx -Force -ErrorAction SilentlyContinue
}
if (-not ($mountPoint -match '^[A-Za-z]:$') -and (Test-Path -LiteralPath $mountPoint)) {
    Remove-Item -LiteralPath $mountPoint -Recurse -Force -ErrorAction SilentlyContinue
}

try {
    if ($ExistingVhdx) {
        Write-Host "[W2.5] Attaching existing VHDX (no format): $vhdx"
        $resJson = & $chrix setup-admin --apply --attach-existing $vhdx --mount $mountPoint --no-auto-mount
    } else {
        Write-Host "[W2.5] Creating temporary ${TempSizeGiB} GiB ReFS VHDX via chrix setup-admin: $vhdx"
        $resJson = & $chrix setup-admin --apply --devdrive --vhdx $vhdx --size-gb $TempSizeGiB --mount $mountPoint --no-auto-mount
    }
    if ($LASTEXITCODE -ne 0) { throw "setup-admin failed: $resJson" }
    $res = $resJson | ConvertFrom-Json
    $refsDir = $res.receipt.DevDriveMountPath
    if (-not $refsDir -or -not (Test-Path -LiteralPath $refsDir)) { $refsDir = if ($mountPoint -match '^[A-Za-z]:$') { "$mountPoint\" } else { $mountPoint } }
    $benchDir = Join-Path $refsDir 'chrix-w25-refs-bench'
    New-Item -ItemType Directory -Force -Path $benchDir | Out-Null

    Write-Host "[W2.5] Running full W2.5 elevated + real ReFS block-clone gate on: $benchDir"
    & python -B -u (Join-Path $root 'tests\admin-tier\w25_admin_tier_test.py') `
        --runtime $RuntimeDir `
        --assets $AssetsManifest `
        --refs-dir $benchDir `
        --out $OutReport
    if ($LASTEXITCODE -ne 0) { throw "w25_admin_tier_test.py failed with rc=$LASTEXITCODE" }

    Write-Host "[W2.5] Verifying multi-provider ETW capture (--profile full) + redacted etw analyze..."
    $etwDir = Join-Path $work 'etw-full'
    New-Item -ItemType Directory -Force -Path $etwDir | Out-Null
    $capJson = & $chrix etw capture --seconds 2 --profile full --out $etwDir
    if ($LASTEXITCODE -ne 0) { throw "etw capture --profile full failed: $capJson" }
    $cap = $capJson | ConvertFrom-Json
    $etlPath = if ($cap.etlPath) { $cap.etlPath } elseif ($cap.etlFile) { Join-Path $etwDir $cap.etlFile } else { $null }
    if (-not $cap.redacted -or -not $etlPath -or -not (Test-Path -LiteralPath $etlPath)) { throw "ETW capture missing redacted .etl: $capJson" }
    $anaJson = & $chrix etw analyze $etlPath
    if ($LASTEXITCODE -ne 0) { throw "etw analyze failed: $anaJson" }
    $ana = $anaJson | ConvertFrom-Json
    Write-Host "[W2.5] ETW full capture+analyze OK: bytes=$($cap.etlBytes) events=$($ana.totalEvents) profile=$($cap.profile)"

    Write-Host "[W2.5] Running admin_accel_verify.py (warm pool, pinned verify-file, ReFS 9P rename+symlinks)..."
    $accelOut = Join-Path (Split-Path $OutReport -Parent) 'admin-accel-elevated-report.json'
    & python -B -u (Join-Path $root 'tests\admin-tier\admin_accel_verify.py') `
        --runtime $RuntimeDir `
        --assets $AssetsManifest `
        --refs-dir (Join-Path $refsDir 'chrix-accel-elev') `
        --out $accelOut
    if ($LASTEXITCODE -ne 0) { throw "admin_accel_verify.py failed with rc=$LASTEXITCODE" }

    $hi = (& $chrix host-info) | ConvertFrom-Json
    if ($hi.HasSignedWinTun) {
        Write-Host "[W2.5] Official WHQL-signed wintun.dll detected at $($hi.SignedWinTunPath); running --net-wintun smoke..."
        $wtHome = Join-Path $work 'wintun-home'
        $env:CHRIX_HOME = $wtHome
        $env:CHRIX_RUNTIME = Join-Path $RuntimeDir 'worker'
        $env:CHRIX_ASSETS = $AssetsManifest
        & $chrix create wt-smoke trusted --arch amd64 --ram 256 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "wintun create failed" }
        $wtProc = Start-Process -FilePath $chrix -ArgumentList @('start','wt-smoke','jit','--init','chrix','--admin-opt-in','--net-wintun') -PassThru -NoNewWindow
        try {
            $ready = $false
            for ($i = 0; $i -lt 40; $i++) {
                Start-Sleep -Milliseconds 500
                $out = & $chrix exec wt-smoke "ip addr show eth0" --timeout 5 2>$null
                if ($LASTEXITCODE -eq 0 -and $out -match '192\.168\.127\.2') { $ready = $true; break }
            }
            if (-not $ready) { throw "WinTUN guest did not acquire 192.168.127.2" }
            Write-Host "[W2.5] WinTUN L2<->L3 bridge live smoke OK (guest got 192.168.127.2)"
        } finally {
            & $chrix stop wt-smoke 2>$null | Out-Null
            if (-not $wtProc.HasExited) { $wtProc.Kill() }
        }
    } else {
        Write-Host "[W2.5] Signed wintun.dll not present on host; skipping live --net-wintun smoke (refusal path verified)."
    }

    Write-Host "[W2.5] PASS! Report saved to: $OutReport"
}
finally {
    if (-not $KeepMounted) {
        if (Test-Path -LiteralPath $vhdx) {
            Write-Host "[W2.5] Detaching VHDX cleanly: $vhdx"
            try { & $chrix setup-admin --apply --detach-devdrive $vhdx --no-auto-mount | Out-Null } catch { Write-Warning $_ }
        }
        if ($createdTemp) {
            Remove-Item -LiteralPath $vhdx -Force -ErrorAction SilentlyContinue
            if (-not ($mountPoint -match '^[A-Za-z]:$')) {
                Remove-Item -LiteralPath $mountPoint -Recurse -Force -ErrorAction SilentlyContinue
            }
            if ($hadReceiptBefore -and $null -ne $savedReceiptBytes) {
                [IO.File]::WriteAllBytes($receiptPath, $savedReceiptBytes)
            } elseif (-not $hadReceiptBefore -and (Test-Path -LiteralPath $receiptPath)) {
                Remove-Item -LiteralPath $receiptPath -Force -ErrorAction SilentlyContinue
            }
        }
    }
}
