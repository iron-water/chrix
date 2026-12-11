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
if (-not $AssetsManifest) { $AssetsManifest = Join-Path $root '.work\native-amd64-20261208\locked-workbench\manifest.json' }
if (-not $OutReport) { $OutReport = Join-Path $root '.work\w25-reports\w25-elevated-refs-report.json' }
$chrix = Join-Path $RuntimeDir 'chrix.exe'
if (-not (Test-Path -LiteralPath $chrix)) { throw "Missing $chrix; build first via tools/chrix-build.ps1 -WithNetwork -Out .work/w25-runtime" }

$work = Join-Path $root '.work\w25-refs-verify'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$mountPoint = Join-Path $work 'refs-mnt'
$vhdx = if ($ExistingVhdx) { (Resolve-Path $ExistingVhdx).Path } else { Join-Path $work 'temp-chrix-refs.vhdx' }
$createdTemp = -not [bool]$ExistingVhdx

if ($createdTemp -and (Test-Path -LiteralPath $vhdx)) {
    try { & $chrix setup-admin --apply --detach-devdrive $vhdx | Out-Null } catch {}
    Remove-Item -LiteralPath $vhdx -Force -ErrorAction SilentlyContinue
}
if (Test-Path -LiteralPath $mountPoint) {
    Remove-Item -LiteralPath $mountPoint -Recurse -Force -ErrorAction SilentlyContinue
}

try {
    if ($ExistingVhdx) {
        Write-Host "[W2.5] Attaching existing VHDX (no format): $vhdx"
        $resJson = & $chrix setup-admin --apply --attach-existing $vhdx --mount $mountPoint
    } else {
        Write-Host "[W2.5] Creating temporary ${TempSizeGiB} GiB ReFS VHDX via chrix setup-admin: $vhdx"
        $resJson = & $chrix setup-admin --apply --devdrive --vhdx $vhdx --size-gb $TempSizeGiB --mount $mountPoint
    }
    if ($LASTEXITCODE -ne 0) { throw "setup-admin failed: $resJson" }
    $res = $resJson | ConvertFrom-Json
    $refsDir = $res.receipt.DevDriveMountPath
    if (-not $refsDir -or -not (Test-Path -LiteralPath $refsDir)) { $refsDir = $mountPoint }
    $benchDir = Join-Path $refsDir 'chrix-w25-refs-bench'
    New-Item -ItemType Directory -Force -Path $benchDir | Out-Null

    Write-Host "[W2.5] Running full W2.5 elevated + real ReFS block-clone gate on: $benchDir"
    & python -B -u (Join-Path $root 'tests\admin-tier\w25_admin_tier_test.py') `
        --runtime $RuntimeDir `
        --assets $AssetsManifest `
        --refs-dir $benchDir `
        --out $OutReport
    if ($LASTEXITCODE -ne 0) { throw "w25_admin_tier_test.py failed with rc=$LASTEXITCODE" }
    Write-Host "[W2.5] PASS! Report saved to: $OutReport"
}
finally {
    if (-not $KeepMounted) {
        Write-Host "[W2.5] Detaching VHDX cleanly: $vhdx"
        try { & $chrix setup-admin --apply --detach-devdrive $vhdx | Out-Null } catch { Write-Warning $_ }
        if ($createdTemp) {
            Remove-Item -LiteralPath $vhdx -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $mountPoint -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
