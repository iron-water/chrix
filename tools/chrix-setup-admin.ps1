# SPDX-License-Identifier: GPL-2.0-or-later
<#
.SYNOPSIS
    Chrix W2.5 Path 1A one-time administrator setup wrapper.
.DESCRIPTION
    Shows current HostCapabilities, previews the exact 1A actions in --dry-run mode,
    and invokes 'chrix.exe setup-admin --apply' only when run from an elevated session.
    Never attempts to bypass UAC or modify system policies silently.
#>
[CmdletBinding()]
param(
    [string]$ChrixExe,
    [switch]$Apply,
    [switch]$All,
    [switch]$DevDrive,
    [string]$VhdxPath,
    [string]$AttachExistingVhdx,
    [string]$DetachVhdx,
    [int]$SizeGiB = 16,
    [string]$MountTarget,
    [switch]$EnableProjFs,
    [switch]$DefenderExclusions,
    [switch]$GrantLargePages,
    [switch]$GrantSymlink,
    [switch]$GrantPriority,
    [switch]$GrantManageVolume,
    [switch]$NoAutoMount,
    [string]$TargetUser,
    [string]$HomeDir
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (-not $ChrixExe) {
    $candidates = @(
        (Join-Path $root '.work\wave0-20261209\runtime\chrix.exe'),
        (Join-Path $root '.work\product\chrix.exe'),
        (Join-Path $root 'product\bin\Release\net11.0\chrix.exe')
    )
    $ChrixExe = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
}
if (-not $ChrixExe -or -not (Test-Path -LiteralPath $ChrixExe)) {
    throw "chrix.exe not found; build first with tools/chrix-build.ps1 or pass -ChrixExe"
}

$hasAction = $All -or $DevDrive -or [bool]$AttachExistingVhdx -or [bool]$DetachVhdx -or $EnableProjFs -or $DefenderExclusions -or $GrantLargePages -or $GrantSymlink -or $GrantPriority -or $GrantManageVolume
if (-not $hasAction) {
    & $ChrixExe setup-admin --status
    exit $LASTEXITCODE
}

$cliArgs = @('setup-admin')
if ($Apply) { $cliArgs += '--apply' } else { $cliArgs += '--dry-run' }
if ($All) {
    $DevDrive = $true; $EnableProjFs = $true; $DefenderExclusions = $true
    $GrantLargePages = $true; $GrantSymlink = $true; $GrantPriority = $true
}
if ($DevDrive) {
    $cliArgs += '--devdrive'
    if ($SizeGiB -gt 0) { $cliArgs += @('--size-gb', "$SizeGiB") }
}
if ($NoAutoMount) { $cliArgs += '--no-auto-mount' }
if ($VhdxPath) { $cliArgs += @('--vhdx', $VhdxPath) }
if ($AttachExistingVhdx) { $cliArgs += @('--attach-existing', $AttachExistingVhdx) }
if ($DetachVhdx) { $cliArgs += @('--detach-devdrive', $DetachVhdx) }
if ($MountTarget) { $cliArgs += @('--mount', $MountTarget) }
if ($EnableProjFs) { $cliArgs += '--enable-projfs' }
if ($DefenderExclusions) { $cliArgs += '--defender-exclusions' }
if ($GrantLargePages) { $cliArgs += '--grant-large-pages' }
if ($GrantSymlink) { $cliArgs += '--grant-symlink' }
if ($GrantPriority) { $cliArgs += '--grant-priority' }
if ($GrantManageVolume) { $cliArgs += '--grant-manage-volume' }
if ($TargetUser) { $cliArgs += @('--user', $TargetUser) }
if ($HomeDir) { $cliArgs += @('--home', $HomeDir) }

& $ChrixExe @cliArgs
exit $LASTEXITCODE
