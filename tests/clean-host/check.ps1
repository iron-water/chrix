# SPDX-License-Identifier: GPL-2.0-or-later
# Development-only negative controls + optional real offline smoke. Requires no Python or SDK.
param([Parameter(Mandatory)][string]$Bundle,[Parameter(Mandatory)][string]$ExpectedInventorySha256,
      [Parameter(Mandatory)][string]$Out,[switch]$Smoke)
$ErrorActionPreference='Stop';$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).ProviderPath
$scriptPath=Join-Path $root 'tools/chrix-clean-host.ps1'; $b=(Resolve-Path -LiteralPath $Bundle).ProviderPath
$parent=[IO.Path]::GetFullPath($Out)
if($parent.StartsWith($b.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase) -or $parent -eq $b){throw 'test output inside package'}
$null=New-Item -ItemType Directory -Path $parent -ErrorAction Stop
$shell=Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
function Check([int]$rc,[string]$pin,[string[]]$runArgs,[string]$source=$b){
    $outText=(& $shell -NoLogo -NoProfile -NonInteractive -File $scriptPath -Bundle $source -ExpectedInventorySha256 $pin @runArgs | Out-String)
    if($LASTEXITCODE -ne $rc){throw "unexpected exit $LASTEXITCODE (wanted $rc): $outText"}
    return (ConvertFrom-Json $outText)
}
$pre=Check 0 $ExpectedInventorySha256 @('-Mode','Preflight')
if($pre.cleanHostPassed -or $pre.offlineSmokePassed -or !$pre.package.rootSha256 -or $pre.package.files -lt 1){throw 'preflight ran or certified the guest'}
$bad='0'*64; if($bad -eq $ExpectedInventorySha256){$bad='1'*64}
$out1=Join-Path $parent 'not-created'; $r=Check 1 $bad @('-Mode','Run','-DevelopmentSmoke','-Out',$out1)
if($r.cleanHostPassed -or $r.reason -ne 'inventory pin mismatch' -or (Test-Path -LiteralPath $out1)){throw 'bad external pin admitted'}
# Pin is right but a file in the deliberately incomplete fixture is wrong. No CLI is executed.
$broken=Join-Path $parent 'unusable input'; $null=New-Item -ItemType Directory -Path $broken
[IO.File]::Copy((Join-Path $b 'inventory.json'),(Join-Path $broken 'inventory.json')); [IO.File]::WriteAllText((Join-Path $broken 'chrix.exe'),'not executable')
$r=Check 1 $ExpectedInventorySha256 @('-Mode','Run','-DevelopmentSmoke','-Out',$out1) $broken
if($r.reason -ne 'package file mismatch' -or (Test-Path -LiteralPath $out1)){throw 'changed CLI passed file inventory'}
$r=Check 2 $ExpectedInventorySha256 @('-Mode','Run','-Out',$out1)
if($r.verdict -ne 'qualification-refused' -or $r.cleanHostPassed -or (Test-Path -LiteralPath $out1)){throw 'unqualified run made output or passed'}
Write-Output ('PASS read-only preflight; pin/content failures and unattested strict run make no instance; blockers: '+($pre.blockers -join ','))
if($Smoke){
    $dev=Join-Path $parent 'offline smoke'; $r=Check 0 $ExpectedInventorySha256 @('-Mode','Run','-DevelopmentSmoke','-Out',$dev)
    if($r.verdict -ne 'development-smoke-only' -or $r.cleanHostPassed -or !$r.offlineSmokePassed -or $r.pid1 -cne '/usr/lib/systemd/systemd' -or $r.stopExit -ne 0 -or $r.brokerExit -ne 0 -or $r.brokerStillRunning){throw 'incorrect smoke result'}
    $saved=Get-FileHash -LiteralPath (Join-Path $dev 'result.json');$r=Check 1 $ExpectedInventorySha256 @('-Mode','Run','-DevelopmentSmoke','-Out',$dev)
    if($r.reason -ne 'refusing output path' -or $saved.Hash -ne (Get-FileHash -LiteralPath (Join-Path $dev 'result.json')).Hash){throw 'existing result replaced'}
    Write-Output 'PASS real offline Ubuntu systemd, no eth0/9P, normal stop; not clean-host evidence; prior result unchanged'
}
