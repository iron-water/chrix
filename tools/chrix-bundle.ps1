<#
.SYNOPSIS
Assemble an internal-only Windows package offline, without replacing an existing directory.
.DESCRIPTION
InputDir contains prepared native binaries, guest assets and upstream notices (tests/public-build/inputs.md).
NugetPackages and GoCache are populated local package/module caches. No private docs checkout is used.
#>
param([string]$Out, [string]$InputDir, [string]$NugetPackages, [string]$GoCache,
      [string]$RuntimeVersion = '10.0.13')
$ErrorActionPreference = 'Stop'
if (!$Out) { $Out = Join-Path $PSScriptRoot '../.work/chrix-internal' }
$options = @('assemble', $Out, '--runtime-version', $RuntimeVersion)
if ($InputDir) { $options += @('--inputs', $InputDir) }
if ($NugetPackages) { $options += @('--nuget-packages', $NugetPackages) }
if ($GoCache) { $options += @('--go-cache', $GoCache) }
& python (Join-Path $PSScriptRoot 'chrix-bundle.py') @options
exit $LASTEXITCODE
