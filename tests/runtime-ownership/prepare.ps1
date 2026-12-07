# SPDX-License-Identifier: GPL-2.0-or-later
# Development host only. Preserve the immutable R1 bundle; all deliverables go in a NEW root.
param([Parameter(Mandatory)][string]$SourceBundle,[Parameter(Mandatory)][string]$ExpectedInventorySha256,
      [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$b=(Resolve-Path -LiteralPath $SourceBundle).Path
if ((Get-FileHash -LiteralPath (Join-Path $b 'inventory.json')).Hash -ne $ExpectedInventorySha256) {throw 'input inventory not pinned'}
& python (Join-Path $root 'tools/chrix-bundle.py') verify $b
if ($LASTEXITCODE) {throw 'input verification failed'}
$d=[IO.Path]::GetFullPath($Out)
if ($d.StartsWith($b.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)) {throw 'output inside input'}
$null=New-Item -ItemType Directory -Path $d -ErrorAction Stop
$native=Join-Path $d 'native'; $inputs=Join-Path $d 'inputs'
& (Join-Path $root 'native/g3/build.ps1') -Out $native
foreach ($n in @('worker/chrix-device-shim.dll','worker/chrix-kernel.dll','worker/chrix-net.exe','x64/chrix-kernel.dll',
    'assets/virtio.cpio','assets/ubuntu.squashfs','assets/blank-overlay.ext4','notices/upstream.txt',
    'notices/worker/build-inputs.txt','notices/worker/kernel.config','notices/x64/build-inputs.txt','notices/x64/kernel.config')) {
    $target=Join-Path $inputs $n
    $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
    [IO.File]::Copy((Join-Path $b $n),$target)
}
[IO.File]::Copy((Join-Path $native 'chrix-job.dll'),(Join-Path $inputs 'chrix-job.dll'))
$nuget=((dotnet nuget locals global-packages --list) -split ': ',2)[1].Trim(); $cache=go env GOMODCACHE
& python (Join-Path $root 'tools/chrix-bundle.py') assemble (Join-Path $d 'bundle') --inputs $inputs --nuget-packages $nuget --go-cache $cache
if($LASTEXITCODE){throw 'bundle assembly failed'}
(Get-FileHash -LiteralPath (Join-Path $d 'bundle/inventory.json')).Hash.ToLowerInvariant()
