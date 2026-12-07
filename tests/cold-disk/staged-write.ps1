# SPDX-License-Identifier: GPL-2.0-or-later
# Exercise the built assembly's shared publisher with a deterministic faulty disk writer.
# No race, production fault switch, old inventory edit, or physical disk exhaustion.
param([string]$AssemblyPath, [string]$SnapshotDir)
$ErrorActionPreference = 'Stop'
$asm = [Reflection.Assembly]::LoadFrom($AssemblyPath)
$publish = $asm.GetType('Chrix.Product.Workspace', $true).GetMethod('PublishColdDisk', [Reflection.BindingFlags]'NonPublic,Static')
$header = [IO.File]::ReadAllText((Join-Path $SnapshotDir 'snapshot.json'))
$record = [Text.Json.JsonSerializer]::Deserialize($header, $asm.GetType('Chrix.Product.Snapshot', $true))
$bytes = [IO.File]::ReadAllBytes((Join-Path $SnapshotDir 'overlay.ext4'))
if ($bytes.Length -ne 4096) { throw 'expected the small test-only disk' }
$cases = [ordered]@{short='staged disk length mismatch'; wrong='staged disk digest mismatch'; io='injected write failure'; budget='insufficient cold-disk space'}
foreach ($key in $cases.Keys) {
    $script:wrote = $false
    [Action[IO.FileStream]]$writer = { param($disk)
        $script:wrote = $true
        $disk.Write($bytes, 0, $bytes.Length - 1)
        if ($key -eq 'wrong') { $disk.WriteByte($bytes[-1] -bxor 1) }
        if ($key -eq 'io') { throw [IO.IOException]::new('injected write failure') }
    }
    if ($key -eq 'budget') { $env:CHRIX_COLD_SPACE_BUDGET_BYTES = '0' }
    $message = ''
    try { $publish.Invoke($null, @('probe', $record, $true, $writer)) }
    catch { $message = $_.Exception.GetBaseException().Message }
    if (!$message.Contains($cases[$key]) -or $script:wrote -ne ($key -ne 'budget')) { throw "Unexpected result for ${key}: $message (writer=$script:wrote)" }
    if ((Test-Path -LiteralPath (Join-Path $env:CHRIX_HOME 'probe')) -or (Get-ChildItem -LiteralPath $env:CHRIX_HOME -Force -Filter '.creating-*')) { throw 'leaked stage or destination' }
}
Write-Output 'PASS publisher: short/wrong target bytes and partial I/O failure rolled back; low budget never invoked the writer'
