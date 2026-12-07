# SPDX-License-Identifier: GPL-2.0-or-later
$ErrorActionPreference = 'Stop'
$work = Join-Path $PSScriptRoot '../../.work/ninep'
$run = [IO.Directory]::CreateDirectory((Join-Path $work ('protocol-' + [guid]::NewGuid().ToString('N')))).FullName
$share = [IO.Directory]::CreateDirectory("$run/share").FullName
$outside = [IO.Directory]::CreateDirectory("$run/outside").FullName
[IO.File]::WriteAllText("$outside/witness", 'unchanged')
[IO.File]::WriteAllText("$share/regular", 'original')
[IO.File]::WriteAllText("$share/linked", 'two names')
$null = New-Item -ItemType Junction -Path "$share/junction" -Target $outside
$null = New-Item -ItemType HardLink -Path "$share/alias" -Target "$share/linked"
Write-Output "Protocol fixture: $run"
& dotnet run --project "$PSScriptRoot/Protocol.csproj" -c Release --artifacts-path "$work/obj" -- $run 2>&1 | Tee-Object -FilePath "$run/protocol.log"
if ($LASTEXITCODE -ne 0) { throw "9P protocol checks failed; see $run/protocol.log" }
