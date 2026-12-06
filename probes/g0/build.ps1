param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
$out = (Resolve-Path -LiteralPath $Out).Path
if ([Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') { throw 'Use Windows x64 PowerShell.' }
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw 'VS x64 C++ tools are required.' }
& (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
Push-Location -LiteralPath $out
try {
    & python (Join-Path $PSScriptRoot 'entry/images.py') $out prelink; if($LASTEXITCODE){throw 'prelink inspection'}
    & ml64.exe /nologo /c /Zi /Focanaries.obj (Join-Path $PSScriptRoot 'entry/canaries.asm'); if($LASTEXITCODE){throw 'ml64'}
    & cl.exe /nologo /std:c11 /W4 /WX /O2 /Zi /MT /guard:cf /LD (Join-Path $PSScriptRoot 'entry/boundary.c') canaries.obj bridge.obj leaf.obj /link /DEBUG:FULL /INCREMENTAL:NO /CETCOMPAT /OUT:g0_boundary.dll; if($LASTEXITCODE){throw 'boundary build'}
    & python (Join-Path $PSScriptRoot 'entry/images.py') $out; if($LASTEXITCODE){throw 'image inspection'}
    & cl.exe /nologo /std:c11 /W4 /WX /Od /Zi /MT /guard:cf /LD (Join-Path $PSScriptRoot 'fiber.c') dbghelp.lib advapi32.lib /link /DEBUG:FULL /INCREMENTAL:NO /CETCOMPAT /OUT:g0_fiber.dll; if($LASTEXITCODE){throw 'fiber build'}
    & dotnet build (Join-Path $PSScriptRoot 'managed/GateProbe.csproj') -c Release --artifacts-path (Join-Path $out 'obj') -o $out --nologo; if($LASTEXITCODE){throw 'managed build'}
    & cl.exe /nologo /W4 /WX /O2 /Zi /MT /EHsc /std:c++17 /guard:cf (Join-Path $PSScriptRoot 'sandbox.cpp') userenv.lib advapi32.lib ws2_32.lib /link /DEBUG:FULL /INCREMENTAL:NO /CETCOMPAT /OUT:g0_broker.exe; if($LASTEXITCODE){throw 'broker build'}
} finally { Pop-Location }
