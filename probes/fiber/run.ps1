$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne 'Win32NT' -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64' -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') { throw 'Use x64 PowerShell on Windows x64.' }
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw 'Visual Studio C++ x64 build tools not found.' }
& (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
$out = [IO.Directory]::CreateDirectory((Join-Path $PSScriptRoot '..\..\.work\fiber')).FullName
Push-Location -LiteralPath $out
try {
    & cl.exe /nologo /W4 /WX /O2 /MT /LD (Join-Path $PSScriptRoot 'native.c') /link /CETCOMPAT /OUT:chrix_fiber_probe.dll
    if ($LASTEXITCODE) { throw "cl: $LASTEXITCODE" }
    & dotnet build (Join-Path $PSScriptRoot 'FiberProbe.csproj') -c Release --artifacts-path (Join-Path $out 'build') -o $out --nologo
    if ($LASTEXITCODE) { throw "dotnet build: $LASTEXITCODE" }
    $info = [Diagnostics.ProcessStartInfo]::new((Join-Path $out 'FiberProbe.exe'))
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $p = [Diagnostics.Process]::Start($info)
    try {
        if (-not $p.WaitForExit(15000)) { $p.Kill(); $p.WaitForExit(); throw 'Probe timed out.' }
        if ($p.ExitCode -ne 0) { throw "Probe exit: $($p.ExitCode)" }
    } finally { $p.Dispose() }
} finally { Pop-Location }
