param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference='Stop'
$out=[IO.Directory]::CreateDirectory($Out).FullName
$vswhere="${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs=& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if(!$vs){throw 'Missing VS x64 tools'}
& (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
Push-Location -LiteralPath $out
try {
    & cl.exe /nologo /std:c11 /W4 /WX /O2 /Zi /MT /guard:cf /LD (Join-Path $PSScriptRoot 'winshim.c') bcrypt.lib /link /DEBUG:FULL /INCREMENTAL:NO /CETCOMPAT /OUT:chrix-g1-shim.dll
    if($LASTEXITCODE){throw 'native shim build failed'}
    & dotnet build (Join-Path $PSScriptRoot 'worker/Chrix.G1.csproj') -c Release --artifacts-path (Join-Path $out 'obj') -o $out --nologo
    if($LASTEXITCODE){throw 'managed host build failed'}
}finally {Pop-Location}
