param([string]$Out)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
if(!$Out){$Out=Join-Path $root '.work/g2/worker'}
$out=[IO.Directory]::CreateDirectory($Out).FullName
$vswhere="${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs=& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if(!$vs){throw 'Missing VS x64 tools'}
& (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
& python "$PSScriptRoot/bridge/prepare-shim.py" $root $out; if($LASTEXITCODE){throw 'shim preparation failed'}
Push-Location -LiteralPath $out
try{
    & cl.exe /nologo /std:c11 /W4 /WX /O2 /Zi /MT /guard:cf /LD g2shim.c bcrypt.lib /link /DEBUG:FULL /INCREMENTAL:NO /CETCOMPAT /OUT:chrix-g2-shim.dll
    if($LASTEXITCODE){throw 'shim build failed'}
    & dotnet build "$PSScriptRoot/managed/Chrix.G2.csproj" -c Release --artifacts-path "$root/.work/g2/obj" -o $out --nologo
    if($LASTEXITCODE){throw 'C# build failed'}
}finally{Pop-Location}
