param([string]$Out)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
if(!$Out){$Out=Join-Path $root '.work/product/worker'}
$out=[IO.Directory]::CreateDirectory($Out).FullName
$vswhere="${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs=& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if(!$vs){throw 'Missing VS x64 tools'}
& (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
& python "$PSScriptRoot/build-worker.py" $root $out; if($LASTEXITCODE){throw 'shim preparation failed'}
Push-Location -LiteralPath $out
try{
    & cl.exe /nologo /std:c11 /W4 /WX /O2 /Zi /MT /guard:cf /LD g3shim.c bcrypt.lib /link /DEBUG:FULL /INCREMENTAL:NO /CETCOMPAT /OUT:chrix-device-shim.dll
    if($LASTEXITCODE){throw 'shim build failed'}
    & cl.exe /nologo /W4 /WX /O2 /Zi /MT /EHsc /std:c++17 /guard:cf /LD chrix-launch.cpp userenv.lib advapi32.lib ole32.lib /link /DEBUG:FULL /INCREMENTAL:NO /CETCOMPAT /OUT:chrix-job.dll
    if($LASTEXITCODE){throw 'isolated launcher build failed'}
    & dotnet build "$PSScriptRoot/managed/Chrix.Worker.csproj" -c Release --artifacts-path "$root/.work/product/obj/worker" -o $out --nologo
    if($LASTEXITCODE){throw 'managed device build failed'}
}finally{Pop-Location}
