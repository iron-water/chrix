param([switch]$WithNetwork,[string]$Out)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if(!$Out){$Out=Join-Path $root '.work/product'}
$out=[IO.Directory]::CreateDirectory($Out).FullName
$worker=Join-Path $out 'worker'
& "$root/native/g3/build.ps1" -Out $worker
if($WithNetwork){Push-Location -LiteralPath "$root/native/g3/net";try{& go build -mod=readonly -trimpath -o "$worker/chrix-net.exe" .;if($LASTEXITCODE){throw 'network helper build'}}finally{Pop-Location}}
& dotnet build "$root/product/Chrix.csproj" -c Release --artifacts-path "$root/.work/product/obj/broker" -o $out --nologo
if($LASTEXITCODE){throw 'broker build'}
Copy-Item -LiteralPath "$worker/chrix-job.dll" -Destination (Join-Path $out 'chrix-job.dll') -Force
if(Test-Path -LiteralPath "$worker/projfsbridge.dll"){Copy-Item -LiteralPath "$worker/projfsbridge.dll" -Destination (Join-Path $out 'projfsbridge.dll') -Force}
if(Test-Path -LiteralPath "$worker/cfbridge.dll"){Copy-Item -LiteralPath "$worker/cfbridge.dll" -Destination (Join-Path $out 'cfbridge.dll') -Force}
