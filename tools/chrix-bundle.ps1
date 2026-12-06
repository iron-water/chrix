param([string]$Out,[string]$RuntimeVersion='10.0.13')
$ErrorActionPreference='Stop'
$r=(Resolve-Path "$PSScriptRoot/..").Path
if(!$Out){$Out=Join-Path $r '.work/chrix-internal'}
if(Test-Path -LiteralPath $Out){throw 'Choose a NEW package directory; this build does not replace packages.'}
$dir=[IO.Directory]::CreateDirectory($Out).FullName
foreach($item in @(@('product/Chrix.csproj',$dir,'cli'),@('native/g3/managed/Chrix.Worker.csproj',"$dir/worker",'worker'))){
    & dotnet publish "$r/$($item[0])" -c Release -r win-x64 --self-contained true "-p:RuntimeFrameworkVersion=$RuntimeVersion" -p:PublishSingleFile=true -p:DebugType=None --artifacts-path "$r/.work/product/obj/bundle-$($item[2])" -o $item[1] --nologo
    if($LASTEXITCODE){throw 'self-contained publish failed'}
}
& python "$PSScriptRoot/chrix-bundle.py" assemble $dir $RuntimeVersion
if($LASTEXITCODE){throw 'incomplete development package'}
