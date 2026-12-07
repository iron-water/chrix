# SPDX-License-Identifier: GPL-2.0-or-later
# Windows PowerShell 5.1, standard user. Preflight is read-only and never executes the bundle.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Preflight','Run')][string]$Mode,
      [Parameter(Mandatory)][string]$Bundle,
      [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedInventorySha256,
      [string]$Out, [switch]$IndependentOfflineHost, [switch]$DevelopmentSmoke)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2

function LocalPath([string]$Path) {
    $full=[IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path))
    if ($full -notmatch '^[A-Za-z]:\\' -or ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))).DriveType -notin @('Fixed','Removable')) {throw 'local volume required'}
    return $full
}
function NoLinks([string]$Path) {
    for ($p=[IO.Path]::GetFullPath($Path); $p; $p=[IO.Path]::GetDirectoryName($p)) {
        if (([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'linked path' }
    }
}
function Digest([string]$Path) { (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant() }
function BundleEvidence([string]$Root) {
    NoLinks $Root
    $inv=Join-Path $Root 'inventory.json'; NoLinks $inv
    if ((Get-Item -LiteralPath $inv).Length -gt 1MB) { throw 'oversized inventory' }
    $bytes=[IO.File]::ReadAllBytes($inv); $algorithm=[Security.Cryptography.SHA256]::Create()
    try { $pin=([BitConverter]::ToString($algorithm.ComputeHash($bytes))).Replace('-','').ToLowerInvariant() } finally { $algorithm.Dispose() }
    if ($pin -ne $ExpectedInventorySha256) { throw 'inventory pin mismatch' }
    $entries=(ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($bytes))).PSObject.Properties
    $wanted=@{}
    foreach ($entry in $entries) {
        $n=$entry.Name
        if ($n -notmatch '^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$' -or ($n.Split('/') | Where-Object {$_ -in @('.','..') -or $_.EndsWith('.')}) -or
                $n -eq 'inventory.json' -or $wanted.ContainsKey($n) -or $entry.Value -notmatch '^[a-f0-9]{64}$') { throw 'invalid inventory entry' }
        $wanted.Add($n,$entry.Value)
    }
    # Walk one ordinary directory at a time. Do not follow links or allow unlisted sidecars.
    $dirs=New-Object 'System.Collections.Generic.Stack[string]'; $dirs.Push($Root); $count=0
    while ($dirs.Count) {
        foreach ($f in Get-ChildItem -LiteralPath $dirs.Pop() -Force) {
            if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'linked package entry' }
            if ($f.PSIsContainer) { $dirs.Push($f.FullName); continue }
            $name=$f.FullName.Substring($Root.Length+1).Replace('\','/')
            if ($name -eq 'inventory.json') { continue }
            if (!$wanted.ContainsKey($name) -or (Digest $f.FullName) -ne $wanted[$name]) { throw 'package file mismatch' }
            $count++
        }
    }
    if ($count -ne $wanted.Count) { throw 'missing files' }
    foreach ($n in @('chrix.exe','chrix-job.dll','worker/Chrix.Worker.exe','worker/self-contained-v1','worker/chrix-kernel.dll','assets/manifest.json','COPYING','notices/upstream.txt')) {
        if (!$wanted.ContainsKey($n)) { throw 'missing required component' }
    }
    $a=ConvertFrom-Json ([IO.File]::ReadAllText((Join-Path $Root 'assets/manifest.json')))
    if ($a.Version -ne 1) { throw 'unknown assets version' }
    foreach ($k in 'Root','Blank','Initrd') {
        $n=[string]$a.$k; $hash=$k+'Sha'
        if ($n -notmatch '^[a-zA-Z0-9_-][a-zA-Z0-9._-]*$' -or !$wanted.ContainsKey("assets/$n") -or $wanted["assets/$n"] -ne $a.$hash) { throw 'asset digest mismatch' }
    }
    [ordered]@{inventorySha256=$pin; files=$count; rootSha256=$a.RootSha; cliSha256=$wanted['chrix.exe']; workerSha256=$wanted['worker/Chrix.Worker.exe']}
}

function DotnetSdk {
    $roots=@("$env:ProgramFiles\dotnet", "${env:ProgramFiles(x86)}\dotnet", "$env:USERPROFILE\.dotnet", $env:DOTNET_ROOT, ${env:DOTNET_ROOT(x86)}, $env:DOTNET_ROOT_X64, $env:DOTNET_ROOT_X86, $env:DOTNET_ROOT_ARM64)
    foreach ($arch in 'x64','x86','arm64') {
        foreach ($base in 'HKLM:\SOFTWARE\dotnet','HKLM:\SOFTWARE\WOW6432Node\dotnet') {
            $key="$base\Setup\InstalledVersions\$arch"
            if (Test-Path -LiteralPath $key) { $prop=(Get-ItemProperty -LiteralPath $key).PSObject.Properties['InstallLocation']; if($prop){$roots+=$prop.Value} }
        }
    }
    foreach ($cmd in @(Get-Command dotnet.exe -CommandType Application -All -ErrorAction SilentlyContinue)) { $roots+=[IO.Path]::GetDirectoryName($cmd.Source) }
    foreach ($r in $roots) { if ($r) { $s=Join-Path $r 'sdk'; if ([IO.Directory]::Exists($s) -and @(Get-ChildItem -LiteralPath $s -Directory -Force).Count) {return 'present'} } }
    'not-detected'
}
function WinSdk {
    $roots=@("${env:ProgramFiles(x86)}\Windows Kits\10", "$env:ProgramFiles\Windows Kits\10", $env:WindowsSdkDir)
    foreach ($base in 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Kits\Installed Roots') {
        if (Test-Path -LiteralPath $base) { $obj=Get-ItemProperty -LiteralPath $base; $roots+=@($obj.PSObject.Properties | Where-Object Name -Like 'KitsRoot*' | ForEach-Object Value) }
    }
    foreach ($r in $roots) { if ($r) { $s=Join-Path $r 'Include'; if ([IO.Directory]::Exists($s) -and @(Get-ChildItem -LiteralPath $s -Directory -Force).Count) {return 'present'} } }
    'not-detected'
}
function HostEvidence {
    $e=[ordered]@{workstationBuild='unknown';nativeArch='unknown';nonElevated='unknown';hypervisor='unknown';firmwareVirtualization='unknown';wslAndVmFeatures='unknown';dotnetSdk='unknown';windowsSdk='unknown';nodeOnPath='unknown'}
    try { $os=Get-CimInstance Win32_OperatingSystem -Property ProductType,BuildNumber; if ($os.ProductType -eq 1) {$e.workstationBuild=[int]$os.BuildNumber} else {$e.workstationBuild='not-workstation'} } catch {}
    try { $cpu=@(Get-CimInstance Win32_Processor -Property Architecture,VirtualizationFirmwareEnabled); if ($cpu.Count) {
        $arch=@($cpu | ForEach-Object Architecture | Sort-Object -Unique); if ($arch.Count -eq 1 -and $null -ne $arch[0]) {$e.nativeArch=if ($arch[0] -eq 9) {'x64'} else {'not-x64'}}
        if (@($cpu | Where-Object {$_.VirtualizationFirmwareEnabled -eq $true}).Count) {$e.firmwareVirtualization='enabled'}
        elseif (@($cpu | Where-Object {$_.VirtualizationFirmwareEnabled -isnot [bool]}).Count -eq 0) {$e.firmwareVirtualization='disabled'}
    } } catch {}
    try { $h=(Get-CimInstance Win32_ComputerSystem -Property HypervisorPresent).HypervisorPresent; if ($h -is [bool]) {$e.hypervisor=if($h){'present'}else{'absent'}} } catch {}
    try { $id=[Security.Principal.WindowsIdentity]::GetCurrent(); try { $pr=New-Object Security.Principal.WindowsPrincipal $id; $e.nonElevated=!$pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } finally { $id.Dispose() } } catch {}
    try { $features=@(Get-CimInstance Win32_OptionalFeature -Filter "Name='VirtualMachinePlatform' OR Name='Microsoft-Windows-Subsystem-Linux' OR Name='Microsoft-Hyper-V-All'");
        if (@($features | Where-Object {$_.InstallState -eq 1}).Count) {$e.wslAndVmFeatures='enabled'}
        elseif ($features.Count -and @($features | Where-Object {$_.InstallState -notin @(2,3)}).Count -eq 0) {$e.wslAndVmFeatures='not-enabled'}
    } catch {}
    try {$e.dotnetSdk=DotnetSdk} catch {}; try {$e.windowsSdk=WinSdk} catch {}
    try {$e.nodeOnPath=if(Get-Command node.exe -CommandType Application -ErrorAction SilentlyContinue){'present'}else{'not-detected'}} catch {}
    $e
}

# Only fixed CLI argument strings below. No shell, system policy change, downloads or user-profile edits.
function StartCli([string]$Arguments) {
    $i=New-Object Diagnostics.ProcessStartInfo; $i.FileName=Join-Path $bundlePath 'chrix.exe'; $i.Arguments=$Arguments; $i.WorkingDirectory=$work
    $i.UseShellExecute=$false; $i.CreateNoWindow=$true; $i.RedirectStandardInput=$true; $i.RedirectStandardOutput=$true; $i.RedirectStandardError=$true
    $i.EnvironmentVariables['CHRIX_HOME']=Join-Path $work 'home'; $i.EnvironmentVariables['CHRIX_ASSETS']=Join-Path $bundlePath 'assets/manifest.json'; $i.EnvironmentVariables['CHRIX_RUNTIME']=Join-Path $bundlePath 'worker'
    $i.EnvironmentVariables['TEMP']=$scratch; $i.EnvironmentVariables['TMP']=$scratch
    $p=[Diagnostics.Process]::Start($i); $p.StandardInput.Close(); return $p
}
function CallCli([string]$Arguments,[int]$Seconds) {
    $p=StartCli $Arguments
    try {
        $stdout=$p.StandardOutput.ReadToEndAsync(); $stderr=$p.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
        if (!$p.WaitForExit(1000*$Seconds)) { $p.Kill(); $p.WaitForExit(); throw 'test CLI request timed out' } # this request, not the broker
        $stderr.GetAwaiter().GetResult() | Out-Null
        return [pscustomobject]@{exit=$p.ExitCode; text=$stdout.GetAwaiter().GetResult()}
    } finally { $p.Dispose() }
}

$report=[ordered]@{schema=1; mode=$Mode; cleanHostPassed=$false; offlineSmokePassed=$false; verdict='error'; phase='package'}
$work=$null; $broker=$null; $exitCode=1
try {
    if (($Mode -eq 'Preflight' -and ($Out -or $DevelopmentSmoke)) -or ($DevelopmentSmoke -and $IndependentOfflineHost)) { throw 'invalid use of mode switches' }
    $bundlePath=(LocalPath $Bundle).TrimEnd('\')
    $report.package=BundleEvidence $bundlePath
    $report.phase='host-signals'; $e=HostEvidence; $report.host=$e; $block=@()
    if ($e.workstationBuild -isnot [int] -or $e.workstationBuild -lt 22000) {$block+='Windows11Workstation'}
    if ($e.nativeArch -ne 'x64' -or ![Environment]::Is64BitProcess) {$block+='WindowsX64'}
    if ($e.nonElevated -isnot [bool] -or !$e.nonElevated) {$block+='NonElevatedToken'}
    if ($e.hypervisor -ne 'absent') {$block+='HypervisorAbsent'}
    if ($e.firmwareVirtualization -ne 'disabled') {$block+='FirmwareVirtualizationDisabled'}
    if ($e.wslAndVmFeatures -ne 'not-enabled') {$block+='WslVmFeaturesDisabled'}
    if ($e.dotnetSdk -ne 'not-detected') {$block+='NoDotnetSDK'}; if ($e.windowsSdk -ne 'not-detected') {$block+='NoWindowsSDK'}
    if ($e.nodeOnPath -ne 'not-detected') {$block+='NoNodeOnPath'}
    $report.blockers=@($block); $report.independentOfflineAttested=[bool]$IndependentOfflineHost
    $qualified=($block.Count -eq 0 -and $IndependentOfflineHost)
    if ($Mode -eq 'Preflight') {
        $report.verdict=if($block.Count){'ineligible-or-unknown'}elseif(!$IndependentOfflineHost){'needs-operator-attestation'}else{'eligible-not-booted'}; $exitCode=0
    } elseif ((!$qualified -and !$DevelopmentSmoke) -or 'NonElevatedToken' -in $block -or 'WindowsX64' -in $block -or 'Windows11Workstation' -in $block) {
        $report.verdict='qualification-refused'; $exitCode=2 # do not even create the output directory
    } else {
        if (!$Out) { throw 'Run requires NEW output directory' }; $report.phase='new-output'
        $dest=(LocalPath $Out).TrimEnd('\'); $parent=[IO.Path]::GetDirectoryName($dest); NoLinks $parent
        if ($dest -eq $bundlePath -or $dest.StartsWith($bundlePath+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $dest)) {throw 'refusing output path'}
        $new=Join-Path $parent ('.chrix-check-'+[Guid]::NewGuid().ToString('N')); $null=New-Item -ItemType Directory -Path $new
        try {[IO.Directory]::Move($new,$dest)} catch {[IO.Directory]::Delete($new,$false); throw}; $work=$dest
        $scratch=Join-Path $work 'temp'; $null=[IO.Directory]::CreateDirectory($scratch)
        $report.phase='create'; $r=CallCli 'create offline-check restricted --offline' 90; $report.createExit=$r.exit
        if ($r.exit -ne 0) {throw 'create failed'}
        $report.phase='start'; $broker=StartCli 'start offline-check jit'; $stdout=$broker.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null); $stderr=$broker.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
        $clock=[Diagnostics.Stopwatch]::StartNew(); $ok=$false
        while (!$broker.HasExited -and $clock.Elapsed.TotalSeconds -lt 350) {
            $r=CallCli 'exec offline-check "printf READY" --timeout 4' 22
            if ($r.exit -eq 0 -and $r.text -ceq 'READY') {$ok=$true;break}; Start-Sleep -Milliseconds 500
        }
        if (!$ok) {throw 'readiness deadline'}
        $report.phase='guest'; $r=CallCli 'exec offline-check "readlink /proc/1/exe" --timeout 15' 40; $report.execExit=$r.exit
        if ($r.exit -ne 0 -or $r.text.Trim() -cne '/usr/lib/systemd/systemd') {throw 'not systemd'}; $report.pid1=$r.text.Trim()
        $r=CallCli 'exec offline-check "test ! -e /sys/class/net/eth0 && ! grep -qw 9p /proc/mounts && . /etc/os-release && test x$ID = xubuntu && test x$VERSION_ID = x26.04 && printf OK" --timeout 15' 40
        if ($r.exit -ne 0 -or $r.text -cne 'OK') {throw 'offline Ubuntu check failed'}; $report.guest='Ubuntu 26.04; eth0 absent'
        $report.phase='stop'; $r=CallCli 'stop offline-check' 235; $report.stopExit=$r.exit
        if ($r.exit -ne 0 -or !$broker.WaitForExit(25000)) {throw 'stop failed'}; $report.brokerExit=$broker.ExitCode
        if ($broker.ExitCode -ne 0) {throw 'broker failed'}
        $report.offlineSmokePassed=$true; $report.cleanHostPassed=[bool]($qualified -and !$DevelopmentSmoke)
        $report.verdict=if($report.cleanHostPassed){'clean-host-pass'}else{'development-smoke-only'}; $exitCode=0; $report.phase='complete'
    }
} catch {
    $report.verdict='error'; $exitCode=1
    # Only known constant diagnostics may be included: no system/user paths or raw process output.
    $known=@('inventory pin mismatch','linked path','local volume required','oversized inventory','invalid inventory entry','linked package entry','package file mismatch','missing files','missing required component','unknown assets version','asset digest mismatch','invalid use of mode switches','Run requires NEW output directory','refusing output path','create failed','readiness deadline','not systemd','offline Ubuntu check failed','stop failed','broker failed','test CLI request timed out')
    $msg=$_.Exception.GetBaseException().Message; $report.reason=if($known -ccontains $msg){$msg}else{'system or input error'}
}
finally {
    if ($null -ne $broker) {
        try { if (!$broker.HasExited) { $r=CallCli 'stop offline-check' 235; $report.recoveryStopExit=$r.exit; $null=$broker.WaitForExit(25000) }; $report.brokerStillRunning=(!$broker.HasExited) }
        catch { $report.brokerStillRunning=(!$broker.HasExited) } finally { $broker.Dispose() }
    }
}
$json=$report | ConvertTo-Json -Depth 5
if ($work) { [IO.File]::WriteAllText((Join-Path $work 'result.json'),$json+[Environment]::NewLine) }
Write-Output $json
exit $exitCode
