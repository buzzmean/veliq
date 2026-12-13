[CmdletBinding()]
param([ValidateSet('Prepare','ReplaceGui','Rollback','Commit','ResumeCommit','ResumeRollback')][string]$Action,
 [string]$AppDirectory,[string]$TransactionDirectory,[string]$DiagnosticFile,[string]$ErrorFile='',
 [string]$IncomingService='',[string]$OwnerProxyHelper='',
 [string]$IncomingGui='',[string]$IncomingGuiSha256='',[switch]$DeferGuiResume,[switch]$ResumeGuiInTray,[string]$SilentVersion='')
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if($PSVersionTable.PSEdition -eq 'Desktop'){
 $env:PSModulePath=[IO.Path]::Combine($PSHOME,'Modules')+';'+[Environment]::GetEnvironmentVariable('PSModulePath','Machine')
}
. (Join-Path $PSScriptRoot 'install-safety.ps1') -DiagnosticFile $DiagnosticFile -AppDirectory $AppDirectory
$app=[IO.Path]::GetFullPath($AppDirectory).TrimEnd('\')
$transaction=[IO.Path]::GetFullPath($TransactionDirectory).TrimEnd('\')
$serviceRoot=Join-Path $env:ProgramData 'VELIQ'
$recordPath=Join-Path $transaction 'transaction.json'
$names=@('VELIQ.exe','package.json','service','gui','tools','installer','public','driver')
$uninstallKey='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{E18D91DB-2E64-4405-A05E-AB15A4192318}_is1'
$regKey='HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{E18D91DB-2E64-4405-A05E-AB15A4192318}_is1'
if($Action -in @('Prepare','Rollback')){
 $shortcuts=@((Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'VELIQ.lnk'),(Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'VELIQ.lnk'))
}
function Assert-TransactionParents([string]$Path) {
 $current=$Path
 while($current){
  if(Test-Path -LiteralPath $current){
   if((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'INSTALL_REPARSE_POINT_REJECTED'}
  }
  $current=[IO.Path]::GetDirectoryName($current)
 }
}
function Assert-TransactionTree([string]$Path) {
 if(!(Test-Path -LiteralPath $Path)){return}
 $item=Get-Item -LiteralPath $Path -Force
 if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'INSTALL_REPARSE_POINT_REJECTED'}
 if($item.PSIsContainer){foreach($child in Get-ChildItem -LiteralPath $Path -Force){Assert-TransactionTree $child.FullName}}
}
# Inno may register unins001 even when an empty unins000.dat remains.
# Include inactive slots and optional language files, never a wildcard restore.
function Get-InnoSnapshotFiles([string]$Root) {
 if(!(Test-Path -LiteralPath $Root)){return}
 Assert-TransactionParents $Root
 foreach($file in Get-ChildItem -LiteralPath $Root -Force -ErrorAction Stop){
  if($file.Name -notmatch '\Aunins[0-9]{3}\.(exe|dat|msg)\z'){continue}
  if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.LinkType){throw 'INSTALL_INVALID_UNINSTALL_FILE'}
  $file
 }
}
function Save-InnoSnapshot([string]$Root,[string]$Destination,[string]$RegisteredCommand) {
 $items=@()
 foreach($file in Get-InnoSnapshotFiles $Root){
  $copy=Join-Path $Destination $file.Name
  $digest=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
  [IO.File]::Copy($file.FullName,$copy,$false)
  if((Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash -cne $digest){throw 'INSTALL_UNINSTALL_COPY_FAILED'}
  $items+=@{name=$file.Name;sha256=$digest}
 }
 if($RegisteredCommand){
  $name=Get-VeliqUninstallName $Root $RegisteredCommand
  foreach($required in $name,([IO.Path]::ChangeExtension($name,'dat'))){
   if(!(Test-Path -LiteralPath (Join-Path $Destination $required) -PathType Leaf) -or
      (Get-Item -LiteralPath (Join-Path $Destination $required)).Length -le 0){throw 'INSTALL_ACTIVE_UNINSTALL_PAIR_MISSING'}
  }
 }
 $items
}
function Assert-InnoSnapshot([string]$Snapshot,$Items) {
 $found=@(Get-InnoSnapshotFiles $Snapshot)
 if($found.Count -ne $Items.Count){throw 'INSTALL_UNINSTALL_COUNT_CHANGED'}
 $seen=@{}
 foreach($item in $Items){
  $name=[string]$item.name
  if($name -notmatch '\Aunins[0-9]{3}\.(exe|dat|msg)\z' -or $seen.ContainsKey($name)){throw 'INSTALL_INVALID_UNINSTALL_NAME'}
  $seen[$name]=$true
  if((Get-FileHash -LiteralPath (Join-Path $Snapshot $name) -Algorithm SHA256 -ErrorAction Stop).Hash -cne $item.sha256){throw 'INSTALL_UNINSTALL_HASH_CHANGED'}
 }
}
function Restore-InnoSnapshot([string]$Root,[string]$Snapshot,$Items) {
 Assert-InnoSnapshot $Snapshot $Items
 $null=Get-InnoSnapshotFiles $Root
 foreach($item in $Items){
  $dest=Join-Path $Root $item.name
  [IO.File]::Copy((Join-Path $Snapshot $item.name),$dest,$true)
  if((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash -cne $item.sha256){throw 'INSTALL_UNINSTALL_RESTORE_FAILED'}
 }
}
function Protect-TransactionDirectory([string]$Path) {
 [void][IO.Directory]::CreateDirectory($Path)
 $acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetAccessRuleProtection($true,$false)
 foreach($sid in @('S-1-5-18','S-1-5-32-544')){
  $identity=[Security.Principal.SecurityIdentifier]::new($sid)
  $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
 }
 Set-Acl -LiteralPath $Path -AclObject $acl
}
function Get-OwnedService {
 $scm=Get-CimInstance Win32_Service -Filter "Name='VELIQ'" -OperationTimeoutSec 5
 if(!$scm){return $null}
 $target=Join-Path $serviceRoot 'veliq-service.exe'
 if([string]$scm.PathName -notmatch '^"([^"]+)"' -or $Matches[1] -ine $target){throw 'INSTALL_FOREIGN_SERVICE_REFUSED'}
 return $scm
}
function Stop-OwnedGui {
 $paths=@((Join-Path $app 'VELIQ.exe'))
 if($env:LOCALAPPDATA){$paths+=Join-Path $env:LOCALAPPDATA 'Programs\VELIQ\VELIQ.exe'}
 $owners=@{}
 foreach($known in @($record.gui)){$owners[$known.sid+'-'+$known.session]=$known}
 foreach($process in @(Get-CimInstance Win32_Process -Filter "Name='VELIQ.exe' OR Name='NeExitLag.exe'" -OperationTimeoutSec 5)){
  if([string]$process.ExecutablePath -notin $paths){continue}
  $owner=Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid
  if($owner.ReturnValue -ne 0 -or !$owner.Sid){throw 'INSTALL_GUI_OWNER_UNAVAILABLE'}
  $key=$owner.Sid+'-'+$process.SessionId
  $owners[$key]=@{sid=$owner.Sid;session=$process.SessionId;path=$process.ExecutablePath}
  $record.gui=@($owners.Values);$record|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $recordPath -Encoding UTF8
  $pipe=[IO.Pipes.NamedPipeClientStream]::new('.','NeExitLag-activate-'+$key,[IO.Pipes.PipeDirection]::Out)
  try{$pipe.Connect(1500);$pipe.WriteByte(2)}catch{throw 'INSTALL_GUI_GRACEFUL_CLOSE_FAILED'}finally{$pipe.Dispose()}
  try{
   $native=[Diagnostics.Process]::GetProcessById([int]$process.ProcessId)
   try{if(!$native.WaitForExit(15000)){throw 'INSTALL_GUI_CLOSE_TIMEOUT'}}finally{$native.Dispose()}
  }catch [ArgumentException]{}
  Write-VeliqInstallDiagnostic 'GUI_STOPPED' @{pid=$process.ProcessId;path=$process.ExecutablePath}
 }
 # Owner-scoped recovery helpers should leave after their GUI. Never kill by name.
 foreach($process in @(Get-Process -Name veliq-service -ErrorAction SilentlyContinue)){
  try{
   if($process.Path -ieq (Join-Path $serviceRoot 'veliq-service.exe')){
    $scm=Get-OwnedService
    if($scm -and $process.Id -eq $scm.ProcessId){continue}
    $details=Get-CimInstance Win32_Process -Filter ('ProcessId='+$process.Id)
    if([string]$details.CommandLine -like '* -browser-policy-watchdog -config *'){continue}
    if(!$process.WaitForExit(15000)){throw 'INSTALL_RECOVERY_HELPER_CLOSE_TIMEOUT'}
   }
  }finally{$process.Dispose()}
 }
 return @($owners.Values)
}
function Replace-OwnedGui {
 if(!$IncomingGui -or $IncomingGuiSha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'INSTALL_GUI_SOURCE_INVALID'}
 Assert-TransactionParents $IncomingGui
 Assert-TransactionTree $IncomingGui
 $target=Join-Path $app 'VELIQ.exe'
 Assert-TransactionTree $target
 [void][IO.Directory]::CreateDirectory($app)
 if($SilentVersion){
  $null=Stop-OwnedGui
  Install-VeliqVerifiedFile $IncomingGui $target $IncomingGuiSha256
  return
 }
 $source=[IO.File]::Open($IncomingGui,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 $destination=$null;$sha=[Security.Cryptography.SHA256]::Create()
 try{
  $actual=([BitConverter]::ToString($sha.ComputeHash($source))).Replace('-','').ToLowerInvariant()
  if($actual -cne $IncomingGuiSha256){throw 'INSTALL_GUI_SOURCE_HASH_MISMATCH'}
  $source.Position=0
  $deadline=[DateTime]::UtcNow.AddSeconds(30);$attempts=0
  while(!$destination){
   try{$null=Stop-OwnedGui}
   catch{
    if($_.Exception.Message -cne 'INSTALL_GUI_GRACEFUL_CLOSE_FAILED' -or [DateTime]::UtcNow -ge $deadline){throw}
    Start-Sleep -Milliseconds 100;continue
   }
   try{$destination=[IO.File]::Open($target,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)}
   catch{
    $native=$_.Exception.HResult -band 65535
    Write-VeliqInstallDiagnostic 'GUI_COPY_WAIT' @{native_code=$native;attempt=$attempts}
    if($native -notin @(5,32,33) -or [DateTime]::UtcNow -ge $deadline){throw 'INSTALL_GUI_COPY_BUSY_OR_DENIED'}
    $attempts++;Start-Sleep -Milliseconds 100
   }
  }
  # Проверка и запись идут через один эксклюзивный дескриптор: новое
  # отображение старого/частично записанного EXE в этот момент невозможно.
  $destination.SetLength(0);$source.CopyTo($destination);$destination.Flush($true);$destination.Position=0
  $actual=([BitConverter]::ToString($sha.ComputeHash($destination))).Replace('-','').ToLowerInvariant()
  if($actual -cne $IncomingGuiSha256){throw 'INSTALL_GUI_COPY_HASH_MISMATCH'}
  Write-VeliqInstallDiagnostic 'GUI_REPLACED_EXCLUSIVE' @{sha256=$actual;attempts=$attempts}
 }finally{
  if($destination){$destination.Dispose()};$source.Dispose();$sha.Dispose()
 }
}
function Resume-OwnedGui($Record) {
 foreach($gui in @($Record.gui)){
  $path=Join-Path $app 'VELIQ.exe';if(!(Test-Path -LiteralPath $path)){$path=[string]$gui.path}
  if(!(Test-Path -LiteralPath $path)){throw 'INSTALL_GUI_RESTORE_MISSING'}
  $name='VELIQ-Setup-Resume-'+[guid]::NewGuid().ToString('N')
  $principal=New-ScheduledTaskPrincipal -UserId $gui.sid -LogonType Interactive -RunLevel Limited
  $settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
  $action=if($ResumeGuiInTray){New-ScheduledTaskAction -Execute $path -Argument '--autostart'}else{New-ScheduledTaskAction -Execute $path}
  try{
   Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings|Out-Null
   Start-ScheduledTask -TaskName $name
   $deadline=[DateTime]::UtcNow.AddSeconds(15);$ready=$false
   do{
    foreach($p in @(Get-CimInstance Win32_Process -Filter "Name='VELIQ.exe'")){
     if($p.ExecutablePath -ieq $path -and $p.SessionId -eq $gui.session){$ready=$true}
    }
    if(!$ready){Start-Sleep -Milliseconds 300}
   }while(!$ready -and [DateTime]::UtcNow -lt $deadline)
   if(!$ready){throw 'INSTALL_GUI_RESTORE_FAILED'}
   Write-VeliqInstallDiagnostic 'GUI_RESUMED' @{path=$path;session=$gui.session}
  }finally{Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue}
 }
}
function Stop-TransactionWatchdog {
 $helper=Join-Path $transaction 'payload\tools\windows\browser-policy-watchdog.ps1'
 if(!(Test-Path -LiteralPath $helper)){$helper=Join-Path $app 'tools\windows\browser-policy-watchdog.ps1'}
 if(!(Test-Path -LiteralPath $helper)){return}
 . $helper
 $task=Get-VeliqPolicyWatchdog $serviceRoot
 if(!$task){return}
 Disable-ScheduledTask -TaskName 'VELIQ-BrowserPolicyWatchdog'|Out-Null
 Stop-ScheduledTask -TaskName 'VELIQ-BrowserPolicyWatchdog'
 foreach($details in @(Get-CimInstance Win32_Process -Filter "Name='veliq-service.exe'")){
  if($details.ExecutablePath -ine (Join-Path $serviceRoot 'veliq-service.exe') -or [string]$details.CommandLine -notlike '* -browser-policy-watchdog -config *'){continue}
  $owner=Invoke-CimMethod -InputObject $details -MethodName GetOwnerSid
  if($owner.ReturnValue -ne 0 -or $owner.Sid -ne 'S-1-5-18'){throw 'INSTALL_WATCHDOG_OWNER_UNCONFIRMED'}
  try{$p=[Diagnostics.Process]::GetProcessById([int]$details.ProcessId);try{if(!$p.WaitForExit(30000)){throw 'INSTALL_WATCHDOG_CLOSE_TIMEOUT'}}finally{$p.Dispose()}}catch [ArgumentException]{}
 }
}
try{
 Assert-TransactionParents $transaction
 Assert-TransactionParents $app
 Assert-TransactionParents $serviceRoot
 if($SilentVersion){
  if($SilentVersion -cnotmatch '^0\.3\.([1-9][0-9]*)$'){throw 'UPDATE_VERSION_INVALID'}
  $build=$Matches[1]
  . (Join-Path $PSScriptRoot 'silent-common.ps1')
  $updates=Join-Path $serviceRoot 'updates'
  $backupRoot=Join-Path $updates 'backup'
  if([IO.Path]::GetDirectoryName($transaction) -ine $backupRoot){throw 'INSTALL_TRANSACTION_TARGET_MISMATCH'}
 }
 if($Action -eq 'Prepare'){
  if($SilentVersion){
   $claim=Join-Path $updates ("auto-install-$build.attempt")
   if(!(Test-Path -LiteralPath $claim -PathType Leaf)){throw 'UPDATE_AUTO_ATTEMPT_MISSING'}
   $safe=$false
   try{$safe=(Invoke-ServiceIPCOnce 'update.safe_window' @{version=$SilentVersion} (Join-Path $serviceRoot 'ipc.token')) -eq $true}catch{}
   if(!$safe){
    Remove-Item -LiteralPath $claim -ErrorAction Stop
    throw 'UPDATE_WAITING_SAFE_WINDOW'
   }
   if(Test-Path -LiteralPath $backupRoot){
    foreach($previous in (Get-ChildItem -LiteralPath $backupRoot -Directory)){
     if($previous.Name -notmatch '^silent-0\.3\.\d+-\d{8}-\d{6}-\d+$'){continue}
     Assert-TransactionTree $previous.FullName
     if(!(Test-Path -LiteralPath (Join-Path $previous.FullName 'finished'))){throw 'UPDATE_PREVIOUS_TRANSACTION_INCOMPLETE'}
    }
   }
  }
  Assert-VeliqNoPendingReboot (Get-VeliqInstallRebootState $app)
  foreach($name in $names){Assert-TransactionTree (Join-Path $app $name)}
  $null=Get-InnoSnapshotFiles $app
  $scm=Get-OwnedService
  Assert-TransactionTree $serviceRoot
  if(Test-Path -LiteralPath $recordPath){throw 'INSTALL_TRANSACTION_ALREADY_PREPARED'}
  Protect-TransactionDirectory $transaction
  $snapshot=Join-Path $transaction 'payload';[void][IO.Directory]::CreateDirectory($snapshot)
  $record=@{app=$app;service_existed=($null -ne $scm);service_running=($null -ne $scm -and $scm.State -eq 'Running');start_mode=if($scm){$scm.StartMode}else{''};gui=@();phase='PREPARING';uninstall_key_existed=(Test-Path -LiteralPath $uninstallKey)}
  $record|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $recordPath -Encoding UTF8
  $command=''
  if($record.uninstall_key_existed){
   $registered=Get-ItemProperty -LiteralPath $uninstallKey
   if($registered.DisplayName -notlike 'VELIQ*' -or [string]$registered.InstallLocation -ine ($app+'\')){throw 'INSTALL_FOREIGN_UNINSTALL_KEY'}
   $command=[string]$registered.UninstallString
   if(!$command){throw 'INSTALL_FOREIGN_UNINSTALL_KEY'}
   & reg.exe export $regKey (Join-Path $transaction 'uninstall.reg') /y|Out-Null
   if($LASTEXITCODE){throw 'INSTALL_REGISTRY_BACKUP_FAILED'}
   $record.uninstall_sha256=(Get-FileHash -LiteralPath (Join-Path $transaction 'uninstall.reg')).Hash
   $record.uninstall_name=Get-VeliqUninstallName $app $command
  }
  $record.inno=@(Save-InnoSnapshot $app $snapshot $command)
  if($scm -and $IncomingService){
   # Closing the old GUI calls optimize=false and releases its reversible
   # proxy lease. Preserve the address and rollback journal before that step.
   Assert-TransactionTree $IncomingService
   $record.proxy_candidate_sha256=(Get-FileHash -LiteralPath $IncomingService -Algorithm SHA256).Hash
   Assert-TransactionTree $OwnerProxyHelper
   $savedHelper=Join-Path $transaction 'owner-proxy-endpoints.ps1'
   Copy-Item -LiteralPath $OwnerProxyHelper -Destination $savedHelper
   $record.proxy_helper_sha256=(Get-FileHash -LiteralPath $savedHelper).Hash
   . $savedHelper
   $proxySnapshot=Save-VeliqOwnerProxyLease (Join-Path $serviceRoot 'service.json') $transaction
   $proxySnapshot|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $transaction 'owner-proxy-snapshot.json') -Encoding UTF8
   $record|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $recordPath -Encoding UTF8
   Invoke-VeliqOwnerEndpointPreparation $IncomingService (Join-Path $serviceRoot 'service.json') $transaction
   Write-VeliqInstallDiagnostic 'OWNER_PROXY_ENDPOINTS_PREPARED' @{lease_saved=[bool]$proxySnapshot.existed;before_gui_close=$true}
  }
  $record.gui=@(Stop-OwnedGui)
  $record|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $recordPath -Encoding UTF8
  Assert-VeliqInstallPreflight $app
  $watchdogHelper=Join-Path $app 'tools\windows\browser-policy-watchdog.ps1'
  if(Test-Path -LiteralPath $watchdogHelper){
   . $watchdogHelper
   $task=Get-VeliqPolicyWatchdog $serviceRoot
   if($task){
    Export-ScheduledTask -TaskName 'VELIQ-BrowserPolicyWatchdog'|Set-Content -LiteralPath (Join-Path $transaction 'watchdog.xml') -Encoding Unicode
    $record.watchdog_running=[string]$task.State -eq 'Running'
   }
  }
  for($i=0;$i -lt $shortcuts.Count;$i++){if(Test-Path -LiteralPath $shortcuts[$i]){Copy-Item -LiteralPath $shortcuts[$i] -Destination (Join-Path $transaction ('shortcut-'+$i+'.lnk'))}}
  Assert-InnoSnapshot $snapshot $record.inno
  Assert-InnoSnapshot $app $record.inno
  foreach($name in $names){$path=Join-Path $app $name;if(Test-Path -LiteralPath $path){Copy-Item -LiteralPath $path -Destination $snapshot -Recurse}}
  if($scm){
   $binary=Join-Path $serviceRoot 'veliq-service.exe'
   Copy-Item -LiteralPath $binary -Destination (Join-Path $transaction 'service.exe')
   (Get-Acl -LiteralPath $binary).Sddl|Set-Content (Join-Path $transaction 'service.sddl') -Encoding ASCII
  }
  $record.phase='PREPARED';$record|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $recordPath -Encoding UTF8
  Write-VeliqInstallDiagnostic 'TRANSACTION_PREPARED' @{service_existed=$record.service_existed;gui_count=$record.gui.Count}
 }elseif($Action -eq 'ReplaceGui'){
  $record=Get-Content -Raw -LiteralPath $recordPath|ConvertFrom-Json
  if($record.app -ine $app -or $record.phase -cne 'PREPARED'){throw 'INSTALL_TRANSACTION_TARGET_MISMATCH'}
  Replace-OwnedGui
 }elseif($Action -eq 'Rollback'){
  if(!(Test-Path -LiteralPath $recordPath)){exit 0}
  $record=Get-Content -Raw -LiteralPath $recordPath|ConvertFrom-Json
  if($record.app -ine $app){throw 'INSTALL_TRANSACTION_TARGET_MISMATCH'}
  if($record.phase -eq 'COMMITTED'){throw 'INSTALL_TRANSACTION_ALREADY_COMMITTED'}
  if($record.phase -eq 'PREPARED'){
   $snapshot=Join-Path $transaction 'payload'
   Assert-InnoSnapshot $snapshot $record.inno
   if($record.uninstall_key_existed -and (Get-FileHash -LiteralPath (Join-Path $transaction 'uninstall.reg')).Hash -cne $record.uninstall_sha256){throw 'INSTALL_UNINSTALL_REGISTRY_CHANGED'}
   $null=Get-InnoSnapshotFiles $app
   $null=Stop-OwnedGui
   Stop-TransactionWatchdog
   $scm=Get-OwnedService
   if(!$record.service_existed -and $scm){
    & (Join-Path $app 'tools\windows\uninstall.ps1') -InstallDirectory $serviceRoot
    . (Join-Path $app 'tools\windows\native-tcp-firewall.ps1')
    Remove-NativeTcpFirewallAdmission (Join-Path $serviceRoot 'veliq-service.exe')
    $scm=$null
   }
   if($scm){
    Set-Service VELIQ -StartupType Disabled
    Stop-Service VELIQ -ErrorAction Stop
    (Get-Service VELIQ).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
    if($scm.ProcessId -gt 0){try{$p=[Diagnostics.Process]::GetProcessById([int]$scm.ProcessId);try{if(!$p.WaitForExit(30000)){throw 'INSTALL_ROLLBACK_SERVICE_BUSY'}}finally{$p.Dispose()}}catch [ArgumentException]{}}
   }
   if($scm -and $record.PSObject.Properties['proxy_candidate_sha256']){
    $savedHelper=Join-Path $transaction 'owner-proxy-endpoints.ps1'
    if((Get-FileHash -LiteralPath $savedHelper).Hash -cne $record.proxy_helper_sha256){throw 'OWNER_PROXY_ROLLBACK_HELPER_CHANGED'}
    . $savedHelper
    $proxySnapshot=Get-Content -Raw -LiteralPath (Join-Path $transaction 'owner-proxy-snapshot.json')|ConvertFrom-Json
    Invoke-VeliqUpdateProxyRelease (Join-Path $serviceRoot 'veliq-service.exe') (Join-Path $serviceRoot 'service.json') $record.proxy_candidate_sha256 $proxySnapshot
   }
   foreach($name in $names){
    $path=Join-Path $app $name
    if(!$path.StartsWith($app+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'INSTALL_TRANSACTION_TARGET_MISMATCH'}
    Assert-TransactionTree $path
    if($SilentVersion -and $name -eq 'VELIQ.exe' -and [IO.File]::Exists($path)){
     $old=Join-Path (Join-Path $transaction 'payload') $name
     Install-VeliqVerifiedFile $old $path (Get-FileHash -LiteralPath $old).Hash
     continue
    }
    if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Recurse -Force}
    $old=Join-Path (Join-Path $transaction 'payload') $name
    if(Test-Path -LiteralPath $old){Copy-Item -LiteralPath $old -Destination $app -Recurse -Force}
   }
   Restore-InnoSnapshot $app $snapshot $record.inno
   if($record.uninstall_key_existed){
    & reg.exe import (Join-Path $transaction 'uninstall.reg')|Out-Null
    if($LASTEXITCODE){throw 'INSTALL_REGISTRY_RESTORE_FAILED'}
    $restored=Get-ItemProperty -LiteralPath $uninstallKey
    if((Get-VeliqUninstallName $app $restored.UninstallString) -ine $record.uninstall_name){throw 'INSTALL_UNINSTALL_REGISTRATION_MISMATCH'}
   }elseif(Test-Path -LiteralPath $uninstallKey){
    $registered=Get-ItemProperty -LiteralPath $uninstallKey
    if($registered.DisplayName -notlike 'VELIQ*' -or [string]$registered.InstallLocation -ine ($app+'\')){throw 'INSTALL_FOREIGN_UNINSTALL_KEY'}
    Remove-Item -LiteralPath $uninstallKey -Recurse -Force
   }
   for($i=0;$i -lt $shortcuts.Count;$i++){
    $backup=Join-Path $transaction ('shortcut-'+$i+'.lnk')
    if(Test-Path -LiteralPath $backup){Copy-Item -LiteralPath $backup -Destination $shortcuts[$i] -Force}
    elseif(Test-Path -LiteralPath $shortcuts[$i]){
     $shell=New-Object -ComObject WScript.Shell
     if($shell.CreateShortcut($shortcuts[$i]).TargetPath -ieq (Join-Path $app 'VELIQ.exe')){Remove-Item -LiteralPath $shortcuts[$i] -Force}
    }
   }
   if($record.service_existed){
    $binary=Join-Path $serviceRoot 'veliq-service.exe'
    $savedService=Join-Path $transaction 'service.exe'
    if($SilentVersion){Install-VeliqVerifiedFile $savedService $binary (Get-FileHash -LiteralPath $savedService).Hash}
    else{Copy-Item -LiteralPath $savedService -Destination $binary -Force}
    $acl=[Security.AccessControl.FileSecurity]::new();$acl.SetSecurityDescriptorSddlForm([IO.File]::ReadAllText((Join-Path $transaction 'service.sddl')).Trim());Set-Acl -LiteralPath $binary -AclObject $acl
    $proxySnapshotPath=Join-Path $transaction 'owner-proxy-snapshot.json'
    if(Test-Path -LiteralPath $proxySnapshotPath){
     $savedHelper=Join-Path $transaction 'owner-proxy-endpoints.ps1'
     if((Get-FileHash -LiteralPath $savedHelper).Hash -cne $record.proxy_helper_sha256){throw 'OWNER_PROXY_ROLLBACK_HELPER_CHANGED'}
     . $savedHelper
     Restore-VeliqOwnerProxyLease (Get-Content -Raw -LiteralPath $proxySnapshotPath|ConvertFrom-Json)
     if(Test-Path -LiteralPath (Join-Path $transaction 'diagnostic-journal-snapshot.json')){
      if(!(Get-Command Restore-VeliqDiagnosticJournal -ErrorAction SilentlyContinue)){throw 'JOURNAL_ROLLBACK_HELPER_UNAVAILABLE'}
      Restore-VeliqDiagnosticJournal (Join-Path $serviceRoot 'service.json') $transaction
     }
     Write-VeliqInstallDiagnostic 'OWNER_PROXY_LEASE_RESTORED' @{before_service_start=$true}
    }
    $mode=switch($record.start_mode){'Auto'{'Automatic'}'Manual'{'Manual'}'Disabled'{'Disabled'}default{throw 'INSTALL_ROLLBACK_START_MODE_INVALID'}}
    Set-Service VELIQ -StartupType $mode
    if($record.service_running){
     Set-Service VELIQ -StartupType Manual;Start-Service VELIQ;(Get-Service VELIQ).WaitForStatus('Running',[TimeSpan]::FromSeconds(30));Set-Service VELIQ -StartupType $mode
     . (Join-Path $app 'tools\windows\common.ps1')
     $status=Invoke-ServiceIPC 'status' $null (Join-Path $serviceRoot 'ipc.token')
     if(!$status.PSObject.Properties['backend']){throw 'INSTALL_ROLLBACK_IPC_FAILED'}
    }
    $watchdogBackup=Join-Path $transaction 'watchdog.xml'
    if(Test-Path -LiteralPath $watchdogBackup){
     Register-ScheduledTask -TaskName 'VELIQ-BrowserPolicyWatchdog' -Xml ([IO.File]::ReadAllText($watchdogBackup)) -Force|Out-Null
     if($record.watchdog_running){Start-ScheduledTask -TaskName 'VELIQ-BrowserPolicyWatchdog'}
    }
   }elseif($scm){
    & sc.exe delete VELIQ|Out-Null;if($LASTEXITCODE){throw 'INSTALL_ROLLBACK_SCM_FAILED'}
   }
  }
  Remove-Item -LiteralPath (Join-Path $app 'install-success.json') -Force -ErrorAction SilentlyContinue
  if(!$DeferGuiResume){Resume-OwnedGui $record}
  Write-VeliqInstallDiagnostic 'TRANSACTION_ROLLED_BACK' @{payload_restored=($record.phase -eq 'PREPARED');service_restored=[bool]$record.service_existed}
 }elseif($Action -eq 'Commit'){
  if(!(Test-Path -LiteralPath (Join-Path $app 'install-success.json'))){throw 'INSTALL_TRANSACTION_SUCCESS_MISSING'}
  $record=Get-Content -Raw -LiteralPath $recordPath|ConvertFrom-Json
  if(!$DeferGuiResume){
   Resume-OwnedGui $record
   $record.phase='COMMITTED';$record|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $recordPath -Encoding UTF8
   Write-VeliqInstallDiagnostic 'TRANSACTION_COMMITTED' @{result='COMPLETED'}
  }
 }elseif($Action -in @('ResumeCommit','ResumeRollback')){
  if(!(Test-Path -LiteralPath $recordPath)){exit 0}
  $record=Get-Content -Raw -LiteralPath $recordPath|ConvertFrom-Json
  if($record.app -ine $app){throw 'INSTALL_TRANSACTION_TARGET_MISMATCH'}
  if($Action -eq 'ResumeCommit' -and (!(Test-Path -LiteralPath (Join-Path $app 'install-success.json')) -or $record.phase -cne 'PREPARED')){throw 'INSTALL_TRANSACTION_SUCCESS_MISSING'}
  Resume-OwnedGui $record
  if($Action -eq 'ResumeCommit'){
   $record.phase='COMMITTED';$record|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $recordPath -Encoding UTF8
   Write-VeliqInstallDiagnostic 'TRANSACTION_COMMITTED' @{result='COMPLETED'}
  }
  if($SilentVersion){
   if($Action -eq 'ResumeRollback' -and $record.phase -eq 'PREPARING'){
    Assert-TransactionTree $transaction
    if([IO.Path]::GetDirectoryName($transaction) -ine $backupRoot){throw 'INSTALL_TRANSACTION_TARGET_MISMATCH'}
    Remove-Item -LiteralPath $transaction -Force -Recurse
    exit 0
   }
   if($Action -eq 'ResumeRollback' -and $record.phase -eq 'PREPARED'){
    $reason='UPDATE_TRANSACTION_ROLLED_BACK'
    $details=Join-Path $transaction 'failure.reason'
    if(Test-Path -LiteralPath $details){$reason=[IO.File]::ReadAllText($details)}
    [IO.File]::WriteAllText((Join-Path $updates "rollback-$build.reason"),$reason)
   }
   [IO.File]::WriteAllText((Join-Path $transaction 'finished'),$Action)
   foreach($previous in (Get-ChildItem -LiteralPath $backupRoot -Directory)){
    $old=[IO.Path]::GetFullPath($previous.FullName)
    if([IO.Path]::GetDirectoryName($old) -ine $backupRoot -or $old -ieq $transaction -or $previous.Name -notmatch '^silent-0\.3\.\d+-\d{8}-\d{6}-\d+$'){continue}
    if(Test-Path -LiteralPath (Join-Path $old 'finished')){
     try{Assert-TransactionTree $old;Remove-Item -LiteralPath $old -Force -Recurse -ErrorAction Stop}
     catch{Write-VeliqInstallDiagnostic 'UPDATE_BACKUP_CLEANUP_PENDING' @{}}
    }
   }
  }
 }
 # Only a successfully committed administrative Setup supplies the default.
 # Never reset the administrator's choice during an upgrade or rollback.
 if($Action -eq 'ResumeCommit' -or ($Action -eq 'Commit' -and !$DeferGuiResume)){
  try{
   # Use the packaged native helper, outside the running SCM process.
   $policyHelper=Join-Path $app 'service\veliq-service.exe'
   & $policyHelper -initialize-update-policy
   if($LASTEXITCODE -ne 0){
    Write-VeliqInstallDiagnostic 'AUTO_UPDATE_POLICY_INIT_FAILED' @{result='FAILED';source='native';exit_code=$LASTEXITCODE}
   }else{
    Write-VeliqInstallDiagnostic 'AUTO_UPDATE_POLICY_CHECKED' @{result='OK'}
   }
  }catch{
   # Record only bounded location and type, never paths or exception text.
   $failure=$_
   $source='other'
   if($failure.InvocationInfo.ScriptName -like '*\Set-ClubUpdatePolicy.ps1'){$source='policy'}
   elseif($failure.InvocationInfo.ScriptName -like '*\transaction.ps1'){$source='transaction'}
   Write-VeliqInstallDiagnostic 'AUTO_UPDATE_POLICY_INIT_FAILED' @{result='FAILED';source=$source;line=$failure.InvocationInfo.ScriptLineNumber;host64=[Environment]::Is64BitProcess;category=[string]$failure.CategoryInfo.Category;hresult=$failure.Exception.HResult;exception_type=$failure.Exception.GetType().Name}
  }
 }
 exit 0
}catch{
 $code='INSTALL_TRANSACTION_FAILED';if($_.Exception.Message -cmatch '^[A-Z][A-Z0-9_]{3,80}$'){$code=$_.Exception.Message}
 # Only the sanitized code crosses into the wizard; exception text may contain
 # private paths. Separate files retain the Prepare error if Rollback also fails.
 if($ErrorFile){try{[IO.File]::WriteAllText($ErrorFile,$code,[Text.Encoding]::ASCII)}catch{}}
 Write-VeliqInstallDiagnostic 'TRANSACTION_ERROR' @{action=$Action;code=$code;exception_type=$_.Exception.GetType().FullName;line=$_.InvocationInfo.ScriptLineNumber;hresult=$_.Exception.HResult;category=[string]$_.CategoryInfo.Category}
 Write-Output $code
 if($code -eq 'INSTALL_REBOOT_REQUIRED'){exit 20}
 exit 1
}
