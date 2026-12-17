# No real package, registry, service, network or installer. Run the package
# script in a temporary tree with stand-ins at all Windows boundaries.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$base=Join-Path ([IO.Path]::GetTempPath()) ('veliq-package-test-'+[guid]::NewGuid().ToString('N'))
$savedData=$env:ProgramData
$source=Join-Path $PSScriptRoot '../../installer'
function Check($ok,[string]$message){if(!$ok){throw $message}}
try{
 $env:ProgramData=Join-Path $base 'data'
 $app=Join-Path $base 'app with spaces'
 $scripts=Join-Path $app 'tools/windows'
 $install=Join-Path $app 'installer'
 $service=Join-Path $env:ProgramData 'VELIQ'
 foreach($dir in @($service,$scripts,$install,(Join-Path $app 'driver'),(Join-Path $app 'public'))){
  [void][IO.Directory]::CreateDirectory($dir)
 }
 foreach($name in 'install-package.ps1','install-safety.ps1','install-scope.ps1'){
  Copy-Item -LiteralPath (Join-Path $source $name) -Destination $install
 }
 # Mock the registry input before executing either preflight or result code.
 @'

function Read-VeliqRebootRegistry {return $null}
function Get-Service {[pscustomobject]@{Status='Running'}}
function Assert-VeliqInstalledBinaries {return @{gui_sha256='fixture';service_sha256='fixture'}}
function Assert-VeliqInstalledDriver {}
'@ | Add-Content -LiteralPath (Join-Path $install 'install-safety.ps1') -Encoding ASCII
 @'
function Assert-VeliqPackage {if($scenario -eq 'preflight'){throw 'INSTALL_PACKAGE_HASH_MISMATCH'}}
'@ | Set-Content -LiteralPath (Join-Path $install 'package-contract.ps1') -Encoding ASCII
 'function Move-VeliqLegacyInstall {}; function Update-VeliqClubTaskPaths {}' | Set-Content (Join-Path $scripts 'migrate-legacy-install.ps1')
 Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../../tools/windows/common.ps1') -Destination $scripts
 @'

function Invoke-ServiceIPC {
 if($scenario -in 'stopped','initial'){
  $state=if($scenario -eq 'initial'){'AWAITING_ENABLE'}else{'OFF'}
  $reason=if($scenario -eq 'initial'){'AWAITING_ENABLE'}else{'USER_DISABLED'}
  return [pscustomobject]@{backend=[pscustomobject]@{ready=$false};capture_permitted=$false;capture_active=$false;optimizing=$false;lifecycle=$state;connection_reason=$reason;capture_blocked_reason=$reason;connected=$false;relay_connected=$false;auto_updater=[pscustomobject]@{enabled=$false}}
 }
 [pscustomobject]@{backend=[pscustomobject]@{};capture_permitted=$false}
}
'@ | Add-Content -LiteralPath (Join-Path $scripts 'common.ps1') -Encoding ASCII
 @'
param($ServiceExecutable,$InstallDirectory,$JournalBackupDirectory)
if($scenario -eq 'unknown'){throw 'Unexpected refusal at PRIVATE_PATH'}
if($scenario -eq 'busy'){throw 'INSTALL_SERVICE_FILE_BUSY; PRIVATE_PATH'}
if($scenario -notin 'success','stopped','initial'){throw 'SERVICE_IPC_READINESS_TIMEOUT; PRIVATE_PATH'}
'@ | Set-Content -LiteralPath (Join-Path $scripts 'update-service.ps1') -Encoding ASCII
 '{"owner_sid":"fixture"}'|Set-Content (Join-Path $service 'service.json')
 '{"commit":"fixture","files":[]}'|Set-Content (Join-Path $app 'package.json')
 foreach($name in 'VELIQ.exe','public/release.json','driver/pins.json'){'{}'|Set-Content (Join-Path $app $name)}
 foreach($scenario in 'service','busy','preflight','unknown','stale','wrong-app','success','stopped','initial'){
  $tx=Join-Path $base $scenario
  [void][IO.Directory]::CreateDirectory($tx)
  $dest=if($scenario -eq 'wrong-app'){$service}else{$app}
  $attempt=[guid]::NewGuid().ToString('N')
  @{app=$dest;phase='PREPARED';attempt=$attempt}|ConvertTo-Json|Set-Content (Join-Path $tx 'transaction.json') -Encoding UTF8
  $marker=Join-Path $tx 'package.error'
  if($scenario -eq 'stale'){[IO.File]::WriteAllText($marker,'old')}
  $log=Join-Path $tx 'case.jsonl'
  $success=Join-Path $app 'install-success.json'
  [IO.File]::WriteAllText($success,'previous attempt')
  $failure=''
  try{& (Join-Path $install 'install-package.ps1') -Update -DiagnosticFile $log -TransactionDirectory $tx}
  catch{$failure=$_.Exception.Message}
  $result=Get-Content -Raw -LiteralPath (Join-Path $app 'install-result.json')|ConvertFrom-Json
  $details=[IO.File]::ReadAllText($log)
  Check (!$details.Contains('PRIVATE_PATH')) 'raw exception in diagnostics'
  if($scenario -in 'success','stopped','initial'){
   Check (!$failure -and $result.result -ceq 'PASS' -and (Test-Path $success) -and !(Test-Path $marker)) 'success changed'
   . (Join-Path $install 'install-safety.ps1')
   $record=Get-Content -LiteralPath (Join-Path $tx 'transaction.json') -Raw|ConvertFrom-Json
   Check ($attempt -ceq $result.attempt) 'missing transaction id'
   Assert-VeliqPackageSuccess $record $app
   foreach($bad in @('{}','{','{"result":"PASS","installation_state":"COMPLETED"}',
      (@{attempt=('1'*32);result='PASS';installation_state='COMPLETED'}|ConvertTo-Json),
      (@{attempt=@($attempt);result='PASS';installation_state='COMPLETED'}|ConvertTo-Json),
      (@{attempt=$attempt;result=@('PASS','FAIL');installation_state='COMPLETED'}|ConvertTo-Json),
      (@{attempt=$attempt;result='FAIL';installation_state='FAILED'}|ConvertTo-Json))){
    [IO.File]::WriteAllText($success,$bad)
    $reason=''
    try{Assert-VeliqPackageSuccess $record $app}catch{$reason=$_.Exception.Message}
    Check ($reason -ceq 'INSTALL_TRANSACTION_SUCCESS_INVALID') 'accepted failed, partial or stale receipt'
   }
   continue
  }
  Check ($result.result -ceq 'FAIL' -and !(Test-Path $success) -and $failure.StartsWith('VELIQ_SETUP_FAILED ')) 'failure hidden'
  $entry=Get-Content -LiteralPath $log|ForEach-Object {ConvertFrom-Json -InputObject $_}|Where-Object stage -eq 'PACKAGE_FAILED'
  Check ($entry.evidence.line -gt 0 -and $entry.evidence.hresult -ne 0) 'missing error location'
  if($scenario -eq 'wrong-app'){Check (!(Test-Path $marker)) 'foreign transaction modified';continue}
  if($scenario -eq 'stale'){Check ([IO.File]::ReadAllText($marker) -ceq 'old') 'existing marker overwritten';continue}
  $expected=switch($scenario){
   'service' {'SERVICE_INSTALL|SERVICE_IPC_READINESS_TIMEOUT'}
   'busy' {'SERVICE_INSTALL|INSTALL_SERVICE_FILE_BUSY'}
   'unknown' {'SERVICE_INSTALL|INSTALL_STEP_FAILED'}
   'preflight' {'PACKAGE_PREFLIGHT|INSTALL_PACKAGE_HASH_MISMATCH'}
  }
  Check ([IO.File]::ReadAllText($marker) -ceq $expected) ('wrong marker '+$scenario)
  Check (($entry.evidence.step+'|'+$entry.evidence.code) -ceq $expected) 'marker/log mismatch'
 }
 Write-Output 'PASS isolated package failures, stale and foreign transactions, success'
}finally{
 $env:ProgramData=$savedData
 if(Test-Path -LiteralPath $base){Remove-Item -LiteralPath $base -Recurse -Force}
}
