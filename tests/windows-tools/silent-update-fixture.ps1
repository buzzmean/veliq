[CmdletBinding()]
param([string]$Repository,[string]$Sandbox,[ValidateSet('commit','rollback')][string]$Mode)
$ErrorActionPreference='Stop'
trap {Write-Output $_.ScriptStackTrace; throw $_}
$env:PSModulePath=[IO.Path]::Combine($PSHOME,'Modules')+';'+[Environment]::GetEnvironmentVariable('PSModulePath','Machine')
# Процессы SCM/IPC заменены объектами в памяти. Все файлы находятся в t.TempDir.
# Windows PowerShell раскрывает короткие пути runner (RUNNER~1). Журнал
# стенда должен использовать ту же нормализацию, что и настоящая транзакция.
$Sandbox=[IO.Path]::GetFullPath($Sandbox).TrimEnd('\')
$env:ProgramData=$Sandbox
$updates=Join-Path $Sandbox 'VELIQ\updates'
$version='0.3.120'
$tx=Join-Path $updates 'backup\silent-0.3.120-20261205-000000-1'
$app=Join-Path $Sandbox 'app'
$helper=Join-Path $Sandbox 'helper'
$prior=Join-Path $updates 'backup\silent-0.3.100-20261204-000000-1'
foreach($dir in @($tx,$app,$helper,$prior)){[void][IO.Directory]::CreateDirectory($dir)}
[IO.File]::WriteAllText((Join-Path $prior 'finished'),'ResumeCommit')
foreach($file in @('transaction.ps1','install-safety.ps1','install-scope.ps1')){
 Copy-Item -LiteralPath (Join-Path $Repository "installer\$file") -Destination $helper
}
Copy-Item -LiteralPath (Join-Path $Repository 'tools\windows\common.ps1') -Destination (Join-Path $helper 'silent-common.ps1')
. (Join-Path $helper 'silent-common.ps1')
function Invoke-ServiceIPCOnce($Method,$Payload,$TokenFile,$Deadline){
 $reported=if($Mode -eq 'commit'){$version}else{'0.3.100'}
 return [pscustomobject]@{capture_permitted=$false;backend=@{};auto_updater=@{current_version=$reported;enabled=$true}}
}
$service=[pscustomobject]@{started=$false}
$service|Add-Member ScriptMethod Start {$this.started=$true}
$names=@('VELIQ.exe','veliq-service.exe')
foreach($file in $names){
 $target=Join-Path $app $file
 [IO.File]::WriteAllText($target,'old')
 [IO.File]::Copy($target,(Join-Path $tx $file))
 $source=Join-Path $Sandbox ("new-"+$file)
 [IO.File]::WriteAllText($source,'new')
 Install-VeliqVerifiedFile $source $target (Get-FileHash -LiteralPath $source).Hash
}
$attempt=[guid]::NewGuid().ToString('N')
@{app=$app;phase='PREPARED';gui=@();attempt=$attempt}|ConvertTo-Json|Set-Content (Join-Path $tx 'transaction.json') -Encoding UTF8
try{
 Start-VeliqVerifiedUpdate $service 'fixture' $version ([TimeSpan]::FromMilliseconds(250))
 if($Mode -ne 'commit'){throw 'WRONG_BUILD_ACCEPTED'}
 @{attempt=$attempt;result='PASS';installation_state='COMPLETED'}|ConvertTo-Json|Set-Content (Join-Path $app 'install-success.json') -Encoding UTF8
 $action='ResumeCommit'
}catch{
 if($Mode -ne 'rollback' -or $_.Exception.Message -cne 'UPDATE_READINESS_TIMEOUT'){throw}
 [IO.File]::WriteAllText((Join-Path $tx 'failure.reason'),$_.Exception.Message)
 foreach($file in $names){
  $saved=Join-Path $tx $file
  Install-VeliqVerifiedFile $saved (Join-Path $app $file) (Get-FileHash -LiteralPath $saved).Hash
 }
 $action='ResumeRollback'
}
if(!$service.started){throw 'SERVICE_START_MISSING'}
& (Join-Path $helper 'transaction.ps1') -SilentVersion $version -Action $action -AppDirectory $app -TransactionDirectory $tx -DiagnosticFile (Join-Path $Sandbox 'fixture.jsonl')
if($LASTEXITCODE){throw "TRANSACTION_FINALIZATION_FAILED $LASTEXITCODE"}
if(Test-Path -LiteralPath $prior){throw 'EXTRA_BACKUP'}
$expected=if($Mode -eq 'commit'){'new'}else{'old'}
foreach($file in $names){
 if([IO.File]::ReadAllText((Join-Path $app $file)) -cne $expected -or [IO.File]::ReadAllText((Join-Path $tx $file)) -cne 'old'){throw 'BINARY_MISMATCH'}
}
