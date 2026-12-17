# Isolated display protocol. No writes to HKLM or launch of the installer.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$installer=Join-Path $PSScriptRoot '../../installer'
$source=Join-Path $installer 'update-progress.ps1'
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$null,[ref]$errors)
if($errors.Count){throw 'UPDATE_VIEW_PARSE_FAILED'}
$function=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-VeliqUpdateView'},$true)
. ([scriptblock]::Create($function.Extent.Text))
$attempt='fedcba9876543210fedcba9876543210'
$version='0.3.888'
$prefix="$attempt|$version|"
$seen=@{}
foreach($phase in @('Starting','Prepare','ReplaceGui','Payload','Package','Commit','ResumeCommit','Rollback','ResumeRollback','RolledBack','Failed','Committed')){
 $view=Get-VeliqUpdateView ($prefix+$phase) $attempt $version 30
 if(!$view.Title -or !$view.Detail -or $view.Title.Contains('%') -or $seen.ContainsKey($view.Title)){throw "UPDATE_VIEW_TEXT_$phase"}
 if($view.Done -ne ($phase -cin @('RolledBack','Failed','Committed'))){throw "UPDATE_VIEW_TERMINAL_$phase"}
 if($view.Success -ne ($phase -ceq 'Committed')){throw "UPDATE_VIEW_COMMIT_$phase"}
 $seen[$view.Title]=$true
}
foreach($invalid in @('',"$attempt|0.3.887|Committed", "bad|$version|Committed",($prefix+'committed'),($prefix+'Commit|Committed'),($prefix+'Committed '),('X'*100))){
 $view=Get-VeliqUpdateView $invalid $attempt $version 30
 if($view.Done -or $view.Success){throw 'UPDATE_VIEW_FALSE_SUCCESS'}
 $later=Get-VeliqUpdateView $invalid $attempt $version 305
 if(!$later.Done -or $later.Success){throw 'UPDATE_VIEW_INFINITE_WAIT'}
}
if((Get-Content -Raw -LiteralPath $source) -match 'SetValue\(|Set-Item|Remove-Item|Set-Service|Stop-Service|Start-Process|Stop-Process|update\.install'){throw 'UPDATE_VIEW_NOT_READ_ONLY'}
'PASS update display phases, stale attempts, mixed builds, timeout and read-only interface'

. (Join-Path $PSScriptRoot '../../tools/windows/common.ps1')
function New-TestIdleReply {
 return [pscustomobject]@{
  connected=$false;relay_connected=$false;capture_blocked_reason='USER_DISABLED';version='0.3.888';lifecycle='OFF';connection_reason='USER_DISABLED';capture_active=$false;capture_permitted=$false;optimizing=$false
  backend=[pscustomobject]@{ready=$false};auto_updater=[pscustomobject]@{current_version='0.3.888';enabled=$false}
 }
}
$reply=New-TestIdleReply
if(!(Test-VeliqUpdateReady $reply) -or !(Test-VeliqUpdateReady $reply '0.3.888')){throw 'DISABLED_UPDATE_WAS_REJECTED'}
if(Test-VeliqUpdateReady $reply '0.3.887'){throw 'DISABLED_UPDATE_ACCEPTED_OLD_VERSION'}
foreach($state in @('STOPPING','STARTING','SAVE_FAILED','CLEANUP_FAILED','START_FAILED','UNKNOWN')){
 $reply=New-TestIdleReply
 $reply.lifecycle=$state
 if((Test-VeliqUpdateReady $reply) -or (Test-VeliqUpdateReady $reply '0.3.888')){throw "UNFINISHED_UPDATE_$state"}
}
foreach($flag in @('capture_active','capture_permitted','optimizing','connected','relay_connected')){
 $reply=New-TestIdleReply
 $reply.$flag=$true
 if(Test-VeliqUpdateReady $reply '0.3.888'){throw "FALSE_IDLE_$flag"}
 $reply.$flag='false'
 if(Test-VeliqUpdateReady $reply '0.3.888'){throw "WRONG_TYPE_$flag"}
}
$reply=New-TestIdleReply
$reply.backend.ready=$true
if(Test-VeliqUpdateReady $reply){throw 'BACKEND_READY_WHILE_DISABLED'}
$reply=New-TestIdleReply
$reply.PSObject.Properties.Remove('lifecycle')
if(Test-VeliqUpdateReady $reply '0.3.888'){throw 'LIVE_UPDATER_DISABLED'}
$reply.auto_updater.enabled=$true
if(!(Test-VeliqUpdateReady $reply '0.3.888')){throw 'ACTIVE_UPDATE_REJECTED'}
$reply.capture_permitted=$true
$reply.backend | Add-Member -NotePropertyName error -NotePropertyValue 'test'
if(Test-VeliqUpdateReady $reply '0.3.888'){throw 'CAPTURE_ERROR_MISSED'}
'PASS stopped host update, incorrect versions, failed cleanup, active and inactive worker readiness'

$reply=New-TestIdleReply
$reply.lifecycle='AWAITING_ENABLE'
if(Test-VeliqUpdateReady $reply){throw 'WRONG_WAITING_REASON'}
$reply.connection_reason=$reply.lifecycle
if(Test-VeliqUpdateReady $reply){throw 'MIXED_WAITING_REASON'}
$reply.capture_blocked_reason=$reply.lifecycle
if(!(Test-VeliqUpdateReady $reply) -or !(Test-VeliqUpdateReady $reply '0.3.888')){throw 'INITIAL_WAIT_NOT_ACCEPTED'}
if(Test-VeliqUpdateReady $reply '0.3.887'){throw 'WAITING_VERSION_MISMATCH'}
$reply.auto_updater.enabled=$true
if(Test-VeliqUpdateReady $reply){throw 'WORKER_ALIVE'}
$reply.auto_updater.enabled=$false
$reply.PSObject.Properties.Remove('connected')
if(Test-VeliqUpdateReady $reply){throw 'MISSING_FIELD'}
'PASS first enable, contradictory reasons, unknown flags, version, worker'
