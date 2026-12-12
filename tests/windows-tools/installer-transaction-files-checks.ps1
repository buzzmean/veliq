# Snapshot/restore only, in a workspace fixture. No service installation or GUI.
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(Get-Service VELIQ -ErrorAction SilentlyContinue){throw 'FILES_FIXTURE_REQUIRES_ABSENT_SERVICE'}
if(Test-Path -LiteralPath (Join-Path $env:ProgramData 'VELIQ')){throw 'FILES_FIXTURE_PRESERVES_EXISTING_STATE'}
$key='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{E18D91DB-2E64-4405-A05E-AB15A4192318}_is1'
if(Test-Path -LiteralPath $key){throw 'FILES_FIXTURE_PRESERVES_EXISTING_REGISTRATION'}
foreach($folder in @('CommonPrograms','CommonDesktopDirectory')){
 if(Test-Path -LiteralPath (Join-Path ([Environment]::GetFolderPath($folder)) 'VELIQ.lnk')){throw 'FILES_FIXTURE_PRESERVES_EXISTING_SHORTCUT'}
}
$base=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../bin'))
$fixture=Join-Path $base ('transaction-test-'+[guid]::NewGuid().ToString('N'))
$app=Join-Path $fixture 'app';$backup=Join-Path $fixture 'backup';$log=Join-Path $fixture 'diagnostics.jsonl'
$script=Join-Path $PSScriptRoot '../../installer/transaction.ps1'
$hostExe=if($PSVersionTable.PSEdition -eq 'Desktop'){Join-Path $PSHOME 'powershell.exe'}else{Join-Path $PSHOME 'pwsh.exe'}
try{
 [void][IO.Directory]::CreateDirectory((Join-Path $app 'gui'))
 [IO.File]::WriteAllText((Join-Path $app 'VELIQ.exe'),'old GUI bytes')
 [IO.File]::WriteAllText((Join-Path $app 'gui/data.dll'),'old library bytes')
 [IO.File]::WriteAllText((Join-Path $app 'unins000.dat'),'')
 [IO.File]::WriteAllText((Join-Path $app 'unins001.exe'),'active uninstaller')
 [IO.File]::WriteAllText((Join-Path $app 'unins001.dat'),'old uninstall bytes')
 & $hostExe -NoProfile -File $script -Action Prepare -AppDirectory $app -TransactionDirectory $backup -DiagnosticFile $log
 if($LASTEXITCODE){if(Test-Path -LiteralPath $log){Get-Content -LiteralPath $log -Tail 4|Write-Output};throw 'FILES_PREPARE_FAILED'}
 $incoming=Join-Path $fixture 'incoming.exe'
 [IO.File]::WriteAllText($incoming,'verified candidate GUI bytes')
 $incomingHash=(Get-FileHash -LiteralPath $incoming -Algorithm SHA256).Hash.ToLowerInvariant()
 & $hostExe -NoProfile -File $script -Action ReplaceGui -AppDirectory $app -TransactionDirectory $backup -DiagnosticFile $log -IncomingGui $incoming -IncomingGuiSha256 ('0'*64)
 if($LASTEXITCODE -ne 1 -or [IO.File]::ReadAllText((Join-Path $app 'VELIQ.exe')) -cne 'old GUI bytes'){throw 'FILES_GUI_INVALID_SOURCE_CHANGED_TARGET'}
 & $hostExe -NoProfile -File $script -Action ReplaceGui -AppDirectory $app -TransactionDirectory $backup -DiagnosticFile $log -IncomingGui $incoming -IncomingGuiSha256 $incomingHash
 if($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath (Join-Path $app 'VELIQ.exe')).Hash.ToLowerInvariant() -cne $incomingHash){throw 'FILES_GUI_EXCLUSIVE_COPY_FAILED'}
 [IO.File]::WriteAllText((Join-Path $app 'VELIQ.exe'),'new failed GUI bytes')
 [IO.File]::WriteAllText((Join-Path $app 'unins000.dat'),'wrong')
 [IO.File]::WriteAllText((Join-Path $app 'unins001.dat'),'changed')
 [IO.File]::Delete((Join-Path $app 'unins001.exe'))
 [void][IO.Directory]::CreateDirectory((Join-Path $app 'service'))
 [IO.File]::WriteAllText((Join-Path $app 'service/new.exe'),'new payload')
 & $hostExe -NoProfile -File $script -Action Rollback -AppDirectory $app -TransactionDirectory $backup -DiagnosticFile $log -DeferGuiResume
 if($LASTEXITCODE){if(Test-Path -LiteralPath $log){Get-Content -LiteralPath $log -Tail 4|Write-Output};throw 'FILES_ROLLBACK_FAILED'}
 & $hostExe -NoProfile -File $script -Action ResumeRollback -AppDirectory $app -TransactionDirectory $backup -DiagnosticFile $log
 if($LASTEXITCODE){throw 'FILES_ROLLBACK_RESUME_FAILED'}
 foreach($pair in @(@('VELIQ.exe','old GUI bytes'),@('gui/data.dll','old library bytes'),@('unins000.dat',''),@('unins001.exe','active uninstaller'),@('unins001.dat','old uninstall bytes'))){
  if([IO.File]::ReadAllText((Join-Path $app $pair[0])) -cne $pair[1]){throw 'FILES_PREVIOUS_BYTES_NOT_RESTORED'}
 }
 if(Test-Path -LiteralPath (Join-Path $app 'service/new.exe')){throw 'FILES_NEW_PAYLOAD_NOT_REMOVED'}
 if((Get-Content -Raw -LiteralPath $log) -notmatch 'TRANSACTION_ROLLED_BACK'){throw 'FILES_DIAGNOSTICS_MISSING'}
 # The actual child process must preserve a safe machine-readable error code.
 $errorFile=Join-Path $fixture 'prepare.error'
 & $hostExe -NoProfile -File $script -Action Prepare -AppDirectory $app -TransactionDirectory $backup -DiagnosticFile $log -ErrorFile $errorFile
 if($LASTEXITCODE -ne 1 -or [IO.File]::ReadAllText($errorFile) -cne 'INSTALL_TRANSACTION_ALREADY_PREPARED'){throw 'FILES_PREPARE_ERROR_CODE_NOT_PRESERVED'}
 # The expected negative probe passed; do not leak its native failure status
 # into the caller's successful PowerShell test step.
 $global:LASTEXITCODE=0
 Write-Output 'PASS real snapshot/restore of GUI, library and uninstall metadata; no service/task/registry/shortcut mutation'
}finally{
 $resolved=[IO.Path]::GetFullPath($fixture)
 if(!$resolved.StartsWith($base+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'FILES_FIXTURE_CLEANUP_TARGET_INVALID'}
 if(Test-Path -LiteralPath $resolved){Remove-Item -LiteralPath $resolved -Recurse -Force}
}
