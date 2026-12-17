# Exercise only file helpers from transaction.ps1. No registry, GUI or service actions.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$scriptFile=Join-Path $PSScriptRoot '../../installer/transaction.ps1'
. (Join-Path $PSScriptRoot '../../installer/install-safety.ps1')
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($scriptFile,[ref]$null,[ref]$errors)
if($errors){throw $errors[0]}
$wanted=@('Assert-TransactionParents','Get-InnoSnapshotFiles','Save-InnoSnapshot','Assert-InnoSnapshot','Restore-InnoSnapshot')
$functions=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $wanted},$true))
if($functions.Count -ne $wanted.Count){throw 'MISSING_INNO_SNAPSHOT_HELPERS'}
foreach($fn in $functions){. ([scriptblock]::Create($fn.Extent.Text))}
function Reject([string]$why,[scriptblock]$probe){
 try{& $probe|Out-Null}catch{if($_.Exception.Message -ceq $why){return};throw}
 throw "EXPECTED_$why"
}
$lab=Join-Path ([IO.Path]::GetTempPath()) ('veliq-fixture-'+[guid]::NewGuid().ToString('N'))
$app=Join-Path $lab 'app with spaces'
function Folder([string]$name){
 $dir=Join-Path $lab $name
 [void][IO.Directory]::CreateDirectory($dir)
 return $dir
}
function RoundTrip($entries){
 $json=@{inno=$entries}|ConvertTo-Json -Depth 5
 $restored=$json|ConvertFrom-Json
 if($null -eq $restored.inno){throw 'LOST_ARRAY'}
 $restored.inno
}
try{
 $app=Folder 'app with spaces'
 $copy=Folder 'saved'
 $empty=@(RoundTrip @(Save-InnoSnapshot $app $copy ''))
 Restore-InnoSnapshot $app $copy $empty
 $expected=@{'unins000.dat'='';'unins000.exe'='orphan';'unins001.exe'='registered';'unins001.dat'='data';'unins001.msg'='lang';'unins999.dat'='extra'}
 foreach($name in $expected.Keys){[IO.File]::WriteAllText((Join-Path $app $name),$expected[$name])}
 $foreign=Join-Path $app 'unins001.dat.bak'
 [IO.File]::WriteAllText($foreign,'foreign')
 $registered=Join-Path $app 'unins001.exe'
 $script:command='"'+$registered+'"'
 # Both paths are recognized as the same VELIQ installation by the wizard.
 # Preparation and recovery must agree, including a nonzero uninstaller slot.
 $registration=@{DisplayName='VELIQ';InstallLocation=$app;UninstallString=$script:command}
 foreach($location in @($app,($app+'\'),$app.ToUpperInvariant())){
  $registration.InstallLocation=$location
  if((Get-VeliqRegisteredUninstaller $app $registration) -ine 'unins001.exe'){throw 'REGISTERED_LOCATION_REFUSED'}
 }
 foreach($location in @('',($app+'\\'),($app+'\..'),($app+'2\'),$lab,($app+' '))){
  $registration.InstallLocation=$location
  Reject 'INSTALL_FOREIGN_UNINSTALL_KEY' {Get-VeliqRegisteredUninstaller $app $registration}
 }
 $registration.InstallLocation=$app
 foreach($invalid in @('',($script:command+' /silent'),(Join-Path $lab 'unins001.exe'),(Join-Path $app 'other.exe'))){
  $registration.UninstallString=$invalid
  Reject 'INSTALL_FOREIGN_UNINSTALL_KEY' {Get-VeliqRegisteredUninstaller $app $registration}
 }
 $registration.UninstallString=$script:command
 $registration.DisplayName='Other product'
 Reject 'INSTALL_FOREIGN_UNINSTALL_KEY' {Get-VeliqRegisteredUninstaller $app $registration}
 function Read-VeliqRebootRegistry {return $script:command}
 function Get-VeliqTemporaryRoots {return $lab}
 function Read-VeliqFileVersion {return @{FileDescription='Setup/Uninstall';ProductName='VELIQ';CompanyName='VELIQ'}}
 $cloneDir=Folder 'iu-test.tmp'
 $clone=Join-Path $cloneDir '_unins.tmp'
 [IO.File]::WriteAllText($clone,'registered')
 if(!(Test-VeliqInnoCleanupDirectory $cloneDir $app)){throw 'ACTIVE_CLONE_REFUSED'}
 [IO.File]::WriteAllText($clone,'orphan')
 if(Test-VeliqInnoCleanupDirectory $cloneDir $app){throw 'INACTIVE_CLONE_ACCEPTED'}
 $items=@(RoundTrip @(Save-InnoSnapshot $app $copy ('"'+$registered+'"')))
 if($items.Count -ne $expected.Count){throw 'SNAPSHOT_INCOMPLETE'}
 [void](Save-InnoSnapshot $app (Folder 'plain') $registered)
 Reject 'INSTALL_ACTIVE_UNINSTALL_PAIR_MISSING' {Save-InnoSnapshot $app (Folder 'empty') (Join-Path $app 'unins000.exe')}
 Reject 'INSTALL_FOREIGN_UNINSTALL_KEY' {Save-InnoSnapshot $app (Folder 'outside') (Join-Path $lab 'unins001.exe')}
 foreach($name in $expected.Keys){[IO.File]::WriteAllText((Join-Path $app $name),'candidate')}
 [IO.File]::Delete($registered)
 Restore-InnoSnapshot $app $copy $items
 foreach($name in $expected.Keys){
  if([IO.File]::ReadAllText((Join-Path $app $name)) -cne $expected[$name]){throw 'WRONG_RESTORED_BYTES'}
 }
 if([IO.File]::ReadAllText($foreign) -cne 'foreign'){throw 'FOREIGN_CHANGED'}
 $bad=@($items|ForEach-Object {$_.PSObject.Copy()})
 $bad[0].name='../unexpected'
 Reject 'INSTALL_INVALID_UNINSTALL_NAME' {Restore-InnoSnapshot $app $copy $bad}
 [IO.File]::WriteAllText($registered,'unchanged')
 [IO.File]::WriteAllText((Join-Path $copy 'unins001.dat'),'tampered')
 Reject 'INSTALL_UNINSTALL_HASH_CHANGED' {Restore-InnoSnapshot $app $copy $items}
 if([IO.File]::ReadAllText($registered) -cne 'unchanged'){throw 'PARTIAL_RESTORE'}
 [IO.File]::Delete((Join-Path $copy 'unins001.dat'))
 Reject 'INSTALL_UNINSTALL_COUNT_CHANGED' {Restore-InnoSnapshot $app $copy $items}
 [void](Folder 'app with spaces/unins004.exe')
 Reject 'INSTALL_INVALID_UNINSTALL_FILE' {Get-InnoSnapshotFiles $app}
 'PASS isolated Inno files, empty set, numbered slots, registration, restore and rejection cases'
}finally{
 if(Test-Path -LiteralPath $lab){Remove-Item -LiteralPath $lab -Recurse -Force}
}
