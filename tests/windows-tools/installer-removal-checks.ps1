# No live registry, service or GUI. Hold an inert mapped file until the mock GUI exits.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$installer=Join-Path $PSScriptRoot '../../installer'
. (Join-Path $installer 'install-safety.ps1')
function Get-VeliqInstallRebootState([string]$Directory){@{known=$true;required=$script:pending}}
function Check($ok,[string]$why){if(!$ok){throw $why}}
function Reject([string]$reason,[scriptblock]$probe){
 try{& $probe}catch{if($_.Exception.Message -ceq $reason){return};throw}
 throw "EXPECTED_$reason"
}
$script:pending=$false
$lab=Join-Path ([IO.Path]::GetTempPath()) ('veliq-remove-'+[guid]::NewGuid().ToString('N'))
try{
 $null=[IO.Directory]::CreateDirectory($lab)
 $gui=Join-Path $lab 'VELIQ.exe'
 $old=Join-Path $lab 'Programs/VELIQ/VELIQ.exe'
 [IO.File]::WriteAllText($gui,'stand-in')
 foreach($line in @($gui,('"'+$gui+'" --autostart'),('"'+$old+'"'))){
  Check (Test-VeliqOwnedStartupCommand $line $gui $old) 'OWNED_STARTUP_IGNORED'
 }
 foreach($line in @('','VELIQ.exe',('Other'+$gui),($gui+' --foreign'),('"'+$gui+'.other"'),($gui+' --autostart --other'))){
  Check (!(Test-VeliqOwnedStartupCommand $line $gui $old)) 'FOREIGN_STARTUP_MATCH'
 }
 $script:pending=$true
 Reject 'INSTALL_REBOOT_REQUIRED' {Assert-VeliqInstallPreflight $lab -BeforeGuiClose}
 $script:pending=$false
 $held=[IO.File]::Open($gui,'Open','Read','None')
 try{
  Assert-VeliqInstallPreflight $lab -BeforeGuiClose
  Reject 'INSTALL_FILE_IN_USE_OR_NOT_WRITABLE' {Assert-VeliqInstallPreflight $lab}
 }finally{$held.Dispose()}
 Assert-VeliqInstallPreflight $lab
 $iss=Get-Content -Raw -LiteralPath (Join-Path $installer 'setup.iss')
 $entry=[regex]::Match($iss,'(?s)function InitializeUninstall\(\): Boolean;.*?(?=procedure CurUninstallStepChanged)').Value
 Check ($entry -match 'SafeSessionArguments\(UninstallSilent\)' -and $entry -notmatch 'Exec\(|-Remove|BeginGuiUpdateBarrier') 'MUTATION_BEFORE_UNINSTALL_CONFIRM'
 $confirmed=[regex]::Match($iss,'(?s)procedure CurUninstallStepChanged.*?(?=procedure DeinitializeUninstall)').Value
 Check ($confirmed -match '(?s)if CurUninstallStep<>usUninstall then Exit;.*?BeginGuiUpdateBarrier.*? -Remove.*?RaiseException') 'UNINSTALL_CONFIRMATION_BOUNDARY'
 Check ($iss -match '(?m)^UninstallRestartComputer=no\r?$' -and $iss -notmatch '(?im)^[^;\r\n].*Flags:[^\r\n]*\b(uninsrestartdelete|restartreplace)\b') 'UNINSTALL_RESTART_POSSIBLE'
 Check ($iss -match 'QuietUninstallString' -and $iss -match ' /SILENT /NORESTART' -and $iss.Contains('if not RegisterQuietUninstall()')) 'UNATTENDED_REGISTRATION'
 $ps=Get-Content -Raw -LiteralPath (Join-Path $installer 'install-package.ps1')
 Check ($ps -match '(?s)Assert-VeliqInstallPreflight \$root -BeforeGuiClose.*?\$pipe\.WriteByte\(2\).*?Assert-VeliqInstallPreflight \$root\s+Remove-Item.*?Remove-OwnedClubBootTask.*?uninstall\.ps1') 'UNINSTALL_ORDER'
 Check ([IO.File]::ReadAllText($gui) -ceq 'stand-in') 'EXE_CHANGED'
 'PASS uninstall confirmation, preflight, current/legacy GUI, foreign startup and unattended policy'
}finally{
 if(Test-Path -LiteralPath $lab){Remove-Item -LiteralPath $lab -Force -Recurse}
}
