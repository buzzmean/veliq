# Isolated Windows PowerShell / pwsh fixture. Only synthetic files are opened.
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$installer=Join-Path $PSScriptRoot '../../installer'
. (Join-Path $installer 'install-safety.ps1')
function Read-VeliqRebootRegistry {return $null}
function Check($ok,[string]$why){if(!$ok){throw $why}}
function Reject([string]$reason,[scriptblock]$action){
 try{& $action|Out-Null}catch{if($_.Exception.Message -ceq $reason){return};throw}
 throw "EXPECTED_$reason"
}
# Load the real file-copy code without executing the transaction or locating processes.
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $installer 'transaction.ps1'),[ref]$null,[ref]$errors)
if($errors){throw $errors[0]}
foreach($name in 'Assert-TransactionParents','Assert-TransactionTree','Replace-OwnedGui'){
 $fn=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
 if(!$fn){throw "MISSING_$name"}
 . ([scriptblock]::Create($fn.Extent.Text))
}
function Stop-OwnedGui {}
# Release a real shared handle on the first retry. This cannot race a slow CI runner.
function Start-Sleep([int]$Milliseconds){
 Check ($Milliseconds -gt 0 -and $Milliseconds -le 100) 'retry interval'
 Check ($null -ne $script:reader) 'uncontended operation attempted a wait'
 $script:reader.Dispose();$script:reader=$null
 $script:retries++
}
function Write-VeliqInstallDiagnostic([string]$Stage,$Evidence){
 if($Stage -eq 'GUI_COPY_WAIT'){
  Check ($Evidence.native_code -in @(32,33,11)) 'PowerShell wrapper code used instead of native error'
  $script:copyWait++
 }
}
foreach($hr in @(-2147024864,-2147024863)){
 $io=[IO.IOException]::new('fixture',$hr)
 Check (Test-VeliqSharingViolation ([Exception]::new('wrapper',$io))) 'native share/lock error lost'
}
foreach($hr in @(-2147024891,-2147024784,-2147024894,32)){
 Check (!(Test-VeliqSharingViolation ([IO.IOException]::new('other',$hr)))) 'permanent error retried as sharing violation'
}
$base=Join-Path ([IO.Path]::GetTempPath()) ('veliq-715-'+[guid]::NewGuid().ToString('N'))
$saved=$env:ProgramData
$script:reader=$null
try{
 $env:ProgramData=Join-Path $base 'data'
 $app=Join-Path $base 'app with spaces'
 [void][IO.Directory]::CreateDirectory((Join-Path $app 'tools/windows'))
 $target=Join-Path $app 'VELIQ.exe'
 $nested=Join-Path $app 'tools/windows/old.ps1'
 $IncomingGui=Join-Path $base 'incoming.exe'
 $SilentVersion=''
 [IO.File]::WriteAllText($IncomingGui,'candidate')
 $IncomingGuiSha256=(Get-FileHash -LiteralPath $IncomingGui).Hash.ToLowerInvariant()
 foreach($file in @($target,$nested)){[IO.File]::WriteAllText($file,'legacy-715')}
 $script:retries=0;$script:copyWait=0
 Assert-VeliqInstallPreflight $app
 foreach($file in @($target,$nested)){
  $script:reader=[IO.File]::Open($file,'Open','Read','Read')
  Assert-VeliqInstallPreflight $app
  Check (!$script:reader -and [IO.File]::ReadAllText($file) -ceq 'legacy-715') 'preflight mutated old files'
 }
 Check ($script:retries -eq 2) 'expected a single retry for each reader'
 $hash=$IncomingGuiSha256
 $IncomingGuiSha256='0'*64
 Reject 'INSTALL_GUI_SOURCE_HASH_MISMATCH' {Replace-OwnedGui}
 Check ([IO.File]::ReadAllText($target) -ceq 'legacy-715') 'wrong incoming hash modified target'
 $IncomingGuiSha256=$hash
 $script:reader=[IO.File]::Open($target,'Open','Read','Read')
 Replace-OwnedGui
 Check ($script:copyWait -eq 1 -and $script:retries -eq 3 -and !$script:reader) 'copy did not wait for reader'
 Check ((Get-FileHash -LiteralPath $target).Hash -ieq $hash) 'candidate bytes differ'
 Replace-OwnedGui
 Check ($script:retries -eq 3) 'unnecessary wait'
 # The silent path must still perform exactly one verified atomic replacement.
 . (Join-Path $PSScriptRoot '../../tools/windows/common.ps1')
 $SilentVersion='0.3.888'
 [IO.File]::WriteAllText($target,'legacy-715')
 $script:reader=[IO.File]::Open($target,'Open','Read','Read')
 Replace-OwnedGui
 Check ($script:retries -eq 4 -and !$script:reader) 'silent copy did not wait for reader'
 Check ((Get-FileHash -LiteralPath $target).Hash -ieq $hash) 'silent copy hash mismatch'
 Check (@(Get-ChildItem -LiteralPath $app -Force -Filter '.silent-*.tmp').Count -eq 0) 'silent copy left staging files'
 Write-Output 'PASS transient readers, native error classification, verified exclusive and silent replacements'
}finally{
 if($script:reader){$script:reader.Dispose()}
 $env:ProgramData=$saved
 if(Test-Path -LiteralPath $base){Remove-Item -LiteralPath $base -Recurse -Force}
}
