# Run the updater's atomic swap on inert files only. No SCM, registry, driver or network.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
function Check($ok,[string]$why){if(!$ok){throw $why}}
function Reject([string]$reason,[scriptblock]$action){
 try{& $action|Out-Null}catch{if($_.Exception.Message -ceq $reason){return};throw}
 throw "EXPECTED_$reason"
}
$path=Join-Path $PSScriptRoot '../../tools/windows/update-service.ps1'
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$null,[ref]$errors)
if($errors){throw $errors[0]}
foreach($name in 'Assert-VeliqSwapFile','Invoke-VeliqServiceSwapOnce','Install-VeliqServiceBinary','Remove-VeliqServicePending'){
 $fn=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
 if(!$fn){throw "MISSING_$name"}
 . ([scriptblock]::Create($fn.Extent.Text))
}
$call=$ast.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Install-VeliqServiceBinary'},$true)
Check ($call.Count -eq 1 -and $call[0].Extent.Text -ceq 'Install-VeliqServiceBinary $pending $target $candidateProxyHash $previousHash') 'main updater does not use pinned swap'
$root=Join-Path ([IO.Path]::GetTempPath()) ('veliq swap '+[guid]::NewGuid().ToString('N'))
$pending=Join-Path $root 'candidate.mock'
$target=Join-Path $root 'installed.mock'
$script:handle=$null
function Reset-Fixture {
 [IO.File]::WriteAllText($pending,'new')
 [IO.File]::WriteAllText($target,'old')
 $script:attempts=0;$script:sleeps=0;$script:failures=0;$script:mutation=''
 $script:hr=-2147024864
}
function Start-Sleep([int]$Milliseconds){
 Check ($Milliseconds -gt 0 -and $Milliseconds -le 100) 'unbounded sleep interval'
 $script:sleeps++
 if($script:handle){$script:handle.Dispose();$script:handle=$null}
 if($script:mutation -eq 'pending'){[IO.File]::WriteAllText($pending,'foreign')}
 if($script:mutation -eq 'target'){[IO.File]::WriteAllText($target,'foreign')}
 if($script:mutation -eq 'missing'){[IO.File]::Delete($pending)}
}
try{
 [void][IO.Directory]::CreateDirectory($root)
 Reset-Fixture
 $next=(Get-FileHash -LiteralPath $pending).Hash
 $previous=(Get-FileHash -LiteralPath $target).Hash
 function Swap {Install-VeliqServiceBinary $pending $target $next $previous}
 function Done {Check (!(Test-Path -LiteralPath $pending) -and [IO.File]::ReadAllText($target) -ceq 'new') 'incomplete atomic swap'}
 Swap
 Done
 Check ($script:sleeps -eq 0) 'unexpected wait on free files'
 if([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT){
  foreach($locked in $target,$pending){
   Reset-Fixture
   $script:handle=[IO.File]::Open($locked,'Open','Read','ReadWrite')
   Swap
   Done
   Check (!$script:handle -and $script:sleeps -eq 1) 'native Windows sharing violation missed'
  }
  Write-Host 'PASS native Windows sharing violation on either file'
 }
 # Emulate wrapped Win32 IOExceptions on every platform. Keep the real atomic
 # operation for the successful attempt, including the null backup argument.
 $script:replace=(Get-Command Invoke-VeliqServiceSwapOnce -CommandType Function).ScriptBlock
 function Invoke-VeliqServiceSwapOnce([string]$candidate,[string]$installed){
  $script:attempts++
  if($script:attempts -le $script:failures){
   $exc=[IO.IOException]::new('synthetic',$script:hr)
   throw [Exception]::new('wrapped',$exc)
  }
  & $script:replace $candidate $installed
 }
 foreach($transient in -2147024864,-2147024863){
  Reset-Fixture
  $script:hr=$transient;$script:failures=2
  Swap
  Done
  Check ($script:sleeps -eq 2 -and $script:attempts -eq 3) 'wrapped error not retried exactly twice'
 }
 foreach($other in -2147024891,-2147024784,-2147024894,32){
  Reset-Fixture
  $script:hr=$other;$script:failures=1
  Reject 'wrapped' {Swap}
  Check ($script:sleeps -eq 0 -and $script:attempts -eq 1) 'permanent error retried'
  Check ([IO.File]::ReadAllText($target) -ceq 'old') 'permanent error changed old file'
 }
 foreach($change in 'target','pending'){
  Reset-Fixture
  $script:failures=1;$script:mutation=$change
  Reject 'INSTALL_SERVICE_FILE_CHANGED' {Swap}
  Check ($script:sleeps -eq 1 -and $script:attempts -eq 1) 'changed file replaced'
  Check ([IO.File]::ReadAllText((Get-Variable -Name $change -ValueOnly)) -ceq 'foreign') 'foreign file overwritten'
 }
 Reset-Fixture
 $script:failures=1;$script:mutation='missing'
 $failed=$false
 try{Swap}catch{$failed=$true}
 Check ($failed -and $script:sleeps -eq 1 -and $script:attempts -eq 1 -and [IO.File]::ReadAllText($target) -ceq 'old') 'missing source retried'
 Reset-Fixture
 $script:failures=100
 Reject 'INSTALL_SERVICE_FILE_BUSY' {Swap}
 Check ($script:sleeps -ge 1 -and $script:sleeps -le 30 -and $script:attempts -eq ($script:sleeps+1)) 'unbounded busy retry'
 Check ([IO.File]::ReadAllText($target) -ceq 'old' -and [IO.File]::ReadAllText($pending) -ceq 'new') 'busy pair mutated'
 # If the lock outlives the retry window, cleanup must not mask the error.
 $script:removeCalls=0;$script:resumed=$false
 & {
  function Remove-Item { $script:removeCalls++;throw 'synthetic deletion refusal' }
  try{
   try{throw 'INSTALL_SERVICE_FILE_BUSY'}finally{
    Remove-VeliqServicePending $pending $true $next
    $script:resumed=$true
   }
  }catch{Check ($_.Exception.Message -ceq 'INSTALL_SERVICE_FILE_BUSY') 'cleanup masked primary error'}
  Check ($script:removeCalls -eq 1 -and $script:resumed) 'cleanup interrupted recovery'
  [IO.File]::WriteAllText($pending,'foreign')
  Remove-VeliqServicePending $pending $true $next
  Check ($script:removeCalls -eq 1) 'cleanup attempted to remove a changed file'
 }
 Reset-Fixture
 Remove-VeliqServicePending $pending $true $next
 Check (!(Test-Path -LiteralPath $pending)) 'normal cleanup incomplete'
 Write-Host 'PASS service swap, transient locks, bounded failure, permanent errors, changed or missing files and cleanup'
}finally{
 if($script:handle){$script:handle.Dispose()}
 if([IO.Directory]::Exists($root)){[IO.Directory]::Delete($root,$true)}
}
