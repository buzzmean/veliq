# Run in a private temporary directory only. Never invoke SCM, an installer or a real GUI.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$installer=Join-Path $PSScriptRoot '../../installer'
. (Join-Path $installer 'install-safety.ps1')
function Get-VeliqInstallRebootState([string]$Directory){@{known=$true;required=$false}}
function Start-Sleep{throw 'INSTALL_TEST_UNEXPECTED_WAIT'}
function Check($test,[string]$message){if(!$test){throw $message}}
function RejectLink([scriptblock]$action){
 try{& $action}catch{if($_.Exception.Message -ceq 'INSTALL_REPARSE_POINT_REJECTED'){return};throw}
 throw 'INSTALL_TEST_FOLLOWED_LINK'
}
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $installer 'transaction.ps1'),[ref]$null,[ref]$errors)
if($errors){throw $errors[0]}
$fn=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-TransactionTree'},$true)
. ([scriptblock]::Create($fn.Extent.Text))
$probe=${function:Assert-VeliqReplaceableFile}
$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$script:budget=$null
function Assert-VeliqReplaceableFile([string]$Path,[Diagnostics.Stopwatch]$WaitBudget){
 if(!$script:budget){$script:budget=$WaitBudget}
 Check ($null -ne $WaitBudget -and [object]::ReferenceEquals($script:budget,$WaitBudget)) 'INSTALL_TEST_WAIT_BUDGET_RESET'
 Check ($seen.Add($Path)) 'INSTALL_TEST_DUPLICATE_PROBE'
 & $probe $Path $WaitBudget
}
$base=Join-Path ([IO.Path]::GetTempPath()) ('veliq-tree-'+[guid]::NewGuid().ToString('N'))
$app=Join-Path $base 'app with spaces'
$other=Join-Path $base 'other'
$path=Join-Path $app 'tools/windows'
$link=Join-Path $path 'nested'
$target=Join-Path $other 'untouched.bin'
try{
 [void][IO.Directory]::CreateDirectory($other)
 [void][IO.Directory]::CreateDirectory($path)
 [IO.File]::WriteAllText($target,'unchanged')
 Assert-VeliqInstallTree @((Join-Path $base 'does not exist'))
 $expected=@('VELIQ.exe','package.json','install-result.json','install-success.json')
 foreach($sub in 'service','driver','public','gui','installer','tools'){
  [void][IO.Directory]::CreateDirectory((Join-Path $app $sub))
  $expected+=($sub+'/.hidden')
 }
 foreach($i in 1..128){$expected+=('tools/windows/['+$i+'].bin')}
 foreach($file in $expected){[IO.File]::WriteAllText((Join-Path $app $file),'x')}
 $locked=Join-Path $path '[128].bin'
 $handle=[IO.File]::Open($locked,'Open','Read','None')
 try{Assert-TransactionTree $app}finally{$handle.Dispose()}
 Check ($seen.Count -eq 0) 'INSTALL_TEST_LIVE_TREE_PROBED'
 Assert-VeliqInstallPreflight $app
 Check ($seen.Count -eq $expected.Count) 'INSTALL_TEST_MISSING_PROBE'
 foreach($file in $expected){
  $full=Join-Path $app $file
  Check ($seen.Contains($full) -and [IO.File]::ReadAllText($full) -ceq 'x') 'INSTALL_TEST_CONTENT_OR_PROBE'
 }
 $seen.Clear()
 $script:budget=$null
 $kind=if([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT){'Junction'}else{'SymbolicLink'}
 $null=New-Item -ItemType $kind -Path $link -Target $other
 try{
  RejectLink {Assert-TransactionTree $app}
  RejectLink {Assert-VeliqInstallPreflight $app}
  RejectLink {& $probe (Join-Path $link 'untouched.bin')}
 }finally{[IO.Directory]::Delete($link)}
 Check ([IO.File]::ReadAllText($target) -ceq 'unchanged') 'INSTALL_TEST_LINK_TARGET_CHANGED'
 'PASS inventory, literal paths, locked read-only scan, one shared budget, blocked directory links'
}finally{
 if([IO.Directory]::Exists($base) -and ![IO.Directory]::Exists($link)){[IO.Directory]::Delete($base,$true)}
}
