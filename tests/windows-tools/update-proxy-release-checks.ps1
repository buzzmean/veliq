# Fixture only. No registry, services, or network access.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../../tools/windows/owner-proxy-endpoints.ps1')
$root=Join-Path ([IO.Path]::GetTempPath()) ('veliq-proxy-test-'+[Guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($root)
try{
 $journal=Join-Path $root 'lease.json'
 $stub=Join-Path $root 'stub.txt'
 [IO.File]::WriteAllText($stub,'fixture')
 $pin=(Get-FileHash -LiteralPath $stub).Hash
 $snapshot=@{path=$journal}
 $script:invocations=0
 # Exercise real short-lived children before stubbing the service call.
 $shell=(Get-Process -Id $PID).Path
 foreach($code in 0,17){
  $arguments='-NoProfile -NonInteractive -Command "[Console]::Error.Write(''fixture'');exit '+$code+'"'
  $failed=$false
  try{Invoke-VeliqProxyProcess $shell $arguments 'OWNER_PROXY_ENDPOINT' $root}
  catch{if($_.Exception.Message -ne 'OWNER_PROXY_ENDPOINT_PREPARE_FAILED'){throw};$failed=$true}
  if($failed -ne ($code -ne 0) -or [IO.File]::ReadAllText((Join-Path $root 'endpoint-prepare.stderr')) -notmatch 'fixture'){throw 'PROXY_CHILD_RESULT_LOST'}
 }
 function Invoke-VeliqProxyProcess($FilePath,$ArgumentList,$FailurePrefix){
  if($FilePath -cne $stub -or $ArgumentList -cne ('-release-update-proxy -config "'+$stub+'"') -or $FailurePrefix -ne 'OWNER_PROXY_RELEASE'){throw 'BAD_HELPER'}
  $script:invocations++
  if(!$script:leave){[IO.File]::Delete($journal)}
 }
 $script:leave=$true
 Invoke-VeliqUpdateProxyRelease $stub $stub $pin $snapshot
 [IO.File]::WriteAllText($journal,'{"installed":{"bypass":"legacy"}}')
 Invoke-VeliqUpdateProxyRelease $stub $stub $pin $snapshot
 if($script:invocations){throw 'UNEXPECTED_LAUNCH'}
 $new='fixture;status.geotrust.com;cdp.geotrust.com'
 foreach($slot in 'installed','previous'){
  $lease=@{};$lease[$slot]=@{bypass=$new}
  [IO.File]::WriteAllText($journal,($lease|ConvertTo-Json))
  $prior=$script:invocations
  try{Invoke-VeliqUpdateProxyRelease $stub $stub ('0'*64) $snapshot;throw 'HASH_ACCEPTED'}catch{if($_.Exception.Message -ne 'OWNER_PROXY_RELEASE_BINARY_CHANGED'){throw}}
  if($script:invocations -ne $prior){throw 'UNVERIFIED_HELPER'}
  $script:leave=$true
  try{Invoke-VeliqUpdateProxyRelease $stub $stub $pin $snapshot;throw 'RELEASE_NOT_VERIFIED'}catch{if($_.Exception.Message -ne 'OWNER_PROXY_RELEASE_PENDING'){throw}}
  $script:leave=$false
  Invoke-VeliqUpdateProxyRelease $stub $stub $pin $snapshot
  if($script:invocations -ne ($prior+2) -or [IO.File]::Exists($journal)){throw 'RELEASE_FAILED'}
 }
 'PASS update proxy release'
}finally{[IO.Directory]::Delete($root,$true)}
