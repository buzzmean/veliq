# Fixture only. No executable, registry, services, or network access.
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
 function Start-Process($FilePath,$ArgumentList,$WindowStyle,[switch]$PassThru,$ErrorAction){
  if($FilePath -cne $stub -or $ArgumentList -cne ('-release-update-proxy -config "'+$stub+'"')){throw 'BAD_HELPER'}
  $script:invocations++
  if(!$script:leave){[IO.File]::Delete($journal)}
  $child=[pscustomobject]@{Handle=1;ExitCode=0}
  $child|Add-Member ScriptMethod WaitForExit {if($args.Count){return $true}}
  $child|Add-Member ScriptMethod Dispose {}
  return $child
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
