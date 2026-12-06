# Проверка VERSION и отказа публикации при неправильных PE-версиях.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../../tools/windows/release-version.ps1')
$repo=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$release=Get-VeliqReleaseVersion $repo
$dir=Join-Path ([IO.Path]::GetTempPath()) ('veliq-version-test-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($dir)
try {
 foreach($case in @(@('0.3.875',875),@('0.4.0',400000),@('1.0.0',10000000000))){
  [IO.File]::WriteAllText((Join-Path $dir 'VERSION'),$case[0])
  $v=Get-VeliqReleaseVersion $dir
  if($v.Version -ne $case[0] -or $v.Build -ne $case[1]){throw 'VERSION_MAPPING_FAILED'}
 }
 foreach($bad in @('0.3.01','v0.3.875','0.3.875-beta','0.3.65536','')){
  [IO.File]::WriteAllText((Join-Path $dir 'VERSION'),$bad)
  $rejected=$false;try{Get-VeliqReleaseVersion $dir|Out-Null}catch{$rejected=$true}
  if(!$rejected){throw 'INVALID_VERSION_ACCEPTED'}
 }
 foreach($file in @('bin/windows-e2e/veliq-service.exe','bin/release/VELIQ.exe')){
  $path=Join-Path $repo $file
  Assert-VeliqEmbeddedVersion $path $release.Version
  $rejected=$false;try{Assert-VeliqEmbeddedVersion $path '0.0.0'|Out-Null}catch{$rejected=$true}
  if(!$rejected){throw 'WRONG_EMBEDDED_VERSION_ACCEPTED'}
 }
 Write-Output 'RELEASE_VERSION_CHECKS_PASS'
}finally{Remove-Item -LiteralPath (Join-Path $dir 'VERSION') -Force;Remove-Item -LiteralPath $dir}
