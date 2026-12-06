[CmdletBinding()]
param([string]$Repository=(Join-Path $PSScriptRoot '..\..'))
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'release-version.ps1')
$v=Get-VeliqReleaseVersion $Repository
$output=Join-Path $Repository 'services/client-service/cmd/service/version_windows_amd64.syso'
$json=Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N')+'.json')
try {
 $fixed=@{Major=$v.Major;Minor=$v.Minor;Patch=$v.Patch;Build=0}
 $resource=@{FixedFileInfo=@{FileVersion=$fixed;ProductVersion=$fixed;FileFlagsMask='3f';FileFlags='00';FileOS='040004';FileType='01';FileSubType='00'};StringFileInfo=@{FileVersion=$v.Version;ProductVersion=$v.Version;ProductName='VELIQ';FileDescription='VELIQ service';OriginalFilename='veliq-service.exe'};VarFileInfo=@{Translation=@{LangID='0409';CharsetID='04B0'}}}
 [IO.File]::WriteAllText($json,($resource|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
 & go run github.com/josephspurrier/goversioninfo/cmd/goversioninfo@v1.4.0 -64 -o $output $json
 if($LASTEXITCODE){throw 'SERVICE_VERSION_RESOURCE_FAILED'}
} finally {Remove-Item -LiteralPath $json -Force -ErrorAction SilentlyContinue}
