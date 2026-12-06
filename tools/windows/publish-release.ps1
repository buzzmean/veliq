# Owner release: build Setup from a clean commit, sign the manifest on the
# control-plane host with the existing config key (clients already trust it),
# and publish both files as a GitHub release of buzzmean/veliq. Installed PCs
# pick it up within ~6 h (club images excluded).
[CmdletBinding()]
param(
 [string]$SignHost='146.0.77.98',
 [string]$Repository='buzzmean/veliq',
 [switch]$SkipBuild
)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$repo=(Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$dirty=@(& git -C $repo status --porcelain --untracked-files=no);if($dirty.Count){throw 'RELEASE_TRACKED_CHANGES_PRESENT'}
$commit=(& git -C $repo rev-parse HEAD).Trim()
. (Join-Path $PSScriptRoot 'release-version.ps1')
$release=Get-VeliqReleaseVersion $repo;$build=$release.Build
if(!$SkipBuild){
 & (Join-Path $PSScriptRoot 'build-e2e.ps1') | Out-Null
 & (Join-Path $PSScriptRoot 'build-desktop.ps1') | Out-Null
 & (Join-Path $PSScriptRoot 'build-setup.ps1') -ExpectedCommit $commit | Out-Null
}
$setup=Join-Path $repo 'bin\installer\VELIQ-Setup.exe'
foreach($file in @($setup,(Join-Path $repo 'bin/release/VELIQ.exe'),(Join-Path $repo 'bin/windows-e2e/veliq-service.exe'))){Assert-VeliqEmbeddedVersion $file $release.Version}
$item=Get-Item -LiteralPath $setup
$manifest=[ordered]@{build=$build;version=$release.Version;commit=$commit;setup_size=$item.Length;setup_sha256=(Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToLowerInvariant()}
$receipt=Get-Content -LiteralPath (Join-Path $repo 'bin/installer/versions.json') -Raw|ConvertFrom-Json
if($receipt.version -ne $manifest.version -or $receipt.build -ne $manifest.build -or $receipt.commit -ne $manifest.commit){throw 'RELEASE_MANIFEST_VERSION_MISMATCH'}
foreach($record in $receipt.files){
 $path=switch($record.File){'VELIQ-Setup.exe'{$setup};'VELIQ.exe'{Join-Path $repo 'bin/release/VELIQ.exe'};'veliq-service.exe'{Join-Path $repo 'bin/windows-e2e/veliq-service.exe'};default{throw 'RELEASE_UNKNOWN_BINARY'}}
 if((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $record.SHA256){throw 'RELEASE_RECEIPT_HASH_MISMATCH'}
}
$work=Join-Path $repo 'bin\release-publish';[void][IO.Directory]::CreateDirectory($work)
$plain=Join-Path $work 'manifest.json';$signed=Join-Path $work 'veliq-release.json';$silentSigned=Join-Path $work 'veliq-release-silent-v1.json'
[IO.File]::WriteAllText($plain,($manifest|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))

# Signing helper lives on the CP host; the key never leaves it.
$signer=Join-Path $work 'release-sign'
$env:GOOS='linux';$env:GOARCH='amd64'
try{& go build -trimpath -o $signer (Join-Path $repo 'tools\release-sign');if($LASTEXITCODE){throw 'RELEASE_SIGNER_BUILD_FAILED'}}finally{Remove-Item Env:GOOS,Env:GOARCH}
# Временный helper не заменяет инструменты работающего сервера.
$remote='/tmp/veliq-sign-'+[Guid]::NewGuid().ToString('N')
try {
 & scp -q -o BatchMode=yes $signer ("root@${SignHost}:${remote}");if($LASTEXITCODE){throw 'RELEASE_SIGNER_UPLOAD_FAILED'}
 & scp -q -o BatchMode=yes $plain ("root@${SignHost}:${remote}.json");if($LASTEXITCODE){throw 'RELEASE_MANIFEST_UPLOAD_FAILED'}
 foreach($entry in @(@($signed,''),@($silentSigned,'-silent-v1'))){
  $out=& ssh -o BatchMode=yes "root@$SignHost" ("chmod 700 $remote && $remote "+$entry[1]+" < $remote.json")
  if($LASTEXITCODE -or !$out){throw 'RELEASE_SIGN_FAILED'}
  [IO.File]::WriteAllText($entry[0],($out -join "`n"),[Text.UTF8Encoding]::new($false))
 }
}finally{& ssh -o BatchMode=yes "root@$SignHost" ("rm -f -- $remote $remote.json")}

# GitHub release with the git credential already stored for this repository.
# Feed git from a file: Windows PowerShell 5.1 pipes native input with a BOM.
$query=Join-Path $work 'credential-query.txt';[IO.File]::WriteAllText($query,"protocol=https`nhost=github.com`n`n",[Text.UTF8Encoding]::new($false))
$cred=& cmd.exe /d /c ('git credential fill < "'+$query+'"');Remove-Item -LiteralPath $query -Force
$token=(($cred | Where-Object {$_ -like 'password=*'}) -replace '^password=','')
if(!$token){throw 'GITHUB_CREDENTIAL_REQUIRED; run git credential-manager github login'}
$headers=@{Authorization="Bearer $token";Accept='application/vnd.github+json';'User-Agent'='VELIQ-release'}
$tag="v$($manifest.version)"
$body=@{tag_name=$tag;target_commitish=$commit;name="VELIQ $($manifest.version)";body="Сборка $build ($($commit.Substring(0,12))).";draft=$true}|ConvertTo-Json
$rel=Invoke-RestMethod -Method Post -Uri "https://api.github.com/repos/$Repository/releases" -Headers $headers -Body ([Text.Encoding]::UTF8.GetBytes($body)) -ContentType 'application/json; charset=utf-8'
$upload=$rel.upload_url -replace '\{.*\}$',''
foreach($asset in @(@($setup,'VELIQ-Setup.exe','application/octet-stream'),@($signed,'veliq-release.json','application/json'),@($silentSigned,'veliq-release-silent-v1.json','application/json'))){
 [void](Invoke-RestMethod -Method Post -Uri ($upload+'?name='+$asset[1]) -Headers $headers -InFile $asset[0] -ContentType $asset[2])
}
[void](Invoke-RestMethod -Method Patch -Uri $rel.url -Headers $headers -Body '{"draft":false,"make_latest":"true"}' -ContentType 'application/json')
Write-Host "RELEASE_PUBLISHED $tag build=$build sha256=$($manifest.setup_sha256) url=$($rel.html_url)"
