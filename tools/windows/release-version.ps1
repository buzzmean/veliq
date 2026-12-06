# Единственный источник версии выпуска — корневой VERSION.
function Get-VeliqReleaseVersion([string]$Repository) {
 $text=[IO.File]::ReadAllText((Join-Path $Repository 'VERSION')).Trim()
 if($text -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'){throw 'RELEASE_VERSION_INVALID'}
 $parts=$text.Split('.')
 foreach($part in $parts){if([uint64]$part -gt 65535){throw 'RELEASE_VERSION_PE_RANGE'}}
 # Совместимый номер обновления существующих клиентов 0.3.x.
 $build=if($parts[0] -eq '0' -and $parts[1] -eq '3'){[uint64]$parts[2]}else{[uint64]$parts[0]*10000000000+[uint64]$parts[1]*100000+[uint64]$parts[2]}
 [pscustomobject]@{Version=$text;Build=$build;Major=[int]$parts[0];Minor=[int]$parts[1];Patch=[int]$parts[2]}
}
function Assert-VeliqEmbeddedVersion([string]$Path,[string]$Expected) {
 $info=[Diagnostics.FileVersionInfo]::GetVersionInfo((Resolve-Path -LiteralPath $Path).Path)
 foreach($field in @('FileVersion','ProductVersion')){
  # Inno Setup дополняет текстовые поля PE пробелами до фиксированной длины.
  $actual=(([string]$info.$field -split '\+')[0]).Trim()
  if($actual -ne $Expected -and $actual -ne ($Expected+'.0')){throw "RELEASE_VERSION_MISMATCH $Path $field=$actual expected=$Expected"}
 }
 $numericFile='{0}.{1}.{2}.{3}' -f $info.FileMajorPart,$info.FileMinorPart,$info.FileBuildPart,$info.FilePrivatePart
 $numericProduct='{0}.{1}.{2}.{3}' -f $info.ProductMajorPart,$info.ProductMinorPart,$info.ProductBuildPart,$info.ProductPrivatePart
 if($numericFile -ne ($Expected+'.0') -or $numericProduct -ne ($Expected+'.0')){throw "RELEASE_FIXED_VERSION_MISMATCH $Path file=$numericFile product=$numericProduct expected=$Expected"}
 [pscustomobject]@{File=[IO.Path]::GetFileName($Path);FileVersion=$info.FileVersion;ProductVersion=$info.ProductVersion;SHA256=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
}
