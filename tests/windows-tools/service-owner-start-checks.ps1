# Native Windows security descriptor operations only; no SCM/ACL mutations.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../../tools/windows/service-owner-start.ps1')
Initialize-VeliqOwnerServiceStart
$owner='S-1-5-21-111-222-333-1001'
function Bytes([string]$Sddl) {
 $sd=[Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
 $b=[byte[]]::new($sd.BinaryLength);$sd.GetBinaryForm($b,0);return ,$b
}
$original='O:SYG:SYD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;LCRP;;;BU)'
$before=Bytes $original
$sd=[VeliqOwnerServiceStart]::WithStart($before,$owner)
$matching=@($sd.DiscretionaryAcl|Where-Object {$_.SecurityIdentifier.Value -eq $owner})
if($matching.Count -ne 1 -or $matching[0].AccessMask -ne 0x10){throw 'OWNER_START_ONLY_REQUIRED'}
$originalSd=[Security.AccessControl.RawSecurityDescriptor]::new($before,0)
if($originalSd.DiscretionaryAcl.Count+1 -ne $sd.DiscretionaryAcl.Count){throw 'FOREIGN_ACE_CHANGED'}
foreach($ace in $originalSd.DiscretionaryAcl) {
 $same=@($sd.DiscretionaryAcl|Where-Object {$_.SecurityIdentifier -eq $ace.SecurityIdentifier -and $_.AccessMask -eq $ace.AccessMask -and $_.AceType -eq $ace.AceType})
 if($same.Count -ne 1){throw 'FOREIGN_ACE_NOT_PRESERVED'}
}
$b=[byte[]]::new($sd.BinaryLength);$sd.GetBinaryForm($b,0)
$again=[VeliqOwnerServiceStart]::WithStart($b,$owner)
if($again.GetSddlForm('All') -cne $sd.GetSddlForm('All')){throw 'GRANT_NOT_IDEMPOTENT'}
$denied=Bytes ('D:(D;;RP;;;'+$owner+')(A;;GA;;;SY)')
$refused=$false;try{[void][VeliqOwnerServiceStart]::WithStart($denied,$owner)}catch{$refused=$_.Exception.ToString() -like '*SERVICE_START_EXPLICITLY_DENIED*'}
if(!$refused){throw 'EXPLICIT_DENY_IGNORED'}
'PASS native owner-only SERVICE_START, no STOP/config grants, foreign ACE preservation, idempotence and explicit denial; no live SCM changes'
