# Machine administrator policy. Setup supplies a default only for a missing key. No service/GUI restart or Setup launch.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][bool]$Enabled,[switch]$OnlyIfMissing)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if(![Environment]::Is64BitProcess){throw 'CLUB_UPDATE_POLICY_REQUIRES_64BIT_HOST'}
. (Join-Path $PSScriptRoot 'common.ps1');Assert-Administrator
$path='HKLM:\SOFTWARE\VELIQ\ClubUpdates'
function Assert-ClubPolicyAcl {
 $existing=Get-Acl -LiteralPath $path
 $owner=$existing.GetOwner([Security.Principal.SecurityIdentifier]).Value
 if($owner -notin @('S-1-5-18','S-1-5-32-544') -or !$existing.AreAccessRulesProtected){throw 'CLUB_UPDATE_FOREIGN_POLICY_PRESERVED'}
 $rules=@($existing.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
 if($rules.Count -ne 2){throw 'CLUB_UPDATE_FOREIGN_POLICY_PRESERVED'}
 $seen=@{}
 foreach($rule in $rules){
  $sid=$rule.IdentityReference.Value
  if($sid -notin @('S-1-5-18','S-1-5-32-544') -or $seen.ContainsKey($sid) -or $rule.AccessControlType -ne 'Allow' -or $rule.RegistryRights -ne 'FullControl'){throw 'CLUB_UPDATE_FOREIGN_POLICY_PRESERVED'}
  $seen[$sid]=$true
 }
}
$exists=Test-Path -LiteralPath $path -ErrorAction Stop
if($exists){
 if($OnlyIfMissing){return}
 Assert-ClubPolicyAcl
}
$acl=[Security.AccessControl.RegistrySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
foreach($sid in @('S-1-5-18','S-1-5-32-544')){
 $acl.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','Allow'))
}
if(!$exists){
 # Create the parent explicitly on a clean machine. Do not use -Force on
 # registry keys: a concurrent administrator's key must never be replaced.
 $parent='HKLM:\SOFTWARE\VELIQ'
 if(!(Test-Path -LiteralPath $parent -ErrorAction Stop)){
  $null=New-Item -Path $parent -ErrorAction Stop
 }
 $null=New-Item -Path $path -ErrorAction Stop
 Set-Acl -LiteralPath $path -AclObject $acl
 Assert-ClubPolicyAcl
}
# Disarm before schema changes; publish the enabled bit last.
$null=New-ItemProperty -LiteralPath $path -Name AutoInstall -Value 0 -PropertyType DWord -Force
$null=New-ItemProperty -LiteralPath $path -Name Version -Value 1 -PropertyType DWord -Force
if($Enabled){$null=New-ItemProperty -LiteralPath $path -Name AutoInstall -Value 1 -PropertyType DWord -Force}
$saved=Get-ItemProperty -LiteralPath $path -Name Version,AutoInstall -ErrorAction Stop
if($saved.Version -isnot [int] -or $saved.Version -ne 1 -or $saved.AutoInstall -isnot [int] -or $saved.AutoInstall -ne [int]$Enabled){
 throw 'CLUB_UPDATE_POLICY_READBACK_FAILED'
}
Write-Output ('CLUB_BACKGROUND_UPDATES_'+$(if($Enabled){'ENABLED'}else{'DISABLED'})+'; applies on next check; no processes restarted')
