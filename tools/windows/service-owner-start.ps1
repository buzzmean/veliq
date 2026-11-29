# Grants only SERVICE_START to the installation owner; never STOP/configure/DACL.
# Club emergency authorization remains in the authenticated service dispatcher.
Set-StrictMode -Version Latest
function Initialize-VeliqOwnerServiceStart {
 if(-not ('VeliqOwnerServiceStart' -as [type])) {
  Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
public static class VeliqOwnerServiceStart {
 [DllImport("advapi32.dll",EntryPoint="OpenSCManagerW",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenSCManager(string a,string b,uint access);
 [DllImport("advapi32.dll",EntryPoint="OpenServiceW",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenService(IntPtr m,string name,uint access);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool QueryServiceObjectSecurity(IntPtr s,uint info,byte[] sd,uint size,out uint needed);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool SetServiceObjectSecurity(IntPtr s,uint info,byte[] sd);
 [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr s);
 static byte[] Read(IntPtr service) {
  uint n;QueryServiceObjectSecurity(service,4,null,0,out n);
  if(n==0||n>65536)throw new Win32Exception(Marshal.GetLastWin32Error());
  var bytes=new byte[n];if(!QueryServiceObjectSecurity(service,4,bytes,n,out n))throw new Win32Exception(Marshal.GetLastWin32Error());return bytes;
 }
 public static RawSecurityDescriptor WithStart(byte[] bytes,string sid) {
  var sd=new RawSecurityDescriptor(bytes,0);var owner=new SecurityIdentifier(sid);
  if(sd.DiscretionaryAcl==null)throw new InvalidOperationException("SERVICE_DACL_UNTRUSTED");
  bool allowed=false;
  foreach(GenericAce value in sd.DiscretionaryAcl) {
   var ace=value as CommonAce;if(ace==null||!ace.SecurityIdentifier.Equals(owner))continue;
   if(ace.AceQualifier==AceQualifier.AccessDenied&&(ace.AccessMask&0x30000010)!=0)throw new InvalidOperationException("SERVICE_START_EXPLICITLY_DENIED");
   if(ace.AceQualifier==AceQualifier.AccessAllowed&&(ace.AccessMask&0x10)!=0)allowed=true;
  }
  if(allowed)return sd;
  int at=0;
  while(at<sd.DiscretionaryAcl.Count) {
   var ace=sd.DiscretionaryAcl[at] as CommonAce;
   if(ace==null||ace.AceQualifier!=AceQualifier.AccessDenied||(ace.AceFlags&AceFlags.Inherited)!=0)break;at++;
  }
  sd.DiscretionaryAcl.InsertAce(at,new CommonAce(AceFlags.None,AceQualifier.AccessAllowed,0x10,owner,false,null));return sd;
 }
 public static void Grant(string sid) {
  var manager=OpenSCManager(null,null,1);if(manager==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());
  try {
   var service=OpenService(manager,"VELIQ",0x20000|0x40000);if(service==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());
   try {
    var before=Read(service);var original=new RawSecurityDescriptor(before,0);var after=WithStart(before,sid);
    var originalAcl=original.GetSddlForm(AccessControlSections.Access);var desiredAcl=after.GetSddlForm(AccessControlSections.Access);
    if(originalAcl==desiredAcl)return;
    var bytes=new byte[after.BinaryLength];after.GetBinaryForm(bytes,0);
    if(new RawSecurityDescriptor(Read(service),0).GetSddlForm(AccessControlSections.Access)!=originalAcl)throw new InvalidOperationException("SERVICE_DACL_CHANGED");
    if(!SetServiceObjectSecurity(service,4,bytes))throw new Win32Exception(Marshal.GetLastWin32Error());
    if(new RawSecurityDescriptor(Read(service),0).GetSddlForm(AccessControlSections.Access)!=desiredAcl)throw new InvalidOperationException("SERVICE_START_GRANT_NOT_CONFIRMED");
   } finally {CloseServiceHandle(service);}
  } finally {CloseServiceHandle(manager);}
 }
}
'@
 }
}
function Set-VeliqOwnerServiceStart([string]$OwnerSid) {
 [void][Security.Principal.SecurityIdentifier]::new($OwnerSid)
 Initialize-VeliqOwnerServiceStart
 [VeliqOwnerServiceStart]::Grant($OwnerSid)
}
