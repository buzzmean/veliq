using System.IO;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Runtime.InteropServices;
using System.ComponentModel;
using Microsoft.Win32.SafeHandles;
using System.Text.Json;
using Veliq.Desktop;
internal static partial class Program
{
 // Runs only after the beta installer proved an initially absent installation
 // on its disposable VM. No external endpoints, real users or browser control.
 static int InstalledServicePowerFixture(string expectedHash)
 {
  try { InstalledServicePowerFixtureAsync(expectedHash).GetAwaiter().GetResult();return 0; }
  catch(Exception error){Console.Error.WriteLine(error);return 1;}
 }
 [StructLayout(LayoutKind.Sequential)] struct SidAndAttributes { public IntPtr Sid; public uint Attributes; }
 [DllImport("advapi32.dll",SetLastError=true)]
 [return:MarshalAs(UnmanagedType.Bool)] static extern bool CreateRestrictedToken(IntPtr token,uint flags,uint disableCount,[In] SidAndAttributes[] disabled,uint deleteCount,IntPtr deleted,uint restrictCount,IntPtr restricted,out SafeAccessTokenHandle result);
 static SafeAccessTokenHandle RestrictedOwnerToken()
 {
  using var identity=WindowsIdentity.GetCurrent();
  var admin=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
  var bytes=new byte[admin.BinaryLength];admin.GetBinaryForm(bytes,0);
  var sid=Marshal.AllocHGlobal(bytes.Length);
  try {
   Marshal.Copy(bytes,0,sid,bytes.Length);
   if(!CreateRestrictedToken(identity.AccessToken.DangerousGetHandle(),1,1,[new SidAndAttributes{Sid=sid}],0,IntPtr.Zero,0,IntPtr.Zero,out var result))throw new Win32Exception(Marshal.GetLastWin32Error());
   return result;
  }finally{Marshal.FreeHGlobal(sid);}
 }
 static async Task InstalledServicePowerFixtureAsync(string expectedHash)
 {
  Require(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")=="true" && Environment.GetEnvironmentVariable("VELIQ_BETA_INSTALL_SMOKE")=="1","Disposable power fixture opt-in required");
  var root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"VELIQ");
  using var config=JsonDocument.Parse(File.ReadAllText(Path.Combine(root,"service.json")));
  Require(config.RootElement.GetProperty("control_plane_url").GetString()=="https://127.0.0.1:1","Only disposable loopback installation is allowed");
  Require(expectedHash.Length==64 && Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Path.Combine(root,"veliq-service.exe"))))==expectedHash.ToUpperInvariant(),"Fixture service hash mismatch");
  var client=new WindowsServiceClient();var power=new ServicePowerController(client,client);
  using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(65));
  Require(!await client.IsStoppedAsync(deadline.Token),"Fixture must begin running");
  using var restricted=RestrictedOwnerToken();
  await WindowsIdentity.RunImpersonatedAsync(restricted,async()=>{
   Require(!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator),"Fixture token still has Administrator rights");
   await power.StopAsync(deadline.Token);
  });
  Require(await client.IsStoppedAsync(deadline.Token),"Authenticated owner stop did not stop SCM");
  await Task.Delay(7000,deadline.Token); // Longer than configured restart/5000.
  await client.WaitStoppedAsync(deadline.Token);
  Require(await client.IsStoppedAsync(deadline.Token),"Recovery restarted an intentional OFF");
  await WindowsIdentity.RunImpersonatedAsync(restricted,()=>power.StartAsync(deadline.Token));
  var activation=await client.Call<ActivationView>("activation.status",cancellationToken:deadline.Token);
  Require(activation is not null && WindowsServiceClient.IsRunning(),"Owner Enable failed to restore SCM and authenticated IPC");
  Pass("actual restricted non-admin owner IPC full stop, SCM STOPPED and all installed workers exited, stays OFF beyond recovery5s, GUI power controller Start and IPC restored; disposable loopback fixture");
 }
}
