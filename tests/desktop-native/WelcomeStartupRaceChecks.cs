using System.Windows;
using Veliq.Desktop;

internal static partial class Program
{
 sealed class WarmingService : IServiceClient, IServicePowerHost
 {
  public string State="UNAVAILABLE";
  public int Starts, Stops;
  public Task<bool> IsStoppedAsync(CancellationToken ct)=>Task.FromResult(Starts==0);
  public Task StartAsync(CancellationToken ct){Starts++;return Task.CompletedTask;}
  public Task WaitStoppedAsync(CancellationToken ct)=>Task.CompletedTask;
  public Task<T> Call<T>(string method,object? payload=null,CancellationToken cancellationToken=default)
  {
   if(method=="service.stop"){Stops++;return Task.FromResult((T)(object)new ServiceStopAccepted{Accepted=true});}
   if(State=="UNAVAILABLE")throw new ServiceException(ServiceFailure.Unavailable);
   object value=method switch {
    "activation.status"=>new ActivationView{State=State=="BLOCKED"?"ACTIVATED":State,HasIdentity=State is "ACTIVATED" or "ACTIVATING" or "BLOCKED",CapturePermitted=State=="ACTIVATED"},
    "account.status"=>new AccountConnectionView{State="NOT_LINKED"},
    "subscription.status" or "subscription.refresh"=>new SubscriptionView(),
    _=>throw new InvalidOperationException(method)
   };
   return Task.FromResult((T)value);
  }
 }
 static void WelcomeStartupRace()
 {
  foreach(bool quiet in new[]{false,true}) foreach(string initial in new[]{"UNAVAILABLE","ACTIVATING","BLOCKED"})
  {
   var service=new WarmingService{State=initial};int entries=0,shows=0;
   var window=new WelcomeWindow(service,()=>entries++,false);
   window.IsVisibleChanged+=(_,_)=>{if(window.IsVisible)shows++;};
   try {
    window.StartAsync(quiet).GetAwaiter().GetResult();Pump();
    Require(service.Starts==1 && entries==0 && !window.IsVisible && window.StartupTrayVisible,$"Warming service exposed onboarding before authorization: quiet={quiet}, initial={initial}, starts={service.Starts}, entries={entries}, visible={window.IsVisible}, tray={window.StartupTrayVisible}, access={window.Access.State}");
    window.ShowFromTray();Pump();
    Require(!((FrameworkElement)window.FindName("EmailPanel")).IsVisible && !((FrameworkElement)window.FindName("ChoicePanel")).IsVisible,"Opening the warming tray exposed sign-in controls");
    window.Hide();shows=0;
    service.State="ACTIVATED";
    var deadline=DateTime.UtcNow.AddSeconds(5);
    while(entries==0 && DateTime.UtcNow<deadline)Pump();
    Require(entries==1 && shows==0 && !window.IsVisible && !window.StartupTrayVisible && service.Stops==0,"Late authorized response flashed onboarding or stopped service");
   } finally {if(entries==0)window.Close();}
  }
  foreach(bool quiet in new[]{false,true})
  {
   var service=new WarmingService();int entries=0;
   var window=new WelcomeWindow(service,()=>entries++,false);
   try {
    window.StartAsync(quiet).GetAwaiter().GetResult();Pump();
    service.State="CODE_REQUIRED";window.RefreshAsync().GetAwaiter().GetResult();Pump();
    Require(entries==0 && window.IsVisible==!quiet,"Definitive sign-in did not retain manual/automatic launch intent");
    if(quiet){window.ShowFromTray();Pump();}
    Require(((FrameworkElement)window.FindName("EmailPanel")).IsVisible,"Authoritative unactivated installation lost sign-in");
   } finally {window.Close();Pump();}
  }
  WelcomePowerLifecycle();
  WelcomeUiChecks.Run();
  Pass("warming SCM/IPC unavailable and activating -> authorized without onboarding; manual/quiet late sign-in; pending Exit/late READY lifecycle");
 }
}
