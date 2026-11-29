using System.Windows;
using Veliq.Desktop;
using Button=System.Windows.Controls.Button;
internal static partial class Program
{
 sealed class PowerUiHost : IServicePowerHost
 {
  public bool Stopped, Reject;
  public TaskCompletionSource Completion=new();
  public Task<bool> IsStoppedAsync(CancellationToken ct)=>Task.FromResult(Stopped);
  public Task StartAsync(CancellationToken ct)=>throw new Exception("Native power fixture must not start any real service");
  public async Task WaitStoppedAsync(CancellationToken ct){if(Reject)throw new ServiceException(ServiceFailure.Unavailable,"fixture worker still running");await Completion.Task.WaitAsync(ct);Stopped=true;}
 }
 sealed class PowerUiClient : IServiceClient
 {
  public int Stops;
  public Task<T> Call<T>(string method,object? payload=null,CancellationToken cancellationToken=default)
  {
   if(method!="service.stop")throw new ServiceException(ServiceFailure.NotInstalled);
   Stops++;return Task.FromResult((T)(object)new ServiceStopAccepted{Accepted=true});
  }
 }
 static void ServicePowerButton()
 {
  var host=new PowerUiHost();var client=new PowerUiClient();
  var window=new MainWindow(new(){MinimizeToTray=false},false,false,settings,client,host);
  window.Show();Pump();window.ShowPage("Home");
  var model=(DesktopViewModel)window.DataContext;model.Apply(new Snapshot{Optimizing=true});Pump();
  var button=(Button)window.FindName("PowerButton");
  Require(button.IsEnabled,"Power button unavailable for live service");
  button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));Pump();
  Require(client.Stops==1 && !button.IsEnabled && !model.PowerStopped,"IPC acceptance falsely became completed OFF");
  using(var update=new EventWaitHandle(true,EventResetMode.ManualReset,SetupUpdateBarrier.NameFor(AppContext.BaseDirectory)))
  { window.ExitForUpdate();Pump();Require(window.IsVisible && !model.PowerStopped,"Setup close detached a pending power operation"); }
  host.Completion.SetResult();Pump();
  Require(model.PowerStopped && !model.Available && button.IsEnabled && !model.Optimizing,"Confirmed OFF must retain usable Enable button");
  Require(model.OptimizationStatus==Text.Get("OptimizationOff") && string.IsNullOrEmpty(model.Error),"OFF status is not confirmed/clear");
  SaveImage(window,"service-power-stopped");window.Exit();Pump();
  host=new PowerUiHost{Reject=true};client=new PowerUiClient();
  window=new MainWindow(new(){MinimizeToTray=false},false,false,settings,client,host);
  window.Show();Pump();model=(DesktopViewModel)window.DataContext;model.Apply(new Snapshot{Optimizing=true});Pump();
  button=(Button)window.FindName("PowerButton");button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));Pump();
  Require(!model.PowerStopped && !string.IsNullOrEmpty(model.Error),"Unconfirmed worker exit must show error instead of OFF");
  host.Reject=false;host.Completion.SetResult();window.Exit();Pump();
  // The same owner pipe signal must not introduce a second SCM stop while
  // Setup's real path-bound barrier owns the installation transaction.
  foreach(bool updating in new[]{false,true})
  {
   host=new PowerUiHost();host.Completion.SetResult();client=new PowerUiClient();
   window=new MainWindow(new(){MinimizeToTray=false},false,false,settings,client,host);
   window.Show();Pump();bool closed=false;window.Closed+=(_,_)=>closed=true;
   using var barrier=new EventWaitHandle(updating,EventResetMode.ManualReset,SetupUpdateBarrier.NameFor(AppContext.BaseDirectory));
   window.ExitForUpdate();Pump();
   Require(closed,"Owner update-close did not close actual window");
   Require(client.Stops==(updating?0:1) && host.Stopped==!updating,"Setup close and explicit full OFF were conflated");
  }
  Pass("native BAML power button: confirmed stop, no optimistic OFF, re-enable available and worker failure visible; fake SCM only");
 }
}
