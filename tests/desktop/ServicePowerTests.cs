using Veliq.Desktop;
using Xunit;
namespace Veliq.Tests;
public class ServicePowerTests
{
 sealed class Host : IServicePowerHost
 {
  public bool Stopped; public int Starts, Waits;
  public TaskCompletionSource? Pending;
  public Exception? Failure;
  public Task<bool> IsStoppedAsync(CancellationToken ct)=>Task.FromResult(Stopped);
  public Task StartAsync(CancellationToken ct){Starts++;Stopped=false;return Task.CompletedTask;}
  public async Task WaitStoppedAsync(CancellationToken ct){Waits++;if(Failure is {} e)throw e;if(Pending is {} p)await p.Task.WaitAsync(ct);Stopped=true;}
 }
 sealed class Client : IServiceClient
 {
  public int Stops; public bool Accepted=true;
  public Task<T> Call<T>(string method, object? payload=null,CancellationToken cancellationToken=default)
  {Assert.Equal("service.stop",method);Stops++;return Task.FromResult((T)(object)new ServiceStopAccepted{Accepted=Accepted});}
 }
 [Fact] public async Task AcceptanceIsNotConfirmedStopAndDoubleClickDoesNotLaunchTwice()
 {
  var host=new Host{Pending=new()};var client=new Client();var power=new ServicePowerController(client,host);
  var first=power.StopAsync();var second=power.StopAsync();
  Assert.False(first.IsCompleted);Assert.Equal(1,client.Stops);
  host.Pending.SetResult();await Task.WhenAll(first,second);
  Assert.Equal(1,client.Stops);Assert.Equal(2,host.Waits);
  await power.StartAsync();Assert.Equal(1,host.Starts);Assert.False(host.Stopped);
 }
 [Fact] public async Task FailedConfirmationOrRejectedRequestPropagates()
 {
  var host=new Host{Failure=new TimeoutException()};var client=new Client();var power=new ServicePowerController(client,host);
  await Assert.ThrowsAsync<TimeoutException>(()=>power.StopAsync());Assert.False(host.Stopped);
  client.Accepted=false;host.Failure=null;
  await Assert.ThrowsAsync<ServiceException>(()=>power.StopAsync());Assert.Equal(1,host.Waits);
 }
 [Fact] public async Task AlreadyStoppedStillChecksWorkersAndRunningStartIsNoOp()
 {
  var host=new Host{Stopped=true};var client=new Client();var power=new ServicePowerController(client,host);
  await power.StopAsync();Assert.Equal(0,client.Stops);Assert.Equal(1,host.Waits);
  host.Stopped=false;await power.StartAsync();Assert.Equal(0,host.Starts);
 }
 [Fact] public void VerifiedStopKeepsPowerButtonUsableWithoutEnablingOtherMutations()
 {
  var model=new DesktopViewModel(new Client());model.SetPowerStopped(true);
  Assert.False(model.Available);Assert.True(model.CanPowerControl);Assert.False(model.CanControl);Assert.Empty(model.Error);
  Assert.Equal(Text.Get("OptimizationOff"),model.OptimizationStatus);
  model.Apply(new Snapshot{Optimizing=true}); // Delayed pre-stop status response.
  Assert.False(model.Available);Assert.False(model.Optimizing);Assert.True(model.CanPowerControl);
  model.BeginPowerStop();Assert.False(model.CanPowerControl);model.EndPowerStop();Assert.True(model.CanPowerControl);
  model.SetPowerStopped(false);Assert.False(model.CanPowerControl);
  model.Apply(new Snapshot{Optimizing=false});
  Assert.NotEqual(Text.Get("OptimizationOff"),model.OptimizationStatus);
  Assert.Equal(Text.Get("DisableOptimization"),model.PowerLabel);
 }
}
