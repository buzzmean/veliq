using Veliq.Desktop;
using Xunit;
public class GuiRoutingLifetimeTests {
 [Fact] public async Task ClosingStopsRoutingBeforeCompleting() {
  var stopped=false; await GuiRoutingLifetime.StopAsync(()=>{stopped=true;return Task.CompletedTask;}); Assert.True(stopped);
 }
 [Fact] public async Task FailureIsNotReportedAsClosed(){await Assert.ThrowsAsync<InvalidOperationException>(()=>GuiRoutingLifetime.StopAsync(()=>throw new InvalidOperationException()));}
 [Theory] [InlineData(ServiceFailure.NotInstalled)] [InlineData(ServiceFailure.Stopped)] [InlineData(ServiceFailure.Unavailable)] [InlineData(ServiceFailure.AccessDenied)] [InlineData(ServiceFailure.Rejected)] [InlineData(ServiceFailure.Incompatible)]
 public async Task UnconfirmedShutdownKeepsGuiOpen(ServiceFailure failure){await Assert.ThrowsAsync<ServiceException>(()=>GuiRoutingLifetime.StopAsync(()=>throw new ServiceException(failure)));}
 sealed class Client(bool stillOptimizing=false, bool fail=false) : IServiceClient {
  public int Calls;
  public Task<T> Call<T>(string method, object? payload=null, CancellationToken cancellationToken=default) {
   Calls++; Assert.Equal("lifecycle.stop",method);
   Assert.Null(payload);
   if(fail)throw new ServiceException(ServiceFailure.Rejected);
   return Task.FromResult((T)(object)new RoutingState { State=stillOptimizing ? "ENABLED" : "OFF", Operation=Op });
  }
 }
 [Fact] public async Task InitialUnavailableModelStillSendsShutdownAndAppliesConfirmedState() {
  var service=new Client();var model=new DesktopViewModel(service);
  Assert.False(model.Available);
  await GuiRoutingLifetime.StopAsync(()=>model.DisableRoutingForExitAsync());
  Assert.Equal(1,service.Calls);Assert.False(model.Optimizing);
 }
 [Fact] public async Task CancellationIsNotReportedAsConfirmedShutdown() {
  var service=new Client();var model=new DesktopViewModel(service);using var stop=new CancellationTokenSource();stop.Cancel();
  await Assert.ThrowsAnyAsync<OperationCanceledException>(()=>GuiRoutingLifetime.StopAsync(()=>model.DisableRoutingForExitAsync(stop.Token)));
  Assert.Equal(0,service.Calls);
 }
 [Theory] [InlineData(true,false)] [InlineData(false,true)]
 public async Task RealViewModelDoesNotSwallowFailedShutdown(bool stillOptimizing,bool rejected) {
  var service=new Client(stillOptimizing,rejected);var model=new DesktopViewModel(service);
  var failure=await Record.ExceptionAsync(()=>GuiRoutingLifetime.StopAsync(()=>model.DisableRoutingForExitAsync()));
  if(rejected) Assert.IsType<ServiceException>(failure); else Assert.IsType<RoutingChangeException>(failure);
  Assert.Equal(1,service.Calls);
 }


 const string Op = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
 const string Earlier = "ZBCDEFGHIJKLMNOPQRSTUVWXYZ";

 static RoutingState State(string state, string op = Op) => new() {
   Operation = op, State = state,
   SaveError = state == "SAVE_FAILED" ? "UNVERIFIED" : "",
   Recovery = state == "CLEANUP_FAILED" ? ["CAPTURE"] : []
 };

 sealed class Transition(params object[] replies) : IServiceClient {
  public List<string> Calls = [];
  public Task<T> Call<T>(string method, object? payload=null, CancellationToken cancellationToken=default) {
   cancellationToken.ThrowIfCancellationRequested();
   Calls.Add(method);
   if(method=="lifecycle.resume")
    Assert.Equal("{\"operation\":\""+Earlier+"\"}",System.Text.Json.JsonSerializer.Serialize(payload, WireJson.Options));
   else Assert.Null(payload);
   object reply=replies[Calls.Count-1];
   if(reply is ServiceFailure failure)throw new ServiceException(failure);
   return Task.FromResult((T)(reply is string state ? State(state) : reply));
  }
 }

 [Theory] [InlineData("STOPPING","OFF")] [InlineData("STARTING","ENABLED")]
 [InlineData("STOPPING","CLEANUP_FAILED")] [InlineData("STARTING","AWAITING_ENABLE")]
 public async Task DelayedStartupOnlyReadsUntilAStableState(string first,string last) {
  var service = new Transition(first,last);
  var reply = await GuiRoutingLifetime.WaitForStartupAsync(service,default);
  Assert.Equal(last,reply.State);
  Assert.Equal(new[]{"lifecycle.status","lifecycle.status"},service.Calls);
 }
 [Fact] public async Task StartupCancellationDoesNotLeakARetry() {
  var service=new Transition(ServiceFailure.TimedOut);
  using var stop=new CancellationTokenSource();
  var check=GuiRoutingLifetime.WaitForStartupAsync(service,stop.Token);
  stop.Cancel();
  await Assert.ThrowsAnyAsync<OperationCanceledException>(()=>check);
  Assert.Equal(new[]{"lifecycle.status"},service.Calls);
 }
 [Theory] [InlineData(true)] [InlineData(false)]
 public async Task ReconcileLostReplyWithoutReplayingIntent(bool enable) {
  var service = new Transition(ServiceFailure.TimedOut,enable ? "STARTING":"STOPPING",enable?"ENABLED":"OFF");
  if(enable) await GuiRoutingLifetime.ResumeAsync(service, State("OFF", Earlier),default);
  else await GuiRoutingLifetime.DisableAsync(service,default);
  Assert.Equal(new[]{enable?"lifecycle.resume":"lifecycle.stop","lifecycle.status","lifecycle.status"},service.Calls);
 }
 [Theory] [InlineData("CLEANUP_FAILED")] [InlineData("SAVE_FAILED")] [InlineData("ENABLED")]
 public async Task PartialStopIsNeverSuccess(string state) {
  var client = new Transition("STOPPING",state);
  var error=await Assert.ThrowsAsync<RoutingChangeException>(()=>GuiRoutingLifetime.DisableAsync(client,default));
  Assert.Equal(state,error.Status.State);
 }
 [Theory] [InlineData("OFF",true)] [InlineData("START_FAILED",true)] [InlineData("ENABLED",false)]
 [InlineData("CLEANUP_FAILED",false)] [InlineData("STOPPING",false)] [InlineData("AWAITING_ENABLE",true)]
 [InlineData("SAVE_FAILED",false)] [InlineData("STARTING",false)] [InlineData("OLD",false)]
 public async Task OnlyAnExplicitClickOnARestorableStateCanEnable(string state,bool canResume) {
  var displayed=State(state, Earlier);
  Assert.Equal(canResume,displayed.CanResume);
  var client = new Transition("ENABLED");
  if(canResume){
   Assert.True((await GuiRoutingLifetime.ResumeAsync(client,displayed,default)).Active);
   Assert.Equal(new[]{"lifecycle.resume"},client.Calls);
  }else{
   await Assert.ThrowsAsync<ServiceException>(()=>GuiRoutingLifetime.ResumeAsync(client,displayed,default));
   Assert.Empty(client.Calls);
  }
 }
 [Fact] public async Task StaleClickIsNotRetriedWithAFreshOperation() {
  var client = new Transition(ServiceFailure.Rejected);
  await Assert.ThrowsAsync<ServiceException>(()=>GuiRoutingLifetime.ResumeAsync(client,State("OFF",Earlier),default));
  Assert.Equal(new[]{"lifecycle.resume"},client.Calls);
 }
 [Fact] public async Task AnotherGenerationIsNotOurCompletion() {
  var client = new Transition("STOPPING",State("OFF",Earlier));
  var result = await Assert.ThrowsAsync<RoutingChangeException>(()=>GuiRoutingLifetime.DisableAsync(client,default));
  Assert.Equal(Earlier,result.Status.Operation);
  Assert.Equal(new[]{"lifecycle.stop","lifecycle.status"},client.Calls);
 }
 [Fact] public async Task MissingAndContradictoryDataNeverClaimSuccess() {
  foreach (RoutingState reply in new RoutingState[] {
   new(){State="OFF"}, State("unknown"), State("OFF","invalid"),
   new(){Operation=Op, State="OFF", Recovery=["HOSTS"]},
   new(){Operation=Op, State="OFF", SaveError="NO_SPACE"},
   new(){Operation=Op, State="OFF", Recovery=null!},
   new(){Operation=Op, State="ENABLED", SaveError="ACCESS_DENIED"},
   new(){Operation=Op, State="CLEANUP_FAILED"}
  }){
   Assert.False(reply.CanResume || reply.ConfirmedOff || reply.Active);
   Assert.Equal(RoutingPresentation.Check,RoutingPresentation.Describe(reply).Action);
   await Assert.ThrowsAsync<ServiceException>(()=>GuiRoutingLifetime.DisableAsync(new Transition(reply), default));
  }
 }
 [Theory] [InlineData("NO_SPACE","места")] [InlineData("ACCESS_DENIED","администратора")]
 [InlineData("UNRECOGNIZED","распознан")] [InlineData("UNVERIFIED","перезагрузки")]
 public void StorageDiagnosisAndMultipleCleanupIssuesSurviveIpc(string problem,string phrase) {
  var json = $$"""{"state":"CLEANUP_FAILED","operation":"{{Op}}","save_error":"{{problem}}","recovery":["OWNER_SESSION","UWP","HOSTS","FOREIGN_SETTINGS","PRIVATE_RAW_VALUE"]}""";
  var reply=System.Text.Json.JsonSerializer.Deserialize<RoutingState>(json,WireJson.Options)!;
  var ui=RoutingPresentation.Describe(reply);
  Assert.Equal(RoutingPresentation.Retry,ui.Action);
  Assert.Contains(phrase,ui.Detail);
  if(problem!="NO_SPACE") Assert.DoesNotContain("места",ui.Detail);
  Assert.Contains("пользователя",ui.Detail);
  Assert.Contains("исключения",ui.Detail);
  Assert.Contains("DNS",ui.Detail);
  Assert.Contains("Другая программа",ui.Detail);
  Assert.DoesNotContain("PRIVATE_RAW_VALUE",ui.Detail);
  Assert.DoesNotContain(Op,ui.Detail);
 }
 [Fact] public void NeverShowServiceErrorDetails() {
  foreach(ServiceFailure failure in Enum.GetValues<ServiceFailure>()) {
   var ui=RoutingPresentation.Unknown(new ServiceException(failure,"PRIVATE_RAW_VALUE"));
   Assert.DoesNotContain("PRIVATE_RAW_VALUE",ui.Detail);
   Assert.Equal(RoutingPresentation.Check,ui.Action);
  }
 }

 sealed class SlowRefresh : IServiceClient {
  public TaskCompletionSource<Snapshot> Response = new(TaskCreationOptions.RunContinuationsAsynchronously);
  public List<string> Calls = [];
  public Task<T> Call<T>(string method,object? payload=null,CancellationToken cancellationToken=default) {
   Calls.Add(method);
   if(method=="status") return (Task<T>)(object)Response.Task;
   Assert.Equal("lifecycle.stop",method);
   return Task.FromResult((T)(object)State("OFF"));
  }
 }

 [Fact] public async Task StopIsNotQueuedBehindDiagnosticsAndOldStateIsNotShown() {
  var client = new SlowRefresh();
  var model = new DesktopViewModel(client);
  var reading = model.RefreshAsync();
  try {
   await model.DisableRoutingForExitAsync().WaitAsync(TimeSpan.FromSeconds(2));
   Assert.Equal("OFF", model.Snapshot?.Lifecycle);
  }
  finally {client.Response.SetResult(new(){Optimizing=true,Connected=true});}
  await reading;
  await model.RefreshAsync();
  await model.EnsureBrowserOptimizationOnStartupAsync();
  Assert.Equal("OFF",model.Snapshot?.Lifecycle);
  Assert.False(model.Optimizing);
  Assert.Equal(new[]{"status","lifecycle.stop"},client.Calls);
 }
 [Fact] public async Task AutomaticBrowserStartupCannotResumeAfterAnExplicitOff() {
  var client = new Transition();
  var model = new DesktopViewModel(client);
  foreach(var state in new[]{"AWAITING_ENABLE","OFF","SAVE_FAILED","STOPPING","CLEANUP_FAILED","START_FAILED"}) {
   var snapshot=new Snapshot {Lifecycle=state, Profiles=[DesktopViewModel.NativeAutoProfile(new(){Id="chrome",Executables=[@"C:\Apps\chrome.exe"]})]};
   snapshot.Settings.Automatic=true;
   model.Apply(snapshot);
   await model.EnsureBrowserOptimizationOnStartupAsync();
  }
  Assert.Empty(client.Calls);
 }
}
