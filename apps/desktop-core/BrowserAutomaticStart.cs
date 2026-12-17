namespace Veliq.Desktop;
public sealed partial class DesktopViewModel {
 bool browserAutomaticStartDecided;
 int browserAutomaticStartInFlight;
 void SuppressAutomaticBrowserStartup()=>browserAutomaticStartDecided=true;
 // Local preference never grants permission to resume a stopped service.
 bool BlockBrowserStart => browserAutomaticStartDecided || Snapshot?.Lifecycle is not ("" or "ENABLED")
  || Snapshot?.Settings.Automatic!=true || Activation?.Status.CapturePermitted==false;
 public async Task EnsureBrowserOptimizationOnStartupAsync(CancellationToken ct=default){
  if(BlockBrowserStart||!Available||Busy||!Applications.Any(a=>a.Profile.Mode=="AUTO"&&NativeBrowser(a.Profile)))return;
  if(Interlocked.CompareExchange(ref browserAutomaticStartInFlight,1,0)!=0)return;
  try{
   if(!Optimizing){
    await gate.WaitAsync(ct);Busy=true;
    try {
     if(BlockBrowserStart || !Available) return;
     var status=await client.Call<Snapshot>("optimize",new{enabled=true},ct);
     if(browserAutomaticStartDecided) return;
     if(!status.Optimizing)throw new ServiceException(ServiceFailure.Rejected,"CAPTURE_START_FAILED");
     Apply(status);Error="";
    }finally{Busy=false;gate.Release();}
   }
   if(Optimizing)browserAutomaticStartDecided=true;
  }catch(OperationCanceledException)when(ct.IsCancellationRequested){throw;}
  catch(Exception error){if(!browserAutomaticStartDecided){ReportBrowserPreparationFailure(error,"browser.startup.optimize");browserIssueNotice="Браузер пока не готов. VELIQ повторит подготовку автоматически.";Notice=browserIssueNotice;}}
  finally{Interlocked.Exchange(ref browserAutomaticStartInFlight,0);}
 }
}
