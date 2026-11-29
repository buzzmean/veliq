namespace Veliq.Desktop;

public interface IServicePowerHost
{
    Task<bool> IsStoppedAsync(CancellationToken ct);
    Task StartAsync(CancellationToken ct);
    // Confirm SCM Stopped AND exit of this installation's service/helper images.
    Task WaitStoppedAsync(CancellationToken ct);
}
public sealed class ServiceStopAccepted { public bool Accepted { get; set; } }

public sealed class ServicePowerController(IServiceClient client, IServicePowerHost host)
{
    readonly SemaphoreSlim gate = new(1, 1);
    public async Task StopAsync(CancellationToken ct = default)
    {
        await gate.WaitAsync(ct);
        try
        {
            if (!await host.IsStoppedAsync(ct))
            {
                try
                {
                    var reply = await client.Call<ServiceStopAccepted>("service.stop", new { }, ct);
                    if (!reply.Accepted) throw new ServiceException(ServiceFailure.Rejected, Text.Get("PowerStopFailed"));
                }
                catch (ServiceException e) when (e.Failure == ServiceFailure.Stopped)
                { /* Host stopped before its reply; still confirm every worker below. */ }
            }
            await host.WaitStoppedAsync(ct); // An IPC acceptance is not completion.
        }
        finally { gate.Release(); }
    }
    public async Task StartAsync(CancellationToken ct = default)
    {
        await gate.WaitAsync(ct);
        try { if (await host.IsStoppedAsync(ct)) await host.StartAsync(ct); }
        finally { gate.Release(); }
    }
}

public sealed partial class DesktopViewModel
{
    public bool PowerStopped { get; private set; }
    public string PowerLabel => Text.Get(PowerStopped ? "EnableOptimization" : "DisableOptimization");
    public bool CanPowerControl => !Busy && (Available || PowerStopped);
    public void BeginPowerStop() { Busy = true; SuppressAutomaticBrowserStartup(); InvalidateBrowserPreparation(); }
    public void EndPowerStop() { Busy = false; }
    public void SetPowerStopped(bool stopped)
    {
        if (PowerStopped == stopped) return;
        PowerStopped = stopped;
        if (stopped)
        {
            SuppressAutomaticBrowserStartup(); InvalidateBrowserPreparation();
            SetUnavailable(new ServiceException(ServiceFailure.Stopped));
            Error = "";
        }
        Changed(nameof(PowerStopped)); Changed(nameof(PowerLabel)); Changed(nameof(CanPowerControl));
        Changed(nameof(OptimizationStatus)); Changed(nameof(OptimizeLabel));
    }
}
