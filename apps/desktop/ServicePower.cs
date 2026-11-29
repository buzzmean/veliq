namespace Veliq.Desktop;
public partial class MainWindow
{
    sealed class UnavailablePowerHost : IServicePowerHost
    {
        public Task<bool> IsStoppedAsync(CancellationToken ct) => Task.FromResult(false);
        public Task StartAsync(CancellationToken ct) => Task.FromException(new ServiceException(ServiceFailure.Unavailable));
        public Task WaitStoppedAsync(CancellationToken ct) => Task.FromException(new ServiceException(ServiceFailure.Unavailable));
    }
    internal void ExitForUpdate()
    {
        // Setup has already saved its before-image and owns the following SCM
        // stop/start. Do not race it with a second full power-off from GUI exit.
        if (!SetupUpdateBarrier.IsActive(AppContext.BaseDirectory)) { Exit(); return; }
        if (model.Busy || closingPending) return; // Let Setup wait/refuse; never detach an in-flight power operation.
        closingReady = true;
        exiting = true;
        Close();
    }
    Task StopVeliqAsync() => StopVeliqAsync(lifetime.Token);
    async Task StopVeliqAsync(CancellationToken ct)
    {
        if (model.PowerStopped) { await power.StopAsync(ct); return; }
        timer.Stop();
        model.BeginPowerStop();
        try
        {
            chromeRecovery.Dispose(); edgeRecovery.Dispose();
            await power.StopAsync(ct);
            model.SetPowerStopped(true);
            BrowserNativePolicy.RequestRefresh();
        }
        finally { model.EndPowerStop(); if (!closingPending) timer.Start(); }
    }
}
