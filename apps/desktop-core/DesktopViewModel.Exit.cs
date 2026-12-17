namespace Veliq.Desktop;

public sealed partial class DesktopViewModel
{
    bool routingExitRequested;

    // Do not queue Stop behind a slow diagnostic read. The service revokes
    // admission before it drains accepted calls. A late view cannot undo it.
    public async Task DisableRoutingForExitAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        routingExitRequested = true;
        SuppressAutomaticBrowserStartup();
        InvalidateBrowserPreparation();
        await GuiRoutingLifetime.DisableAsync(client, ct);
        InvalidateBrowserPreparation();
        Apply(new Snapshot { Lifecycle = "OFF" });
    }
}
