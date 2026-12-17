namespace Veliq.Desktop;

public enum StartupTarget { ShowState, OpenClient, ExitQuietly }

// Autostart is a request to display the application, never to change the
// service preference. The only method used to decide this is lifecycle.status.
public static class RoutingStartup
{
    public static StartupTarget Target(RoutingState? state, bool automatic, bool foregroundRequested)
    {
        if (state?.Active == true) return StartupTarget.OpenClient;
        if (state?.ConfirmedOff == true && automatic && !foregroundRequested)
            return StartupTarget.ExitQuietly;
        return StartupTarget.ShowState;
    }
}
