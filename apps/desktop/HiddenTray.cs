using System;
using System.Windows.Threading;
namespace Veliq.Desktop;

internal sealed class HiddenTray
{
    readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(5) };
    readonly TrayPoll poll;
    public HiddenTray(IServiceClient service, bool club, Action<TrayReading> publish)
    {
        poll = new(service, club, publish);
        timer.Tick += async (_, _) => await poll.ReadAsync();
    }
    public void SetHidden(bool value)
    {
        if (timer.IsEnabled == value) return;
        poll.SetHidden(value);
        if (!value) { timer.Stop(); return; }
        timer.Start();
        _ = poll.ReadAsync();
    }
}
