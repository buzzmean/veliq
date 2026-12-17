using System.Runtime.InteropServices;
using System.Windows.Threading;
using NotifyIcon = System.Windows.Forms.NotifyIcon;

namespace Veliq.Desktop;

internal static class TrayRegistrationWindows
{
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr FindWindow(string className, string? windowName);

    // Keep a single NotifyIcon. WinForms re-registers that icon on
    // TaskbarCreated after Explorer restarts. Do not construct a second one.
    internal static void Attach(NotifyIcon icon)
    {
        var registration = new TrayRegistration(() => icon.Visible = true);
        bool Ready() => registration.TryAttach(FindWindow("Shell_TrayWnd", null) != IntPtr.Zero);
        if (Ready()) return;
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(350) };
        timer.Tick += (_, _) => {
            if (Ready()) timer.Stop();
            else timer.Interval = TimeSpan.FromMilliseconds(Math.Min(3000, timer.Interval.TotalMilliseconds * 2));
        };
        icon.Disposed += (_, _) => { registration.Dispose(); timer.Stop(); };
        timer.Start();
    }
}
