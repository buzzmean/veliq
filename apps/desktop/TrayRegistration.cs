using System.Runtime.InteropServices;
using System.Windows.Threading;
using NotifyIcon = System.Windows.Forms.NotifyIcon;

namespace Veliq.Desktop;

// At logon an HKCU Run application can precede Explorer's notification area.
// NotifyIcon.Visible is desired state, not acknowledgement of NIM_ADD. Retry
// once after the notification area has initialized, then leave normal
// TaskbarCreated handling (including later Explorer restarts) to WinForms.
internal sealed class TrayRegistration : IDisposable
{
    readonly NotifyIcon icon;
    readonly DispatcherTimer? retry;
    readonly Func<bool> notificationAreaReady;
    int attempts;
    bool seenReady;

    public TrayRegistration(NotifyIcon icon, Dispatcher dispatcher)
        : this(icon, dispatcher, IsNotificationAreaReady) { }

    internal TrayRegistration(NotifyIcon icon, Dispatcher dispatcher, Func<bool> notificationAreaReady)
    {
        this.icon = icon;
        this.notificationAreaReady = notificationAreaReady;
        bool readyAtStartup = notificationAreaReady();
        icon.Visible = true;
        if (!readyAtStartup)
        {
            retry = new DispatcherTimer(DispatcherPriority.Background, dispatcher) { Interval = TimeSpan.FromSeconds(1) };
            retry.Tick += (_, _) => Check();
            retry.Start();
        }
    }

    // Wait for two successive observations to avoid retrying at the moment
    // Explorer first creates the area. A non-Explorer shell is not polled forever.
    internal bool Check()
    {
        if (retry?.IsEnabled != true) return false;
        bool ready = notificationAreaReady();
        if (ready && seenReady)
        {
            retry.Stop();
            icon.Visible = false;
            icon.Visible = true;
            return true;
        }
        else if (++attempts >= 60) retry.Stop();
        seenReady = ready;
        return false;
    }

    public void Dispose() => retry?.Stop();

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr FindWindow(string className, string? windowName);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr FindWindowEx(IntPtr parent, IntPtr childAfter, string className, string? windowName);

    static bool IsNotificationAreaReady()
    {
        var taskbar = FindWindow("Shell_TrayWnd", null);
        return taskbar != IntPtr.Zero && FindWindowEx(taskbar, IntPtr.Zero, "TrayNotifyWnd", null) != IntPtr.Zero;
    }
}
