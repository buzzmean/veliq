using System.Windows;
using Button = System.Windows.Controls.Button;
using Veliq.Desktop;
using System.Text.Json;

internal static partial class Program
{
    const string Epoch = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    static RoutingState ShutdownReply(string next) => new() {
        State = next, Operation = Epoch, Recovery = next == "CLEANUP_FAILED" ? ["UNCONFIRMED"] : [],
        SaveError = next == "SAVE_FAILED" ? "UNRECOGNIZED" : ""
    };

    sealed class ShutdownHost : IServiceClient
    {
        public readonly List<string> Changes = [];
        public string Next = "OFF";
        public TaskCompletionSource<RoutingState>? Drain;
        public Task<T> Call<T>(string method, object? payload = null, CancellationToken cancellationToken = default)
        {
            if (method.StartsWith("lifecycle.", StringComparison.Ordinal))
            {
                if(method == "lifecycle.resume")
                    Require(JsonSerializer.SerializeToElement(payload).GetProperty("operation").GetString() == Epoch, "No user generation");
                else Require(payload == null, "Unexpected lifecycle payload");
                Changes.Add(method);
                if (Drain != null) return (Task<T>)(object)Drain.Task;
                return Task.FromResult((T)(object)ShutdownReply(Next));
            }
            object reply = method switch
            {
                "activation.status" => new ActivationView { State = "CODE_REQUIRED" },
                "club.status" => JsonSerializer.SerializeToElement(new {state="BASELINE_PASS_RUNTIME_UNVERIFIED"}),
                "account.status" => new AccountConnectionView {State="NOT_LINKED"},
                "subscription.status" => new SubscriptionView(),
                "gameudp.status" => new GameUdpStatus(),
                _ => throw new ServiceException(ServiceFailure.Unavailable)
            };
            return Task.FromResult((T)reply);
        }
    }

    static void AssertTray(System.Windows.Forms.NotifyIcon icon)
    {
        Require(icon.Visible && icon.Icon != null, "Tray missing");
        Require(icon.ContextMenuStrip!.Items.Cast<System.Windows.Forms.ToolStripItem>()
            .Count(item => item.Text == "Отключить и выйти") == 1, "Expected one ordinary stop action");
    }

    static void CheckDisconnect()
    {
        void Click(Button b)
        {
            Require(b.IsVisible && b.IsEnabled && b.ActualHeight > 25, "Disabled or unavailable control " + b.Content);
            b.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Pump();
        }
        var host = new ShutdownHost();
        var main = new MainWindow(new LocalPreferences(),false,false,settings,host);
        main.Show(); Pump();
        AssertTray(main.TrayIcon);
        main.Close(); Pump();
        Require(!main.IsVisible && main.TrayVisible && host.Changes.Count == 0, "X altered the service");
        main.ShowFromTray(); Pump();
        ((DesktopViewModel)main.DataContext).Apply(new Snapshot
        {
            Version="0.3.887", Optimizing=true, Connected=true, RelayConnected=true, Backend=new() {Ready=true},
            Primary="VPS-FI", ActiveApps=["Discord.exe"]
        });
        Pump();
        SaveImage(main, "home-disconnect");
        host.Drain = new();
        Click(main.ExitButton);
        main.Exit(); Pump();
        Require(!main.Disconnect.ActionButton.IsEnabled && main.TrayVisible && main.Disconnect.Pending, "Shutdown did not await cleanup");
        Require(main.ExitPanel.IsVisible && main.ExitProgress.IsVisible && !main.PageContent.IsVisible && !main.SidebarRail.IsVisible, "Stale connection while stopping");
        SaveImage(main, "home-disconnecting");
        Require(host.Changes.SequenceEqual(new[]{"lifecycle.stop"}), "Duplicate stop");
        host.Drain.SetResult(ShutdownReply("CLEANUP_FAILED")); host.Drain = null;
        Pump();
        Require(main.IsVisible && main.Disconnect.ActionButton.IsEnabled && main.ExitPanel.IsVisible && main.ExitDetail.Text.Contains("настройки сети") &&
                !main.PageContent.IsVisible && !main.ExitProgress.IsVisible && main.TrayIcon.Text.Contains("не подтверждено"), "Cleanup failure concealed");
        SaveImage(main, "home-cleanup-failed");
        main.Close(); Pump(); Require(host.Changes.Count == 1 && main.TrayVisible, "X retried failed stop");
        main.TrayIcon.ContextMenuStrip!.Items[^1].PerformClick(); Pump();
        Require(!main.TrayVisible && host.Changes.Count == 2, "Stop retry failed, requests " + host.Changes.Count + " " + ((DesktopViewModel)main.DataContext).Error);
        Pass("Personal X, one pending disconnect, cleanup failure and tray retry");

        foreach (bool activating in new[] {true, false})
        {
            host.Changes.Clear();
            var interrupted = new MainWindow(new(),false,false,settings,host);
            interrupted.Show(); Pump();
            (activating ? interrupted.ActivationPanel : interrupted.SubscriptionPanel).Visibility = Visibility.Visible;
            Pump();
            Click(activating ? interrupted.ActivationExit : interrupted.SubscriptionExit);
            Require(!interrupted.TrayVisible && host.Changes.SequenceEqual(new[]{"lifecycle.stop"}), "Blocking account panel hid disconnect");
        }
        Pass("Disconnect from activation and subscription screens");

        host.Changes.Clear();
        var welcome = new WelcomeWindow(host,()=>throw new Exception("Unactivated user entered"),false);
        var started = welcome.StartAsync(false); Pump(); started.GetAwaiter().GetResult();
        AssertTray(welcome.StartupTray!);
        Require(welcome.StartupTrayVisible && welcome.IsVisible, "Welcome tray absent");
        welcome.Close(); Pump();
        Require(!welcome.IsVisible && welcome.StartupTrayVisible && host.Changes.Count == 0,"Welcome X");
        welcome.ShowFromTray(); Pump();
        SaveImage(welcome, "welcome-disconnect");
        Click(welcome.Disconnect.ActionButton);
        Require(!welcome.StartupTrayVisible && host.Changes.SequenceEqual(new[]{"lifecycle.stop"}),"Welcome exit");
        Pass("Disconnect before entering a code, including X and tray");

        host.Changes.Clear();
        var club = new ClubWindow(host,false);
        club.ShowFromTray(); Pump(); AssertTray(club.TrayIcon); club.Close(); Pump();
        Require(!club.IsVisible && club.TrayIcon.Visible && host.Changes.Count == 0, "Club X");
        club.ShowFromTray(); Pump();
        SaveImage(club, "club-disconnect");
        host.Next = "CLEANUP_FAILED";
        Click(club.Disconnect.ActionButton);
        Require(club.TrayIcon.Text.Contains("не подтверждено") && club.Disconnect.ActionButton.IsEnabled &&
                club.Disconnect.Explanation.IsVisible && club.Disconnect.Explanation.Text.Contains("настройки сети") &&
                host.Changes.SequenceEqual(new[]{"lifecycle.stop"}), "Club cleanup failure concealed");
        SaveImage(club, "club-cleanup-failed");
        host.Changes.Clear();
        host.Next = "OFF";
        Click(club.Disconnect.ActionButton);
        Require(!club.IsVisible && host.Changes.SequenceEqual(new[]{"lifecycle.stop"}), "Club exit");
        host.Changes.Clear();
        club = new ClubWindow(host,false);
        club.TrayIcon.ContextMenuStrip!.Items[^1].PerformClick(); Pump();
        Require(host.Changes.SequenceEqual(new[]{"lifecycle.stop"}),"Quiet club tray exit");
        Pass("Club X, window and tray disconnect without emergency controls");

        host.Changes.Clear();
        var setup = new MainWindow(new(),false,false,settings,host);
        setup.Show(); Pump(); setup.ExitForSetup(); Pump();
        welcome = new WelcomeWindow(host,()=>{},false);
        started = welcome.StartAsync(true); Pump(); started.GetAwaiter().GetResult();
        welcome.ExitForSetup(); Pump();
        club = new ClubWindow(host,false); club.Exit(); Pump();
        Require(host.Changes.Count == 0 && !setup.TrayVisible && !welcome.StartupTrayVisible, "Installer wrote the user's opt-out");
        Pass("Setup GUI exits never alter the opt-out");

        bool entered = false;
        host.Next = "OFF";
        var startup = new ResumeWindow(host, _ => entered=true, false);
        startup.BeginAsync(true).GetAwaiter().GetResult(); Pump();
        Require(!entered && !startup.IsVisible && startup.TrayIcon == null &&
            host.Changes.SequenceEqual(new[]{"lifecycle.status"}), "Saved exit was not quiet");
        host.Changes.Clear();
        var resume = new ResumeWindow(host, _ => entered=true, false);
        resume.BeginAsync(false).GetAwaiter().GetResult(); Pump();
        AssertTray(resume.TrayIcon!);
        SaveImage(resume, "manual-resume");
        resume.Close(); Pump();
        Require(!entered && !resume.IsVisible && resume.TrayIcon!.Visible &&
            host.Changes.SequenceEqual(new[]{"lifecycle.status"}), "Opening or hiding resumed networking");
        resume.ShowFromTray(); Pump();
        host.Next = "ENABLED";
        Click(resume.ContinueButton);
        Require(entered && !resume.IsVisible && resume.TrayIcon == null &&
            host.Changes.SequenceEqual(new[]{"lifecycle.status","lifecycle.resume"}), "Explicit resume");

        host.Changes.Clear();
        host.Next = "SAVE_FAILED";
        var recovery = new ResumeWindow(host, _ => throw new Exception("Recovery automatically resumed networking"), false);
        recovery.BeginAsync(false).GetAwaiter().GetResult(); Pump();
        Require(recovery.StatusLine.Text.Contains("распознан") && !recovery.StatusLine.Text.Contains("места"),
            "Incorrect storage diagnosis");
        SaveImage(recovery, "unknown-choice");
        Click(recovery.ContinueButton);
        Require(host.Changes.SequenceEqual(new[]{"lifecycle.status","lifecycle.status"}), "Check changed preference");
        host.Next = "OFF";
        Click(recovery.Disconnect.ActionButton);
        Require(!recovery.IsVisible && host.Changes.Last() == "lifecycle.stop", "Recovery did not finish");

        host.Changes.Clear();
        host.Drain = new();
        var slow = new ResumeWindow(host, _ => throw new Exception("Delayed startup resumed networking"), false);
        var checking = slow.BeginAsync(false);
        slow.ShowFromTray(); Pump();
        slow.ExitForSetup(); Pump();
        host.Drain.TrySetResult(ShutdownReply("ENABLED"));
        Pump();
        Require(checking.IsCompletedSuccessfully && !slow.IsVisible && slow.TrayIcon == null &&
            host.Changes.SequenceEqual(new[]{"lifecycle.status"}), "Late response revived a retired window");
        Pass("Explicit resume, read-only recovery, late startup and quiet restart");
    }
}
