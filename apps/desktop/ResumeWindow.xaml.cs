using System.Windows;
using NotifyIcon = System.Windows.Forms.NotifyIcon;

namespace Veliq.Desktop;

internal partial class ResumeWindow : Window
{
    readonly IServiceClient service;
    readonly Action<bool> ready;
    readonly bool shutdownOnClose;
    CancellationTokenSource? active;
    RoutingState? displayed;
    NotifyIcon? tray;
    System.Drawing.Icon? image;
    bool retired, hidden, foreground, stopping, begun;

    internal ResumeWindow(IServiceClient service, Action<bool> ready, bool shutdownOnClose = true)
    {
        this.service = service;
        this.ready = ready;
        this.shutdownOnClose = shutdownOnClose;
        InitializeComponent();
        WindowTheme.UseDarkCaption(this);
        Disconnect.Requested += Stop;
        Closing += (_, args) => {
            if (retired) return;
            args.Cancel = true;
            HideToTray();
        };
    }

    internal NotifyIcon? TrayIcon => tray;

    void ShowTray(string icon)
    {
        if (retired) return;
        var next = TrayIcons.Load(icon);
        if (tray == null)
        {
            var menu = new System.Windows.Forms.ContextMenuStrip();
            menu.Items.Add(Text.Get("OpenApp"), null, (_, _) => Dispatcher.Invoke(ShowFromTray));
            menu.Items.Add(Text.Get("Exit"), null, (_, _) => Dispatcher.Invoke(Stop));
            TrayMenuRenderer.Apply(menu);
            tray = new() { Icon = next, ContextMenuStrip = menu };
            tray.MouseClick += (_, e) => {
                if (e.Button == System.Windows.Forms.MouseButtons.Left) Dispatcher.Invoke(ShowFromTray);
            };
            TrayRegistrationWindows.Attach(tray);
        }
        tray.Icon = next;
        tray.Text = TrayIcons.Tooltip(Heading.Text);
        image?.Dispose();
        image = next;
    }

    internal async Task BeginAsync(bool automatic)
    {
        if (begun || retired) return;
        begun = true;
        var read = CheckAsync(automatic, startup: true);
        // Avoid flashing a second window or tray on a fast normal start.
        if (await Task.WhenAny(read, Task.Delay(750)) != read && !retired && !stopping)
        {
            if (tray == null) ShowTray("connecting");
            if (!automatic && !hidden && !IsVisible) Show();
        }
        await read;
    }

    async Task CheckAsync(bool automatic = false, bool startup = false)
    {
        if (retired || active != null || stopping) return;
        using var request = new CancellationTokenSource();
        active = request;
        var previous = displayed;
        displayed = null;
        bool enable = !startup && previous?.CanResume == true;
        Heading.Text = enable ? "Включаем VELIQ" : Text.Get("ResumeHeading");
        StatusLine.Text = enable ? "Ждём подтверждения службы." : "Проверка не включает обработку соединений.";
        ContinueButton.Visibility = Visibility.Collapsed;
        Progress.Visibility = Visibility.Visible;
        if (tray != null) ShowTray("connecting");
        RoutingState? result = null;
        Exception? error = null;
        try
        {
            result = enable
                ? await GuiRoutingLifetime.ResumeAsync(service, previous!, request.Token)
                : await GuiRoutingLifetime.WaitForStartupAsync(service, request.Token);
        }
        catch (RoutingChangeException ex) { result = ex.Status; }
        catch (Exception ex) { error = ex; }
        finally { if (active == request) active = null; }
        if (retired || stopping || request.IsCancellationRequested) return;
        switch (RoutingStartup.Target(result, automatic, foreground))
        {
            case StartupTarget.OpenClient:
                Retire(openClient: true, quiet: hidden || (automatic && !foreground));
                return;
            case StartupTarget.ExitQuietly:
                Retire();
                return;
        }
        displayed = result;
        var ui = result != null ? RoutingPresentation.Describe(result) : RoutingPresentation.Unknown(error);
        Heading.Text = ui.Heading;
        StatusLine.Text = ui.Detail;
        Progress.Visibility = Visibility.Collapsed;
        ContinueButton.Content = result?.CanResume == true ? RoutingPresentation.Resume : RoutingPresentation.Check;
        ContinueButton.Visibility = Visibility.Visible;
        Disconnect.ActionButton.Content = result?.NeedsRepair == true ? RoutingPresentation.Retry : Text.Get("Exit");
        ShowTray(result?.CanResume == true ? "off" : result?.Changing == true ? "connecting" : "error");
        if (!hidden) { Show(); ContinueButton.Focus(); }
    }

    async void Continue(object sender, RoutedEventArgs args) => await CheckAsync();

    async void Stop()
    {
        if (retired || Disconnect.Pending) return;
        stopping = true;
        active?.Cancel();
        displayed = null;
        ContinueButton.Visibility = Visibility.Collapsed;
        Heading.Text = Disconnect.CheckOnly ? "Проверяем состояние" : "Отключаем VELIQ";
        StatusLine.Text = "";
        Progress.Visibility = Visibility.Visible;
        ShowTray("connecting");
        ShowFromTray();
        bool done = await Disconnect.TryStopAsync(service, ct => GuiRoutingLifetime.DisableAsync(service, ct));
        if (retired) return;
        if (done) { Retire(); return; }
        Progress.Visibility = Visibility.Collapsed;
        Heading.Text = "Отключение не подтверждено";
        ShowTray("error");
        if (!hidden) Disconnect.ActionButton.Focus();
    }

    void Retire(bool openClient = false, bool quiet = false)
    {
        if (retired) return;
        retired = true;
        active?.Cancel();
        if (tray != null)
        {
            tray.Visible = false;
            tray.ContextMenuStrip?.Dispose();
            tray.Dispose();
            tray = null;
            image?.Dispose();
        }
        Close();
        if (openClient) ready(quiet);
        else if (shutdownOnClose) System.Windows.Application.Current.Shutdown();
    }

    void HideToTray()
    {
        if (tray == null) ShowTray("connecting");
        hidden = true;
        Hide();
    }

    internal void ShowFromTray()
    {
        if (retired) return;
        hidden = false;
        foreground = true;
        Show();
        WindowState = WindowState.Normal;
        Activate();
    }

    internal void ExitForSetup() => Retire();
    void Dismiss(object sender, RoutedEventArgs args) => HideToTray();
}
