using System.Globalization;
using System.IO.Pipes;
using System.Security.Principal;
using System.Windows;
namespace Veliq.Desktop;
public partial class App : System.Windows.Application
{
    Mutex? instance; bool ownsMutex; readonly CancellationTokenSource lifetime = new(); string activationPipe = "";
    protected override async void OnStartup(StartupEventArgs e)
    {
        // Запуск из ярлыка/автозапуска не должен занимать EXE во время замены.
        if (SetupUpdateBarrier.IsActive(AppContext.BaseDirectory)) { Shutdown(); return; }
        CultureInfo.DefaultThreadCurrentCulture = Text.Russian;
        CultureInfo.DefaultThreadCurrentUICulture = Text.Russian;
        base.OnStartup(e);
        if (e.Args is [UpdatePermission.Enable] or [UpdatePermission.Disable])
        {
            Shutdown(UpdatePermission.Apply(e.Args[0] == UpdatePermission.Enable) ? 0 : 1);
            return;
        }
        if (e.Args.Contains("--configure-emergency-password",StringComparer.OrdinalIgnoreCase))
        {
            try {
                await new ServiceClient().Call<EmergencyStatus>("emergency.status");
                MainWindow = new EmergencyPasswordWindow(true);
                MainWindow.Show();
            } catch {
                MessageBox.Show("Настройка аварийного отключения доступна только для клубной установки. На личном ПК используйте обычное отключение VELIQ.", "VELIQ");
                Shutdown();
            }
            return;
        }
        var sid = (WindowsIdentity.GetCurrent().User?.Value ?? Environment.UserName) + "-" + System.Diagnostics.Process.GetCurrentProcess().SessionId;
        activationPipe = "NeExitLag-activate-" + sid;
        instance = new Mutex(true, "Local\\NeExitLag-" + sid, out ownsMutex);
        if (!ownsMutex)
        {
            // A duplicate login launch must not surface the already running UI.
            if (e.Args.Contains("--autostart", StringComparer.OrdinalIgnoreCase)) { Shutdown(); return; }
            try
            {
                using var pipe = new NamedPipeClientStream(".", activationPipe, PipeDirection.Out, PipeOptions.Asynchronous);
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                await pipe.ConnectAsync(deadline.Token);
                await pipe.WriteAsync(new byte[] { 1 }, deadline.Token);
            }
            catch { }
            Shutdown();
            return;
        }
        LocalPreferences.MigrateLegacyUserData();
        var freshReport = FreshPCSetupArguments(e.Args);
        bool automatic = DesktopStartup.IsAutomatic(e.Args, freshReport is not null);
        var startup = new ResumeWindow(new WindowsServiceClient(), quiet => StartClient(quiet, freshReport));
        MainWindow = startup;
        _ = ListenForActivation(lifetime.Token);
        await startup.BeginAsync(automatic);
    }

    async void StartClient(bool automatic, string? freshReport)
    {
        if (lifetime.IsCancellationRequested || SetupUpdateBarrier.IsActive(AppContext.BaseDirectory)) { Shutdown(); return; }
        if (ClubWindow.IsClubInstallation())
        {
            var club = new ClubWindow();
            MainWindow = club;
            if (!automatic) club.ShowFromTray();
            return;
        }
        var preferences = LocalPreferences.Load();
        WelcomeWindow? welcome = null;
        welcome = new WelcomeWindow(() => {
            var window = new MainWindow(preferences, freshReport is null, true);
            MainWindow = window;
            window.Start(DesktopStartup.StayInTray(automatic, welcome!.ForegroundRequested));
            if (freshReport is not null) _ = window.RunFreshPCSetupAsync(freshReport);
        });
        MainWindow = welcome;
        await welcome.StartAsync(automatic);
    }
    async Task ListenForActivation(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                using var pipe = new NamedPipeServerStream(activationPipe, PipeDirection.In, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                await pipe.WaitForConnectionAsync(ct);
                var signal = new byte[1];
                using var readDeadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                readDeadline.CancelAfter(TimeSpan.FromSeconds(2));
                if (await pipe.ReadAsync(signal, readDeadline.Token) == 1) {
                    if(signal[0]==1) await Dispatcher.InvokeAsync(() => ShowCurrentWindow());
                    else if(signal[0]==2) await Dispatcher.InvokeAsync(() => ExitCurrentWindow());
                }
            }
            catch (OperationCanceledException) { }
            catch (IOException) { await Task.Delay(200, ct).ConfigureAwait(false); }
        }
    }
    void ShowCurrentWindow()
    {
        switch (MainWindow)
        {
            case ClubWindow club: club.ShowFromTray(); break;
            case MainWindow main: main.ShowFromTray(); break;
            case WelcomeWindow welcome: welcome.ShowFromTray(); break;
            case ResumeWindow startup: startup.ShowFromTray(); break;
        }
    }

    void ExitCurrentWindow()
    {
        switch (MainWindow)
        {
            case ClubWindow club: club.Exit(); break;
            case MainWindow main: main.ExitForSetup(); break;
            case WelcomeWindow welcome: welcome.ExitForSetup(); break;
            case ResumeWindow startup: startup.ExitForSetup(); break;
        }
    }
    protected override void OnExit(ExitEventArgs e)
    {
        lifetime.Cancel();
        if (ownsMutex)
            instance?.ReleaseMutex();
        instance?.Dispose();
        lifetime.Dispose();
        base.OnExit(e);
    }
}
