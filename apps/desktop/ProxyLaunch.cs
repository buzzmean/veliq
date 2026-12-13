using System.Diagnostics;
using System.Security.Principal;
using System.Windows;
using Microsoft.Win32;

namespace Veliq.Desktop;

public partial class MainWindow
{
    bool launchingViaProxy;

    static bool UserLaunchAllowed()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return !identity.IsSystem && !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)
            && !ClubWindow.IsClubInstallation() && !SetupUpdateBarrier.IsActive(AppContext.BaseDirectory);
    }

    static bool LocalApplication(string path)
    {
        if (!Path.IsPathFullyQualified(path) || !char.IsAsciiLetter(path[0]) || path[1] != ':' ||
            path.AsSpan(2).Contains(':') || !Path.GetExtension(path).Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
            new DriveInfo(Path.GetPathRoot(path)!).DriveType != DriveType.Fixed || !File.Exists(path) ||
            Path.GetFileName(path).StartsWith("veliq", StringComparison.OrdinalIgnoreCase)) return false;
        for (FileSystemInfo? item = new FileInfo(path); item != null;
             item = item is FileInfo file ? file.Directory : ((DirectoryInfo)item).Parent)
            if (item.Attributes.HasFlag(FileAttributes.ReparsePoint)) return false;
        return true;
    }

    async void LaunchViaProxy(object sender, RoutedEventArgs args)
    {
        if (launchingViaProxy || exiting) return;
        launchingViaProxy = true;
        try
        {
            if (!UserLaunchAllowed()) { ShowMessage("SessionInvalid"); return; }
            var picker = new OpenFileDialog { Filter = "EXE|*.exe", CheckFileExists = true, RestoreDirectory = true };
            if (picker.ShowDialog(this) != true) return;
            string path = picker.FileName;
            if (!LocalApplication(path)) { ShowMessage("SessionInvalid"); return; }
            if (MessageBox.Show(this, Text.Get("SessionConfirm") + "\n\n" + path, "VELIQ",
                MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;

            var token = lifetime.Token;
            var before = await service.Call<Snapshot>("status", cancellationToken: token);
            var native = await service.Call<NativeBrowserStatus>("browser.native.status", cancellationToken: token);
            var after = await service.Call<Snapshot>("status", cancellationToken: token);
            int port = SessionProxyLaunch.PrimaryPort(native);
            if (exiting || token.IsCancellationRequested || !IsVisible) return;
            if (!SessionProxyLaunch.Ready(before) || !SessionProxyLaunch.Ready(after) ||
                before.ServicePid != after.ServicePid || port == 0)
            { ShowMessage("SessionUnavailable"); return; }
            var child = new ProcessStartInfo(path) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(path)! };
            if (!SessionProxyLaunch.Configure(child, port)) { ShowMessage("SessionConflict"); return; }
            var running = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(path));
            foreach (var process in running) process.Dispose();
            if (running.Length != 0) { ShowMessage("SessionBusy"); return; }
            if (!LocalApplication(path) || !UserLaunchAllowed()) { ShowMessage("SessionInvalid"); return; }
            if (!SessionProxyLaunch.OwnedByService(after.ServicePid, port)) { ShowMessage("SessionUnavailable"); return; }
            using var started = Process.Start(child);
            model.SetNotice(Text.Get(started == null ? "SessionFailed" : "SessionSent"));
        }
        catch (Exception) { if (!exiting && !lifetime.IsCancellationRequested) ShowMessage("SessionFailed"); }
        finally { launchingViaProxy = false; }
    }
}
