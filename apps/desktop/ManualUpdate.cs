using System.Diagnostics;
using System.Security.Cryptography;
using System.Windows;

namespace Veliq.Desktop;

public partial class MainWindow
{
    bool exitingForSetup;
    ulong watchBuild;
    string displayedAttempt = "";
    Task? loadingViewer;
    internal Func<string, string, Task<bool>> StartUpdateViewer { get; set; } = UpdateViewer.StartAsync;

    async void InstallUpdate(object sender, RoutedEventArgs e)
    {
        if (exiting || exitingForSetup || !(model.CanUpdate || model.CanRetryCheck)) return;
        // Only a user requesting installation or opting into progress should see a window.
        if (!model.UpdateWillRetryDownload) watchBuild = model.TargetBuild;
        await model.ApplyUpdateAsync(lifetime.Token);
        if (!model.UpdateInstalling && model.CanUpdate) watchBuild = 0;
    }

    void WatchUpdate(object sender, RoutedEventArgs e)
    {
        if (exiting || exitingForSetup || !model.CanWatchUpdate) return;
        watchBuild = model.TargetBuild;
        FollowInstallation();
    }

    void FollowInstallation()
    {
        var attempt = model.UpdateAttempt;
        if (watchBuild == 0 || watchBuild != model.TargetBuild || lifetime.IsCancellationRequested)
        {
            FollowUpdate.Content = Text.Get("UpdateFollow");
            return;
        }
        FollowUpdate.Content = Text.Get("UpdateFollowing");
        if (attempt.Length == 0 || attempt == displayedAttempt || !model.UpdateInstalling) return;
        displayedAttempt = attempt;
        loadingViewer = OpenViewerAsync(attempt, model.UpdateTargetVersion);
    }

    async Task OpenViewerAsync(string attempt, string version)
    {
        if (await StartUpdateViewer(attempt, version) || lifetime.IsCancellationRequested) return;
        // AppLocker or a missing component must not interrupt a signed update.
        model.ShowViewerUnavailable();
    }

    async Task WaitForUpdateWindowAsync()
    {
        if (watchBuild == 0) return;
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        try
        {
            // If Setup reached the activation pipe before the install RPC
            // returned, read only. Never schedule a second installation.
            if (!model.UpdateInstalling || model.UpdateAttempt.Length == 0)
            {
                var current = await service.Call<UpdateSnapshot>("update.status", cancellationToken: limit.Token);
                if (current.State == "INSTALLING" && current.AvailableBuild == watchBuild)
                    model.ApplyUpdate(current);
            }
            FollowInstallation();
            if (loadingViewer != null) await loadingViewer.WaitAsync(limit.Token);
        }
        catch (Exception e) when (e is OperationCanceledException or ServiceException) { }
    }
}

internal static class UpdateViewer
{
    internal static bool Valid(string attempt, string version) =>
        attempt is { Length: 32 } && attempt.All(c => char.IsAsciiHexDigitLower(c)) &&
        version is { Length: >= 5 and <= 17 } && version.Split('.') is [string a, string b, string c] &&
        new[] {a,b,c}.All(s => s.Length is >= 1 and <= 5 && s.All(char.IsAsciiDigit) && ushort.TryParse(s,out _));

    internal static async Task<bool> StartAsync(string attempt, string version)
    {
        if (!Valid(attempt, version)) return false;
        try
        {
            var directory = Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory);
            var expected = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "VELIQ");
            if (!string.Equals(directory, expected, StringComparison.OrdinalIgnoreCase)) return false;
            var script = Path.Combine(directory, "installer", "update-progress.ps1");
            if (new[] {directory, Path.GetDirectoryName(script)!, script}.Any(path =>
                (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)) return false;
            // Keep the installed file locked against replacement until read.
            // There are no user-supplied paths, temporary executables or elevation.
            using var original = typeof(UpdateViewer).Assembly.GetManifestResourceStream("VELIQ.update-progress.ps1");
            using var installed = new FileStream(script, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (original == null || original.Length != installed.Length ||
                !SHA256.HashData(original).SequenceEqual(SHA256.HashData(installed))) return false;
            var info = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                WorkingDirectory = Environment.SystemDirectory,
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true
            };
            foreach (var arg in new[] {"-NoLogo","-NoProfile","-NonInteractive","-STA","-ExecutionPolicy","RemoteSigned",
                "-File",script,"-Attempt",attempt,"-Version",version}) info.ArgumentList.Add(arg);
            using var viewer = Process.Start(info);
            if (viewer == null) return false;
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            return await viewer.StandardOutput.ReadLineAsync(deadline.Token) == "VELIQ_VIEW_LOADED";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception
            or InvalidOperationException or OperationCanceledException or CryptographicException or System.Security.SecurityException)
        {
            return false;
        }
    }
}
