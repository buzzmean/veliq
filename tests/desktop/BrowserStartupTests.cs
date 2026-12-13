using Veliq.Desktop;
using Xunit;

namespace Veliq.Tests;

public sealed class BrowserStartupTests
{
    sealed class Service : IServiceClient
    {
        public readonly PickerService Inner = new();
        public bool RejectEdge, RejectProfiles;
        public int Version = 3;
        public Task<T> Call<T>(string method, object? payload = null, CancellationToken cancellationToken = default)
        {
            if (method == "profiles" && RejectProfiles) return Task.FromException<T>(new ServiceException(ServiceFailure.Unavailable));
            if (method == "profile.set" && payload is Profile edgeProfile && BrowserCatalog.IsEdge(edgeProfile) && RejectEdge) return Task.FromException<T>(new ServiceException(ServiceFailure.Rejected,"secret=do-not-persist"));
            if (method == "edge.status")
            {
                if (RejectEdge) return Task.FromException<T>(new ServiceException(ServiceFailure.Rejected, "secret=do-not-persist"));
                return Task.FromResult((T)(object)new EdgeTransportStatus { ActivationVersion = Version });
            }
            if(method=="profile.set" && payload is Profile replacement)Inner.State.Profiles=Inner.State.Profiles.Where(p=>p.Id!=replacement.Id).ToArray();
            return Inner.Call<T>(method, payload, cancellationToken);
        }
    }

    static InstalledBrowser[] Installed(string directory) =>
    [new("chrome", "Google Chrome", Path.Combine(directory, "chrome.exe"), true),
     new("edge", "Microsoft Edge", Path.Combine(directory, "msedge.exe"), true)];

    static async Task WithInstalled(Func<InstalledBrowser[], Task> action)
    {
        var directory = Path.Combine(Path.GetTempPath(), "veliq-startup-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var installed = Installed(directory);
            foreach (var browser in installed) await File.WriteAllBytesAsync(browser.ExePath, [0]);
            await action(installed);
        }
        finally { Directory.Delete(directory, true); }
    }

    [Fact]
    public Task StartupRegistersBothBrowsersOnceWithoutPolicyOptimizationOrProcessCommands() => WithInstalled(async installed =>
    {
        var service = new Service(); var vm = new DesktopViewModel(service);
        await vm.RefreshAsync();
        await Task.WhenAll(vm.EnsureStartupBrowserProfilesAsync(installed), vm.EnsureStartupBrowserProfilesAsync(installed));
        Assert.Equal(2, service.Inner.State.Profiles.Length);
        Assert.Equal(2, vm.Applications.Count);
        var chrome = Assert.Single(service.Inner.State.Profiles, BrowserCatalog.IsChrome);
        var edge = Assert.Single(service.Inner.State.Profiles, BrowserCatalog.IsEdge);
        Assert.Equal("AUTO", chrome.Mode); Assert.True(DesktopViewModel.NativeBrowser(chrome));
        Assert.Equal("AUTO", edge.Mode); Assert.Equal("edge-sites", edge.PolicyData!["app_preset"].GetString());
        foreach (var profile in service.Inner.State.Profiles) Assert.Contains(Assert.Single(profile.Executables), installed.Select(b => Path.GetFullPath(b.ExePath)));
        Assert.Equal(2, service.Inner.Calls.Count(c => c.Method == "profile.set"));
        Assert.All(vm.BrowserStartup!.Browsers, r => Assert.Equal("AUTO_CONFIGURED", r.State));
        Assert.True(vm.BrowserStartup.Completed >= vm.BrowserStartup.Started); Assert.True(vm.BrowserStartup.ElapsedMs >= 0);
        Assert.False(vm.Optimizing);
        Assert.DoesNotContain(service.Inner.Calls, c => c.Method.Contains("prepare") || c.Method.Contains("confirm") || c.Method.Contains("policy") || c.Method == "optimize" || c.Method.Contains("kill") || c.Method.Contains("launch"));
    });

    [Theory]
    [InlineData("DIRECT")]
    [InlineData("AUTO")]
    [InlineData("DIRECT_PLUS")]
    [InlineData("MANUAL")]
    public Task StartupPreservesExistingBrowserIdentityModeRulesAndStrategy(string mode) => WithInstalled(async installed =>
    {
        var service = new Service();
        service.Inner.State.Profiles = installed.Select(b => new Profile { Id = b.Id, Executables = [b.ExePath], Mode = mode, RelayId = "VPS-01", LocalStrategyId = "baseline", PolicyData = new() { ["app_preset"] = System.Text.Json.JsonSerializer.SerializeToElement("custom") } }).ToArray();
        var vm = new DesktopViewModel(service);
        await vm.RefreshAsync(); await vm.EnsureStartupBrowserProfilesAsync(installed);
        Assert.Equal(mode=="AUTO"?2:0,service.Inner.Calls.Count(c=>c.Method=="profile.set"));
        Assert.All(vm.BrowserStartup!.Browsers, r => Assert.Equal(mode=="AUTO"?"AUTO_CONFIGURED":"EXISTING", r.State));
        Assert.All(service.Inner.State.Profiles, p => { Assert.Equal(mode, p.Mode); Assert.Equal("baseline", p.LocalStrategyId); Assert.Equal("custom", p.PolicyData!["app_preset"].GetString()); Assert.False(vm.StartupChromeNeedsActivation(p)); });
    });

    [Fact]
    public Task EdgeFailureKeepsApplicationsAndRetriesWithoutDuplicateChromeOrSecretText() => WithInstalled(async installed =>
    {
        var service = new Service { RejectEdge = true }; var vm = new DesktopViewModel(service);
        await vm.RefreshAsync(); await vm.EnsureStartupBrowserProfilesAsync(installed);
        Assert.True(vm.Available); Assert.Single(vm.Applications);
        var failed = vm.BrowserStartup!.Browsers.Single(b => b.Browser == "edge");
        Assert.Equal("FAILED", failed.State); Assert.Equal("IPC_REJECTED", failed.Code);
        Assert.Contains("выключена",vm.Notice);Assert.DoesNotContain("secret",vm.Notice);
        Assert.DoesNotContain("do-not-persist", System.Text.Json.JsonSerializer.Serialize(vm.BrowserStartup));
        service.RejectEdge = false; await vm.EnsureStartupBrowserProfilesAsync(installed);
        Assert.Equal(2, vm.Applications.Count); Assert.Equal(2, service.Inner.Calls.Count(c => c.Method == "profile.set"));
    });

    [Fact]
    public Task StartupConfiguresMissingEdgeAutoDuringCaptureWithoutPolicyOrRestart() => WithInstalled(async installed =>
    {
        var service = new Service(); service.Inner.State.Optimizing = true;
        var vm = new DesktopViewModel(service); await vm.RefreshAsync(); await vm.EnsureStartupBrowserProfilesAsync(installed);
        var edge=Assert.Single(service.Inner.State.Profiles,BrowserCatalog.IsEdge);
        Assert.Equal("AUTO",edge.Mode);
        Assert.Equal("edge-sites",edge.PolicyData!["app_preset"].GetString());
        Assert.Equal("AUTO_CONFIGURED", vm.BrowserStartup!.Browsers.Single(b=>b.Browser=="edge").State);
    });

    [Fact]
    public Task OptionalStartupIPCFailureDoesNotEraseAuthenticatedApplications() => WithInstalled(async installed =>
    {
        var service = new Service(); service.Inner.State.Profiles = [new() { Id = "game", Executables = ["game.exe"] }];
        var vm = new DesktopViewModel(service); await vm.RefreshAsync(); service.RejectProfiles = true;
        await vm.EnsureStartupBrowserProfilesAsync(installed);
        Assert.True(vm.Available); Assert.Equal("game", Assert.Single(vm.Applications).Profile.Id);
        Assert.All(vm.BrowserStartup!.Browsers, r => Assert.Equal("FAILED", r.State));
        Assert.False(vm.Busy);
    });

    [Fact]
    public Task FreezeAndLegacyDefaultDirectBecomeNativeAutoButExplicitOptOutStaysDirect() => WithInstalled(async installed => {
        var service=new Service();
        service.Inner.State.Profiles=installed.Select(b=>new Profile{Id=b.Id,Name=b.Name,Executables=[b.ExePath],Mode="DIRECT",Custom=true,PolicyData=b.Id=="edge"?new(){["browser_auto_disabled"]=System.Text.Json.JsonSerializer.SerializeToElement(true)}:null}).ToArray();
        var vm=new DesktopViewModel(service);await vm.RefreshAsync();await vm.EnsureStartupBrowserProfilesAsync(installed);
        Assert.Equal("AUTO",service.Inner.State.Profiles.Single(BrowserCatalog.IsChrome).Mode);
        Assert.Equal("DIRECT",service.Inner.State.Profiles.Single(BrowserCatalog.IsEdge).Mode);
        Assert.Single(service.Inner.Calls,c=>c.Method=="profile.set");
        Assert.DoesNotContain(service.Inner.Calls,c=>c.Method.Contains("policy")||c.Method.Contains("prepare")||c.Method.Contains("launch")||c.Method.Contains("kill"));
    });

    [Fact]
    public async Task MissingBrowsersDoNotSendIPCOrCreatePhantomProfiles()
    {
        var service = new Service(); var vm = new DesktopViewModel(service);
        await vm.EnsureStartupBrowserProfilesAsync([]);
        Assert.Empty(service.Inner.Calls);
        Assert.All(vm.BrowserStartup!.Browsers, r => Assert.Equal("NOT_INSTALLED", r.State));
    }

    static void CheckBrowser(System.Diagnostics.Process process, string browser, string stage)
    {
        process.Refresh();
        if (process.HasExited)
            throw new InvalidOperationException($"{browser} {stage} exit=0x{process.ExitCode:X8}");
    }

    static async Task WaitForBrowser(System.Diagnostics.Process process, string browser, string directory)
    {
        // Chromium writes this file only after binding the requested ephemeral port.
        // Never open the endpoint or read the debugging URL.
        var marker = new FileInfo(Path.Combine(directory, "DevToolsActivePort"));
        var elapsed = System.Diagnostics.Stopwatch.StartNew();
        while (elapsed.Elapsed < TimeSpan.FromSeconds(15))
        {
            CheckBrowser(process, browser, "before-ready");
            marker.Refresh();
            if (marker.Exists && marker.Length > 0) return;
            await Task.Delay(100);
        }
        CheckBrowser(process, browser, "ready-timeout");
        throw new TimeoutException($"{browser} ready-marker-missing");
    }

    static async Task DeleteOwnedProfileAsync(Action remove, Func<int, Task> delay)
    {
        // Only retry removal of the per-test directory. Never terminate unrelated
        // processes holding a file, and never turn a permanent lock into success.
        const int timeoutMs = 20000;
        int waited = 0;
        for (int backoff = 100; ; backoff = Math.Min(1000, backoff * 2))
        {
            try { remove(); return; }
            catch (DirectoryNotFoundException) { return; }
            catch (IOException) when (waited < timeoutMs) { }
            catch (UnauthorizedAccessException) when (waited < timeoutMs) { }
            int pause = Math.Min(backoff, timeoutMs - waited);
            await delay(pause);
            waited += pause;
        }
    }

    [Fact]
    public async Task ProfileCleanupSurvivesLateUnlockAndReportsPermanentLock()
    {
        int elapsed = 0;
        Task Delay(int ms) { elapsed += ms; return Task.CompletedTask; }
        await DeleteOwnedProfileAsync(() => {
            if (elapsed < 6000) throw new IOException("transient lock");
        }, Delay);
        Assert.InRange(elapsed, 6000, 7000);
        elapsed = 0;
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            DeleteOwnedProfileAsync(() => throw new UnauthorizedAccessException(), Delay));
        Assert.Equal(20000, elapsed);
    }

    [Fact]
    public async Task WindowsAlreadyRunningChromeAndEdgeKeepPidAndCreationTimeDuringRegistration()
    {
        if (!OperatingSystem.IsWindows()) return; // Native part runs in Windows CI.
        var installed = BrowserCatalog.Discover(File.Exists, Environment.GetEnvironmentVariable)
            .Where(b => b.Id is "chrome" or "edge").ToArray();
        Assert.Equal(2, installed.Length);
        var directory = Path.Combine(Path.GetTempPath(), "veliq-existing-browsers-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var processes = new List<(System.Diagnostics.Process Process, string Browser, int Pid, DateTime Created)>();
        var failures = new List<Exception>();
        try
        {
            foreach (var browser in installed)
            {
                var profile = Directory.CreateDirectory(Path.Combine(directory, browser.Id)).FullName;
                var start = new System.Diagnostics.ProcessStartInfo(browser.ExePath) { UseShellExecute = false };
                foreach (var argument in new[] { "--headless", "--no-first-run", "--disable-sync", "--disable-background-mode", "--disable-component-update", "--no-default-browser-check", "--disable-background-networking", "--remote-debugging-port=0", "--user-data-dir=" + profile, "about:blank" }) start.ArgumentList.Add(argument);
                var process = System.Diagnostics.Process.Start(start)!;
                processes.Add((process, browser.Id, process.Id, default));
                await WaitForBrowser(process, browser.Id, profile);
                processes[^1] = (process, browser.Id, process.Id, process.StartTime);
            }
            Assert.All(processes, p => CheckBrowser(p.Process, p.Browser, "before-registration"));
            var service = new Service(); var vm = new DesktopViewModel(service);
            await vm.RefreshAsync(); await vm.EnsureStartupBrowserProfilesAsync(installed);
            Assert.All(processes, p => { CheckBrowser(p.Process, p.Browser, "after-registration"); Assert.Equal(p.Pid, p.Process.Id); Assert.Equal(p.Created, p.Process.StartTime); });
            Assert.Equal(2, service.Inner.State.Profiles.Length);
        }
        catch (Exception failure) { failures.Add(failure); }
        finally
        {
            foreach (var p in processes)
            {
                try
                {
                    if (!p.Process.HasExited) p.Process.Kill(entireProcessTree: true);
                    await p.Process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
                }
                catch (Exception failure) { failures.Add(new InvalidOperationException(p.Browser + " teardown", failure)); }
                finally { p.Process.Dispose(); }
            }
            try { await DeleteOwnedProfileAsync(() => Directory.Delete(directory, true), Task.Delay); }
            catch (Exception failure) { failures.Add(new IOException("Temporary browser profile cleanup", failure)); }
        }
        // Keep registration and teardown failures together, in original order.
        if (failures.Count != 0) throw new AggregateException(failures);
    }
}
