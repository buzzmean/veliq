using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Microsoft.Win32;
namespace Veliq.Desktop;
public partial class MainWindow : Window
{
    readonly WindowPolling polling;
    readonly HiddenTray hiddenTray;
    readonly DispatcherTimer toast = new() { Interval = TimeSpan.FromSeconds(3.5) };
    bool refreshOnReturn;
    CancellationTokenSource? activePoll;
    readonly GameCatalogViewModel games;
    readonly IServiceClient service;
    readonly DesktopViewModel model; readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(2) }; readonly CancellationTokenSource lifetime = new();
    readonly LocalPreferences preferences; readonly bool shutdownOnClose; readonly string? preferencesPath; readonly System.Windows.Forms.NotifyIcon tray; readonly System.Drawing.Icon trayImage; bool exiting, settingsLoaded, startupApplied;
    public MainWindow() : this(LocalPreferences.Load(), true, true) { }
    // The native test host uses the same BAML, event handlers and NotifyIcon,
    // without starting IPC timers or shutting down the host Application.
    internal MainWindow(LocalPreferences preferences, bool background, bool shutdownOnClose, string? preferencesPath = null, IServiceClient? serviceClient = null)
    {
        service = serviceClient ?? new WindowsServiceClient();
        model = new(service);games=new(service);
        this.preferences = preferences;
        this.shutdownOnClose = shutdownOnClose;
        this.preferencesPath = preferencesPath;
        InitializeComponent();
        Games.DataContext=games;
        if (serviceClient == null) InitializeGuiFailureLog();
        games.Failed+=(error,phase)=>model.RecordGuiFailure(error,phase);
        games.Diagnostic+=model.RecordGuiDiagnostic;
 LocalPorts.Text="443";LocalSplitPosition.Text="1";
        DataContext = model;
        model.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(model.UpdateAttempt)) FollowInstallation(); };
        model.PropertyChanged += (_, args) => {
            if (serviceClient == null && args.PropertyName == nameof(DesktopViewModel.Optimizing) && !model.Optimizing)
                BrowserNativePolicy.RequestRefresh(); // owner-user GP, also when SCM/IPC disappears
        };
        Launch.IsChecked = LocalPreferences.AutoStart;
        ApplyTechnical(preferences.ShowTechnical);
        Channel.ItemsSource = new[] { new Choice("stable", Text.Get("Stable")), new Choice("preview", Text.Get("Preview")) };
        Channel.SelectedValue = "stable";
        Fallback.ItemsSource = new[] { new Choice("DIRECT", Text.Get("Direct")) };
        Fallback.SelectedValue = "DIRECT";
        using var iconStream = System.Windows.Application.GetResourceStream(new Uri("pack://application:,,,/VELIQ;component/Assets/VELIQ.ico"))!.Stream;
        using var loadedIcon = new System.Drawing.Icon(iconStream);
        trayImage = (System.Drawing.Icon)loadedIcon.Clone();
        tray = new()
        {
            Icon = trayImage,
            Text = "VELIQ"
        };
        var menu = new System.Windows.Forms.ContextMenuStrip();
        menu.Items.Add(Text.Get("OpenApp"), null, (_, _) => Dispatcher.Invoke(ShowFromTray));
        var enable = menu.Items.Add(Text.Get("TrayEnable"), null, async (_, _) => await Execute(EnableOptimizationAsync));
        var disable = menu.Items.Add(Text.Get("TrayDisable"), null, async (_, _) => await Execute(() => model.OptimizeAsync(false, lifetime.Token)));
        menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
        var diagnostics = menu.Items.Add(Text.Get("TrayDiagnostics"), null, (_, _) => Dispatcher.Invoke(() => { ShowFromTray(); ShowPage("Diagnostics"); }));
        menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
        menu.Items.Add(Text.Get("Exit"), null, (_, _) => Dispatcher.Invoke(Exit));
        TrayMenuRenderer.Apply(menu);
        menu.Opening += (_, _) => { diagnostics.Enabled = !exiting; enable.Enabled = !exiting && model.Available && !model.Busy && !model.Optimizing; disable.Enabled = !exiting && model.Available && !model.Busy && model.Optimizing; };
        tray.ContextMenuStrip = menu;
        TrayRegistrationWindows.Attach(tray);
        tray.MouseClick += (_, args) => { if (args.Button == System.Windows.Forms.MouseButtons.Left) Dispatcher.Invoke(ShowFromTray); };
        model.PropertyChanged += (_, _) => UpdateTrayState();
        UpdateTrayState();
        WindowTheme.UseDarkCaption(this);
        AboutVersion.Text = System.Reflection.Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "";
        polling = new WindowPolling(timer.Start, timer.Stop, () => {
            if (refreshingWindow) refreshOnReturn = true;
            else _ = Refresh();
        });
        hiddenTray = new HiddenTray(service, false, reading => {
            if (!exiting && !model.Busy) RenderTray(reading.Icon, reading.Label);
        });
        void SyncPolling() {
            bool visible = IsLoaded && IsVisible && WindowState != WindowState.Minimized && !exiting;
            hiddenTray.SetHidden(background && !visible && !exiting);
            polling.SetVisible(background && visible);
            if (!visible) { activePoll?.Cancel(); toast.Stop(); model.ExpireProfileNotice(); }
        }
        model.PropertyChanged += (_, e) => {
            if (e.PropertyName != nameof(model.Notice)) return;
            toast.Stop();
            if (model.Notice == Text.Get("ProfileSaved")) {
                if (IsVisible && WindowState != WindowState.Minimized) toast.Start();
                else model.ExpireProfileNotice();
            }
        };
        toast.Tick += (_, _) => { toast.Stop(); model.ExpireProfileNotice(); };
        if (background) hiddenTray.SetHidden(true);
        Loaded += (_, _) => {
            ApplyStartupState();
            if (background && IsVisible) _ = Execute(() => model.RefreshUpdateAsync(lifetime.Token));
            SyncPolling();
        };
        IsVisibleChanged += (_, _) => SyncPolling();
        timer.Tick += async (_, _) => await Refresh();
        Disconnect.Requested += Exit;
        Closing += OnClosing;
        StateChanged += (_, _) => {
            if (WindowState == WindowState.Minimized && preferences.MinimizeToTray) Hide();
            SyncPolling();
        };
        Closed += (_, _) => { hiddenTray.SetHidden(false); timer.Stop(); toast.Stop(); lifetime.Cancel(); chromeRecovery.Dispose(); tray.Visible = false; tray.ContextMenuStrip?.Dispose(); tray.Dispose(); trayImage.Dispose(); stateIcon?.Dispose(); if (shutdownOnClose) System.Windows.Application.Current.Shutdown(); };
    }
    internal bool TrayVisible => tray.Visible;
    internal void Start(bool quiet, bool minimized = false)
    {
        startupApplied = true;
        if (quiet) WindowState = WindowState.Minimized;
        else { ShowFromTray(); if (minimized) WindowState = WindowState.Minimized; }
    }
    System.Drawing.Icon? stateIcon; string trayState = "";
    void UpdateTrayState()
    {
        if (!exiting) RenderTray(TrayIcons.State(model), model.OptimizationStatus);
    }
    void RenderTray(string state, string label)
    {
        tray.Text = TrayIcons.Tooltip(label);
        if (state == trayState) return;
        try
        {
            var next = TrayIcons.Load(state);
            tray.Icon = next;
            stateIcon?.Dispose();
            stateIcon = next;
            trayState = state;
        }
        catch (Exception error) when (error is IOException or ArgumentException or NullReferenceException) { tray.Icon = trayImage; }
    }
    internal System.Windows.Forms.NotifyIcon TrayIcon => tray;
    void ApplyStartupState()
    {
        if (startupApplied) return;
        startupApplied = true;
        if (preferences.StartMinimized)
            WindowState = WindowState.Minimized; // StateChanged hides only when tray mode is enabled.
    }
    internal void SaveLocalPreferences(bool startMinimized, bool minimizeToTray)
    {
        // Persist first: a failed save must not silently change runtime behavior.
        new LocalPreferences { StartMinimized = startMinimized, MinimizeToTray = minimizeToTray, ShowTechnical = preferences.ShowTechnical }.Save(preferencesPath);
        preferences.StartMinimized = startMinimized;
        preferences.MinimizeToTray = minimizeToTray;
        if (!minimizeToTray && !IsVisible)
        {
            // Disabling tray mode restores a taskbar window immediately.
            Show();
            WindowState = WindowState.Minimized;
        }
        else if (minimizeToTray && WindowState == WindowState.Minimized)
            Hide();
    }
    public void ShowFromTray()
    {
        Show();
        if (WindowState == WindowState.Minimized)
            WindowState = WindowState.Normal;
        Activate();
    }
    bool closingReady;
    internal async void ExitForSetup()
    {
        if (exitingForSetup || closingReady) return;
        exitingForSetup = true;
        await WaitForUpdateWindowAsync();
        if (closingReady) return;
        // Installer teardown is temporary. Do not change the user preference.
        exiting = closingReady = true;
        Close();
    }
    void UserDisconnect(object sender, RoutedEventArgs e) => Exit();
    void HideDisconnect(object sender, RoutedEventArgs e) => Hide();

    internal async void Exit()
    {
        if (exitingForSetup || closingReady || Disconnect.Pending) return;
        exiting = true;
        hiddenTray.SetHidden(false);
        polling.SetVisible(false);
        timer.Stop();
        activePoll?.Cancel();
        // Keep only the retry surface active. A late refresh, hidden tray
        // response or login prompt must not revive the old "working" state.
        SidebarRail.Visibility = PageContent.Visibility = Visibility.Collapsed;
        SubscriptionPanel.IsEnabled = ActivationPanel.IsEnabled = false;
        ExitPanel.Visibility = ExitProgress.Visibility = Visibility.Visible;
        if (!IsVisible || WindowState == WindowState.Minimized) ShowFromTray();
        Disconnect.Visibility = Visibility.Collapsed;
        ExitHeading.Text = Disconnect.CheckOnly ? "Проверяем состояние" : "Отключаем VELIQ";
        ExitDetail.Text = Disconnect.CheckOnly ? "Ждём ответ службы. Настройки не изменятся."
            : "Завершаем соединения и возвращаем настройки сети. Окно закроется автоматически.";
        RenderTray("connecting", ExitHeading.Text);
        var stopped = await Disconnect.TryStopAsync(service, model.DisableRoutingForExitAsync);
        if (closingReady || exitingForSetup) return;
        if (stopped)
        {
            closingReady = true;
            _ = Dispatcher.BeginInvoke(new Action(Close));
            return;
        }

        ExitHeading.Text = "Отключение не подтверждено";
        ExitDetail.Text = Disconnect.Explanation.Text;
        ExitProgress.Visibility = Disconnect.Explanation.Visibility = Visibility.Collapsed;
        Disconnect.Visibility = Visibility.Visible;
        RenderTray("error", ExitHeading.Text);
        ShowFromTray();
        Disconnect.ActionButton.Focus();
    }
    void OnClosing(object? sender, CancelEventArgs e)
    {
        if (closingReady) return;
        e.Cancel = true;
        Hide();
    }
    async Task Execute(Func<Task> action)
    {
        try
        {
            await action();
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        catch (Exception e) { model.ReportActionFailure(e); }
    }
    bool presetsLoaded,refreshingWindow;
    async Task Refresh()
    {
        if(exiting || refreshingWindow || !IsVisible || WindowState == WindowState.Minimized)return;refreshingWindow=true;
        using var request = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        activePoll = request;
        try{
        var wasOptimizing=model.Optimizing;
        await Execute(() => model.RefreshAsync(request.Token));
        if (request.IsCancellationRequested) return;
        await RefreshActivationAsync();
        if (request.IsCancellationRequested) return;
        await RefreshSubscriptionAsync();
        if (request.IsCancellationRequested) return;
        await Execute(()=>model.ObserveAuxiliaryAsync(RegisterStartupBrowsersAsync,"browser.startup",lifetime.Token));
        if (request.IsCancellationRequested) return;
        await Execute(()=>model.ObserveAuxiliaryAsync(()=>MonitorChromeTransportAsync(wasOptimizing),"browser.monitor",lifetime.Token));
        if (request.IsCancellationRequested) return;
        if(!presetsLoaded&&model.Available){try{AppPreset.ItemsSource=await model.GetPresetsAsync(lifetime.Token);AppPreset.SelectedIndex=0;presetsLoaded=true;}catch(ServiceException){}}
        if (!settingsLoaded && model.Snapshot is { } snapshot)
        {
            LoadSettings(snapshot);
            settingsLoaded = true;
        }
        }finally{
            activePoll=null;
            refreshingWindow=false;
            if (refreshOnReturn) {
                refreshOnReturn=false;
                if (polling.Awake) _=Refresh();
            }
        }
    }
    void LoadSettings(Snapshot snapshot)
    {
        Automatic.IsChecked = snapshot.Settings.Automatic;
        Channel.SelectedValue = snapshot.Settings.UpdateChannel;
        Fallback.ItemsSource = snapshot.Backend.Capabilities.Tcp ? new[] { new Choice("DIRECT", Text.Get("Direct")), new Choice("BLOCK", Text.Get("Block")) } : new[] { new Choice("DIRECT", Text.Get("Direct")) };
        Fallback.SelectedValue = snapshot.Settings.Failover == "BLOCK" && snapshot.Backend.Capabilities.Tcp ? "BLOCK" : "DIRECT";
    }
    void Navigate(object sender, RoutedEventArgs e) => ShowPage((string)((Button)sender).Tag);
    internal void ShowPage(string page)
    {
        foreach (var button in NavTop.Children.OfType<Button>().Concat(NavBottom.Children.OfType<Button>()))
            Nav.SetIsCurrent(button, (string)button.Tag == page);
        PageHeader.Visibility = page == "Home" ? Visibility.Collapsed : Visibility.Visible;
        PageTitle.Text = Text.Get(page switch { "Applications" => "NavServices", "About" => "NavAbout", _ => page });
        PageLead.Text = page switch { "Applications" => "", "Games" => Text.Get("GameCatalogHint"), "Diagnostics" => Text.Get("DiagnosticsLead"), _ => "" };
        PageLead.Visibility = PageLead.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        if(page=="Games") _=Execute(()=>games.RefreshAsync(lifetime.Token));
        foreach (string name in new[] { "Home", "Games", "Applications", "Diagnostics", "Settings", "About" })
            ((FrameworkElement)FindName(name)).Visibility = name == page ? Visibility.Visible : Visibility.Collapsed;
        if (page == "Settings")
        {
            _ = Execute(() => model.RefreshUpdateAsync(lifetime.Token));
            if (model.Snapshot is { } snapshot)
                LoadSettings(snapshot);
        }
    }
    void DiagTab(object sender, RoutedEventArgs e) => ShowDiagnosticsTab((string)((Button)sender).Tag);
    internal void ShowDiagnosticsTab(string tab)
    {
        foreach (var button in DiagTabs.Children.OfType<Button>())
            Nav.SetIsCurrent(button, (string)button.Tag == tab);
        foreach (string name in new[] { "DiagChecks", "Routes", "Statistics", "LocalStrategies" })
            ((FrameworkElement)FindName(name)).Visibility = name == tab ? Visibility.Visible : Visibility.Collapsed;
    }
    bool localLoaded;
    LocalStrategyConfig localConfig = new();
    readonly System.Collections.ObjectModel.ObservableCollection<LocalStrategyProfile> localRules = [];
    static string[] Parts(string s)=>s.Split(',',StringSplitOptions.RemoveEmptyEntries|StringSplitOptions.TrimEntries);
    async void LoadLocal(object sender,RoutedEventArgs e)=>await Execute(async()=>{
        localConfig=await model.GetLocalStrategiesAsync(lifetime.Token);localLoaded=true;LocalEnabled.IsChecked=localConfig.Enabled;
        localRules.Clear();foreach(var p in localConfig.User)localRules.Add(p);LocalGrid.ItemsSource=localRules;
        var m=await model.GetLocalMetricsAsync(lifetime.Token);LocalCounters.Text=string.Format(Text.Russian,Text.Get("LocalCounters"),m.PacketsInspected,m.PacketsModified,m.ExtraPacketsGenerated,m.FlowsDirectPlus,Text.Bytes(m.BytesDirectPlus));
    });
    async void SaveLocal(object sender,RoutedEventArgs e)=>await Execute(async()=>{
        if(!localLoaded){ShowMessage("LocalLoadFirst");return;}
        localConfig.Enabled=LocalEnabled.IsChecked==true;localConfig.User=localRules.ToArray();
        localConfig=await model.SaveLocalStrategiesAsync(localConfig,lifetime.Token);
        if(LocalAuto.IsChecked==true && AppGrid.SelectedItem is ApplicationRow row){if(IsChrome(row.Profile))await ActivateChromeSites(row);else await model.SetProfileAsync(row.Profile,"AUTO",null,lifetime.Token);}
        LocalCounters.Text=Text.Get("LocalSaved");
    });
    void SelectLocal(object sender,SelectionChangedEventArgs e){if(LocalGrid.SelectedItem is not LocalStrategyProfile p)return;LocalApp.Text=p.Application;LocalSplitPosition.Text=(p.SplitPosition==0?1:p.SplitPosition).ToString(System.Globalization.CultureInfo.InvariantCulture);LocalPorts.Text=string.Join(",",p.Ports ?? []);LocalDomains.Text=string.Join(",",p.Domains ?? []);LocalIPs.Text=string.Join(",",p.Ips ?? []);LocalExcludeDomains.Text=string.Join(",",p.ExcludeDomains ?? []);LocalExcludeIPs.Text=string.Join(",",p.ExcludeIps ?? []);foreach(ComboBoxItem item in LocalMechanism.Items)if((string)item.Tag==p.Strategy)LocalMechanism.SelectedItem=item;}
    void AddLocal(object sender,RoutedEventArgs e){
        if(!localLoaded){ShowMessage("LocalLoadFirst");return;}
        try{var old=LocalGrid.SelectedItem as LocalStrategyProfile;if(old?.Actions?.Length>0){ShowMessage("ChainAdvancedReadOnly");return;}var strategy=(string)((ComboBoxItem)LocalMechanism.SelectedItem).Tag;
        var p=new LocalStrategyProfile{Id=old?.Id??Guid.NewGuid().ToString("N"),Name=System.IO.Path.GetFileNameWithoutExtension(LocalApp.Text),Application=LocalApp.Text,Protocol=strategy.StartsWith("udp-")?"udp":"tcp",Ports=Parts(LocalPorts.Text).Select(ushort.Parse).ToArray(),Domains=Parts(LocalDomains.Text),Ips=Parts(LocalIPs.Text),ExcludeDomains=Parts(LocalExcludeDomains.Text),ExcludeIps=Parts(LocalExcludeIPs.Text),Strategy=strategy,SplitPosition=strategy=="tcp-split"?ushort.Parse(LocalSplitPosition.Text):((ushort)0),Cutoff=old?.Cutoff??2,Priority=old?.Priority??0,Enabled=true};
        if(old is not null)localRules.Remove(old);localRules.Add(p);LocalGrid.ItemsSource=localRules;LocalGrid.SelectedItem=p;
        }catch{ShowMessage("LocalSelect");}
    }
    void RemoveLocal(object sender,RoutedEventArgs e){if(LocalGrid.SelectedItem is LocalStrategyProfile p)localRules.Remove(p);}
    async void ApplyVariant(object sender,RoutedEventArgs e)
    {
        if(AppGrid.SelectedItem is not ApplicationRow app || LocalGrid.SelectedItem is not LocalStrategyProfile strategy || !app.Profile.Executables.Any(path=>ApplicationRow.Matches(strategy.Application,path))){ShowMessage("SelectApplication");return;}
        var copy=app.Profile.Copy();copy.LocalStrategyId=strategy.Id;
        await Execute(()=>model.SetProfileAsync(copy,"DIRECT_PLUS",null,lifetime.Token));
    }
    void TestLocalV2(object sender,RoutedEventArgs e)
    {
        if(AppGrid.SelectedItem is not ApplicationRow row || AppPreset.SelectedValue is not string preset){ShowMessage("SelectApplication");return;}
        string script=Path.Combine(AppContext.BaseDirectory,"tools","windows","strategy-tester-v2.ps1");
        if(!File.Exists(script)){var picker=new OpenFileDialog{Title=Text.Get("LocalTestV2"),Filter="PowerShell|strategy-tester-v2.ps1",CheckFileExists=true};if(picker.ShowDialog(this)!=true)return;script=picker.FileName;}
        var start=new System.Diagnostics.ProcessStartInfo("powershell.exe"){UseShellExecute=true,Verb="runas"};
        string url=string.IsNullOrWhiteSpace(LocalURL.Text)?(preset=="youtube"?"https://www.youtube.com/":"https://discord.com/app"):LocalURL.Text;
        foreach(var value in new[]{"-NoProfile","-NoExit","-File",script,"-AppPath",row.Profile.Executables[0],"-Preset",preset,"-URL",url})start.ArgumentList.Add(value);
        try{System.Diagnostics.Process.Start(start);}catch{ShowMessage("LocalSelect");}
    }
    void TestLocal(object sender,RoutedEventArgs e){
        var picker=new OpenFileDialog{Title=Text.Get("LocalTestScript"),Filter="PowerShell|strategy-tester.ps1",CheckFileExists=true};if(picker.ShowDialog(this)!=true)return;
        var p=new System.Diagnostics.ProcessStartInfo("powershell.exe"){UseShellExecute=true,Verb="runas"};
        foreach(var a in new[]{"-NoProfile","-NoExit","-File",picker.FileName,((string)((ComboBoxItem)LocalMechanism.SelectedItem).Tag).StartsWith("udp-")?"-UDPTarget":"-URL",LocalURL.Text,"-TokenFile",LocalToken.Text})p.ArgumentList.Add(a);
        if(!string.IsNullOrWhiteSpace(LocalCA.Text)){p.ArgumentList.Add("-EndpointCA");p.ArgumentList.Add(LocalCA.Text);}try{System.Diagnostics.Process.Start(p);}catch{ShowMessage("LocalSelect");}
    }
    async void Reconnect(object sender, RoutedEventArgs e) => await Refresh();
    async void ToggleOptimize(object sender, RoutedEventArgs e) => await Execute(() => model.Optimizing?model.OptimizeAsync(false,lifetime.Token):EnableOptimizationAsync());
    void AddApplication(object sender, RoutedEventArgs e) => new AddApplicationWindow(this, model, lifetime.Token).ShowDialog();
    async void ApplyPreset(object sender,RoutedEventArgs e)
    {
        if(AppGrid.SelectedItem is not ApplicationRow row || AppPreset.SelectedValue is not string preset){ShowMessage("SelectApplication");return;}
        await Execute(()=>model.ApplyPresetAsync(row.Profile,preset,AppQuic.IsChecked==true,lifetime.Token));
    }
    async void QuickPreset(object sender,RoutedEventArgs e)
    {
        if(AppGrid.SelectedItem is not ApplicationRow row){ShowMessage("SelectApplication");return;}
        await Execute(()=>model.ApplyPresetAsync(row.Profile,(string)((Button)sender).Tag,AppQuic.IsChecked==true,lifetime.Token));
    }
    void ApplicationSelected(object sender, SelectionChangedEventArgs e)
    {
        if (AppGrid.SelectedItem is ApplicationRow row)
        {
            Mode.SelectedValue = row.Profile.Mode;
            ProfileFallback.SelectedValue=row.Profile.Fallback ?? "";
            RelayChoice.SelectedValue = row.Profile.RelayId;
            SelectDefaultRelay();
        }
    }
    void ModeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (RelayChoice is not null) {
            RelayChoice.IsEnabled = (string?)Mode.SelectedValue == "MANUAL";
            SelectDefaultRelay();
        }
    }
    void SelectDefaultRelay()
    {
        if (RelayChoice.IsEnabled && RelayChoice.SelectedIndex < 0 && RelayChoice.HasItems)
            RelayChoice.SelectedIndex = 0;
    }
    bool autoRunning;
    async void UseAuto(object sender, RoutedEventArgs e)
    {
        if (AppGrid.SelectedItem is not ApplicationRow row) { ShowMessage("SelectApplication"); return; }
        if (autoRunning) return;
        autoRunning = true;
        try {
            await Execute(async () => {
                if (IsChrome(row.Profile) || BrowserCatalog.IsEdge(row.Profile)) {
                    await EnableOptimizationAsync();
                    if (!model.Optimizing) return;
                    if (await model.SetProfileAsync(row.Profile, "AUTO", null, lifetime.Token))
                        await model.EnableNativeBrowserAsync(row.Profile, lifetime.Token);
                    return;
                }
                await model.ApplyApplicationAutoAsync(row.Profile, lifetime.Token);
            });
        } finally { autoRunning = false; }
    }
    void StatisticsWheel(object sender, System.Windows.Input.MouseWheelEventArgs e)
    {
        if (e.Delta == 0) return;
        for (var element = e.OriginalSource as DependencyObject; element != null && element != Statistics;
             element = element is System.Windows.Media.Visual or System.Windows.Media.Media3D.Visual3D
                 ? System.Windows.Media.VisualTreeHelper.GetParent(element) : LogicalTreeHelper.GetParent(element))
        {
            if (element is not ScrollViewer inner) continue;
            if (e.Delta > 0 ? inner.VerticalOffset > 0 : inner.VerticalOffset < inner.ScrollableHeight)
                return;
            e.Handled = true;
            Statistics.RaiseEvent(new System.Windows.Input.MouseWheelEventArgs(e.MouseDevice, e.Timestamp, e.Delta)
            {
                RoutedEvent = System.Windows.Input.Mouse.MouseWheelEvent
            });
            return;
        }
    }
    void RouteGridWheel(object sender, System.Windows.Input.MouseWheelEventArgs e)
    {
        if (sender is DataGrid grid && ScrollRoutes(grid, System.Windows.Input.Keyboard.Modifiers, e.Delta))
            e.Handled = true;
    }
    internal static bool ScrollRoutes(DataGrid grid, System.Windows.Input.ModifierKeys modifiers, int delta)
    {
        if (!modifiers.HasFlag(System.Windows.Input.ModifierKeys.Shift) || delta == 0 ||
            grid.Template.FindName("DG_ScrollViewer", grid) is not ScrollViewer scroll || scroll.ScrollableWidth <= 0)
            return false;
        scroll.ScrollToHorizontalOffset(scroll.HorizontalOffset - delta);
        return true;
    }
    async void ApplyMode(object sender, RoutedEventArgs e)
    {
        if (AppGrid.SelectedItem is not ApplicationRow row)
        {
            ShowMessage("SelectApplication");
            return;
        }
        if(((string?)Mode.SelectedValue ?? "AUTO")=="AUTO"&&IsChrome(row.Profile)){await Execute(()=>ActivateChromeSites(row));return;}
        var copy=row.Profile.Copy();copy.Fallback=(string?)ProfileFallback.SelectedValue ?? "";
        await Execute(async () => { await model.SetProfileWithRelayWarningAsync(copy, (string?)Mode.SelectedValue ?? "DIRECT", (string?)RelayChoice.SelectedValue, () => ConfirmRelayChoiceAsync(copy), lifetime.Token); });
    }
    async void DeleteApplication(object sender, RoutedEventArgs e)
    {
        if (AppGrid.SelectedItem is not ApplicationRow row)
        {
            ShowMessage("SelectApplication");
            return;
        }
        if (!row.Profile.Custom)
        {
            ShowMessage("DefaultProfile");
            return;
        }
        if (PromptWindow.Show(this, "DeleteConfirm", true))
            await Execute(async()=>{if(IsChrome(row.Profile))ChromePolicy.Guard(row.Profile);await model.DeleteApplicationAsync(row.Profile,lifetime.Token);});
    }
    async void RunDiagnostics(object sender, RoutedEventArgs e) => await Execute(() => model.DiagnoseAsync(lifetime.Token));
    // Technical columns, tabs and expanders are for support only; the choice is remembered per user.
    void ApplyTechnical(bool on)
    {
        model.ShowTechnical = on;
        foreach (var column in AppGrid.Columns.Skip(1).Take(3)) column.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
    }
    void ToggleTechnical(object sender, RoutedEventArgs e)
    {
        var on = ShowTechnical.IsChecked == true;
        try { new LocalPreferences { StartMinimized = preferences.StartMinimized, MinimizeToTray = preferences.MinimizeToTray, ShowTechnical = on }.Save(preferencesPath); }
        catch (Exception error) { model.ReportActionFailure(error); ShowTechnical.IsChecked = preferences.ShowTechnical; return; }
        preferences.ShowTechnical = on; ApplyTechnical(on);
    }
    async void SaveSupportReport(object sender, RoutedEventArgs e)
    {
        try
        {
            if (model.CanControl) await model.DiagnoseAsync(lifetime.Token);
            var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VELIQ", "Diagnostics");
            Directory.CreateDirectory(folder);
            var file = Path.Combine(folder, $"veliq-report-{DateTime.Now:yyyyMMdd-HHmmss}.txt");
            await File.WriteAllTextAsync(file, model.SupportReport(AboutVersion.Text), lifetime.Token);
            model.SetNotice("Отчёт сохранён. Отправьте этот файл в поддержку.");
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("explorer.exe", $"/select,\"{file}\""));
        }
        catch (Exception error) { model.ReportActionFailure(error); }
    }
    async void ChangeAutoInstall(object sender, RoutedEventArgs e)
    {
        bool requested = AutoInstallUpdates.IsChecked == true;
        // A click is a request. Only display the service-confirmed value.
        AutoInstallUpdates.SetCurrentValue(System.Windows.Controls.Primitives.ToggleButton.IsCheckedProperty, model.AutoInstallEnabled);
        try
        {
            if (!await model.ChangeAutoInstallAsync(requested, UpdatePermission.RequestAsync, lifetime.Token)
                && !lifetime.IsCancellationRequested)
                ShowMessage("AutoInstallFailed");
        }
        catch (Win32Exception error) when (error.NativeErrorCode == 1223) { }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        catch { if (!lifetime.IsCancellationRequested) ShowMessage("AutoInstallFailed"); }
    }

    async void SaveSettings(object sender, RoutedEventArgs e)
    {
        try
        {
            if (model.Available && !await model.SaveServiceSettingsAsync(new()
            {
                Automatic = Automatic.IsChecked == true,
                Failover = (string?)Fallback.SelectedValue ?? "DIRECT",
                UpdateChannel = (string?)Channel.SelectedValue ?? "stable"
            }, lifetime.Token))
                return;
            LocalPreferences.SetAutoStart(Launch.IsChecked == true);
            SaveLocalPreferences(preferences.StartMinimized, preferences.MinimizeToTray);
            ShowMessage(model.Available ? "SettingsSaved" : "LocalSettingsSaved");
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        catch { ShowMessage("SettingsFailed"); }
    }
    void ShowMessage(string key) => PromptWindow.Show(this, key, false);
}
