using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using System.Text.Json;
namespace Veliq.Desktop;
// Anyone can request normal disconnection. Emergency stop is independently
// password-authorized by the service; password setup requires the elevated owner.
// Actual authorization is enforced by the service, independently of this window.
public sealed class ClubWindow : Window
{
    readonly System.Windows.Forms.NotifyIcon tray=new();
    readonly DispatcherTimer timer=new(){Interval=TimeSpan.FromSeconds(5)};
    readonly TextBlock title=new(){Text="Подготовка",FontSize=52,FontWeight=FontWeights.ExtraBold,TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,0,0,12)};
    readonly TextBlock status=new(){Text="Подготавливаем VELIQ…",FontSize=16,TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,0,0,22)};
    readonly TextBlock games=new(){TextWrapping=TextWrapping.Wrap,HorizontalAlignment=HorizontalAlignment.Right,TextAlignment=TextAlignment.Right};
    readonly TextBlock clubName=new(){Text="Клубный режим",TextWrapping=TextWrapping.Wrap,HorizontalAlignment=HorizontalAlignment.Right,TextAlignment=TextAlignment.Right};
    readonly StackPanel connectionDetails = new();
    readonly Rectangle signal=new(){Visibility=Visibility.Collapsed};
    readonly Border badge=new(){Width=200,Height=200,CornerRadius=new CornerRadius(72),BorderThickness=new Thickness(2),ClipToBounds=true};
    readonly DisconnectPanel disconnect = new() { MinWidth = 210, MaxWidth = 318 };
    readonly bool shutdownOnClose;
    internal DisconnectPanel Disconnect => disconnect;
    internal System.Windows.Forms.NotifyIcon TrayIcon => tray;
    readonly HiddenTray hiddenTray;
    readonly IServiceClient service;bool polling,exiting,refreshOnReturn,disconnecting;string trayState="";System.Drawing.Icon? trayIcon;
    public ClubWindow() : this(new WindowsServiceClient(), true) { }
    internal ClubWindow(IServiceClient service, bool shutdownOnClose)
    {
        this.service = service;
        this.shutdownOnClose = shutdownOnClose;
        disconnect.Requested += DisconnectAndExit;
        Title="VELIQ";Width=760;Height=460;MinWidth=640;MinHeight=400;WindowStartupLocation=WindowStartupLocation.CenterScreen;
        Background=Res("Bg");Foreground=Res("Text");FontFamily=(FontFamily)FindResource("VeliqFont");FontSize=14;
        WindowTheme.UseDarkCaption(this);
        var icon=System.Windows.Application.GetResourceStream(new Uri("pack://application:,,,/VELIQ;component/Assets/VELIQ.ico"));
        if(icon is not null)Icon=System.Windows.Media.Imaging.BitmapFrame.Create(icon.Stream);
        Content=Layout();
        SetTray("connecting");
        tray.Text="VELIQ · клуб";
        var menu=new System.Windows.Forms.ContextMenuStrip();menu.Items.Add("Состояние VELIQ",null,(_,_)=>Dispatcher.Invoke(ShowFromTray));menu.Items.Add("Аварийно отключить VELIQ…",null,(_,_)=>Dispatcher.Invoke(EmergencyExit));
        menu.Items.Add("Настроить пароль отключения…",null,(_,_)=>Dispatcher.Invoke(()=>{try{EmergencyPasswordStore.OpenSetup();}catch(System.ComponentModel.Win32Exception){}}));
        menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
        menu.Items.Add(Text.Get("Exit"),null,(_,_)=>Dispatcher.Invoke(DisconnectAndExit));
        TrayMenuRenderer.Apply(menu);tray.ContextMenuStrip=menu;
        TrayRegistrationWindows.Attach(tray);
        tray.MouseClick+=(_,args)=>{if(args.Button==System.Windows.Forms.MouseButtons.Left)Dispatcher.Invoke(ShowFromTray);};
        Closing+=(_,e)=>{if(!exiting){e.Cancel=true;Hide();}};
        var wake = new WindowPolling(timer.Start, timer.Stop, () => { if (polling) refreshOnReturn=true; else _=Poll(); });
        hiddenTray = new HiddenTray(service, true, reading => { if (!exiting && !disconnecting) SetTray(reading.Icon); });
        Closed += (_, _) => hiddenTray.SetHidden(false);
        void SyncPolling()
        {
            bool visible = IsVisible && WindowState != WindowState.Minimized;
            hiddenTray.SetHidden(!exiting && !disconnecting && !visible);
            wake.SetVisible(!exiting && !disconnecting && visible);
        }
        SyncPolling();
        IsVisibleChanged += (_,_) => SyncPolling();
        StateChanged += (_,_) => SyncPolling();
        timer.Tick+=async(_,_)=>await Poll();
    }
    Brush Res(string key)=>(Brush)FindResource(key);
    UIElement Layout()
    {
        title.Foreground=Res("Text");status.Foreground=Res("TextMuted");games.Foreground=Res("TextMuted");
        var list=connectionDetails;
        clubName.Foreground=Res("TextMuted");list.Children.Add(Row("Клуб",clubName));
        list.Children.Add(Row("Игры",games));
        list.Children.Add(Row("Если что-то не открывается",new TextBlock{Text="позовите администратора",Foreground=Res("TextMuted")}));
        var state=new StackPanel{VerticalAlignment=VerticalAlignment.Center};
        state.Children.Add(title);state.Children.Add(status);
        state.Children.Add(new Border{BorderBrush=Res("Line"),BorderThickness=new Thickness(0,1,0,0),Child=list});
        // Static Q outline: radius 36%, slit at 66%, signal bar when routing is ready.
        var shape=new Grid();
        shape.RowDefinitions.Add(new RowDefinition{Height=new GridLength(66,GridUnitType.Star)});
        shape.RowDefinitions.Add(new RowDefinition{Height=new GridLength(6,GridUnitType.Star)});
        shape.RowDefinitions.Add(new RowDefinition{Height=new GridLength(28,GridUnitType.Star)});
        var slit=new Rectangle{Fill=Res("Bg")};Grid.SetRow(slit,1);shape.Children.Add(slit);
        signal.Fill=Res("Accent");Grid.SetRow(signal,1);shape.Children.Add(signal);
        badge.Child=shape;badge.Background=Res("BgRaised");badge.BorderBrush=Res("LineStrong");
        var main=new Grid{Margin=new Thickness(40,32,40,0)};
        main.ColumnDefinitions.Add(new ColumnDefinition{Width=new GridLength(1,GridUnitType.Star)});
        main.ColumnDefinitions.Add(new ColumnDefinition{Width=GridLength.Auto});
        main.Children.Add(state);
        var right=new Grid{Margin=new Thickness(40,0,0,0),VerticalAlignment=VerticalAlignment.Center};right.Children.Add(badge);
        Grid.SetColumn(right,1);main.Children.Add(right);
        var bar = new DockPanel();
        DockPanel.SetDock(disconnect, Dock.Right);
        bar.Children.Add(disconnect);
        bar.Children.Add(new TextBlock{Text="После отключения VELIQ можно включить вручную.", TextWrapping=TextWrapping.Wrap,
            Margin=new Thickness(0,0,20,0),VerticalAlignment=VerticalAlignment.Center,FontSize=12,Foreground=Res("TextMuted")});
        var foot=new Border{BorderBrush=Res("Line"),BorderThickness=new Thickness(0,1,0,0),Margin=new Thickness(40,0,40,20),Padding=new Thickness(0,14,0,0),
            Child=bar};
        var root=new DockPanel();DockPanel.SetDock(foot,Dock.Bottom);root.Children.Add(foot);root.Children.Add(main);
        return root;
    }
    UIElement Row(string label,TextBlock value)
    {
        var row=new DockPanel{Margin=new Thickness(0,10,0,10)};
        var name=new TextBlock{Text=label,Margin=new Thickness(0,0,24,0)};DockPanel.SetDock(name,Dock.Left);
        row.Children.Add(name);row.Children.Add(value);
        return new Border{BorderBrush=Res("Line"),BorderThickness=new Thickness(0,0,0,1),Child=row};
    }
    void ShowState(string heading,string text,string state)
    {
        title.Text=heading;status.Text=text;
        signal.Visibility=state=="on"?Visibility.Visible:Visibility.Collapsed;
        badge.BorderBrush=Res(state=="on"?"Text":state=="error"?"Danger":"LineStrong");
        badge.Background=Res(state=="on"?"Bg":"BgRaised");
        SetTray(state);
    }
    void SetTray(string state)
    {
        if(state==trayState)return;
        try{var next=TrayIcons.Load(state);tray.Icon=next;trayIcon?.Dispose();trayIcon=next;trayState=state;}
        catch(Exception error) when (error is IOException or ArgumentException or NullReferenceException){}
    }
    async Task Poll()
    {
        if(polling || exiting || disconnecting)return;polling=true;
        try {var s=await service.Call<JsonElement>("club.status");if (exiting || disconnecting || !IsVisible || WindowState==WindowState.Minimized) return;
            var state=s.GetProperty("state").GetString();
            if(state=="BASELINE_PASS_RUNTIME_UNVERIFIED")ShowState("Работает","Маршрутизация новых соединений включена.","on");
            else if(state=="ACTIVATION_ERROR")ShowState("Нужен администратор","VELIQ требует внимания администратора.","error");
            else ShowState("Подготовка","Готовим подключение…","connecting");
            try{games.Text=ClubPresentation.GameLine(await service.Call<GameUdpStatus>("gameudp.status"));}
            catch{games.Text="PUBG: диагностика пока недоступна";}
            if (exiting || disconnecting || !IsVisible || WindowState==WindowState.Minimized) return;
            try{var account=await service.Call<AccountConnectionView>("account.status");clubName.Text=account.Kind=="club"&&account.Name.Length>0?account.Name:"Клубный режим";}catch{}
        }
        catch {if(!exiting && !disconnecting) ShowState("Подготовка","Ожидаем готовность службы VELIQ…","connecting");}
        finally {polling=false; if(refreshOnReturn){refreshOnReturn=false; if(!exiting && IsVisible && WindowState!=WindowState.Minimized) _=Poll();}}
    }
    internal async void DisconnectAndExit()
    {
        if (exiting || disconnect.Pending) return;
        disconnecting = true;
        hiddenTray.SetHidden(false);
        timer.Stop();
        if (!IsVisible || WindowState == WindowState.Minimized) ShowFromTray();
        connectionDetails.Visibility = badge.Visibility = Visibility.Collapsed;
        title.FontSize = 30;
        ShowState(disconnect.CheckOnly ? "Проверяем состояние" : "Завершаем работу", "Ждём подтверждения службы.", "connecting");
        tray.Text = TrayIcons.Tooltip(disconnect.CheckOnly ? "Проверяем состояние" : "Отключаем VELIQ");
        var stopped = await disconnect.TryStopAsync(service, ct => GuiRoutingLifetime.DisableAsync(service, ct));
        if (exiting) return;
        if (stopped) { Exit(); return; }
        ShowState("Отключение не подтверждено", disconnect.CheckOnly
            ? "Проверьте состояние службы. Повторной команды не будет."
            : "Проверьте причину перед повторной попыткой.", "error");
        tray.Text = TrayIcons.Tooltip("Отключение не подтверждено");
        ShowFromTray();
    }
    void EmergencyExit()
    {
        if(exiting || disconnect.Pending) return;
        timer.Stop();
        var dialog=new EmergencyPasswordWindow(false,service);
        if(IsVisible)dialog.Owner=this;
        dialog.ShowDialog();
        if(dialog.Succeeded){BrowserNativePolicy.RequestRefresh();Exit();}else if(!disconnecting && IsVisible && WindowState != WindowState.Minimized) timer.Start();
    }
    public void ShowFromTray(){Show();WindowState=WindowState.Normal;Activate();}
    // Only close the GUI here. Setup and the two stop commands own their respective service transitions.
    public void Exit() => CloseClient(shutdownOnClose);
    internal bool DismissForDisabledStartup()
    {
        if (exiting || disconnect.Pending || !IsEnabled) return false;
        CloseClient(false);
        return true;
    }
    void CloseClient(bool shutdown)
    {
        if(exiting) return;
        exiting=true;
        timer.Stop();
        tray.Visible=false;
        tray.ContextMenuStrip?.Dispose();
        tray.Dispose();
        trayIcon?.Dispose();
        Close();
        if(shutdown) System.Windows.Application.Current.Shutdown();
    }
    public static bool IsClubInstallation()
    {
        try{return ClubPresentation.Enabled(File.ReadAllText(System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"VELIQ","club-mode.json")));}
        catch(IOException){return false;}catch(UnauthorizedAccessException){return false;}
    }
}
