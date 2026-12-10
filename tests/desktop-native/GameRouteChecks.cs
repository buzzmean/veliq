using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Veliq.Desktop;

internal static partial class Program
{
    sealed class RouteFixture : IServiceClient
    {
        public Profile Profile=new(){Id="fixture",Mode="AUTO",Executables=[@"C:\Games\cs2.exe"]};
        public bool Local=true;
        public string Scenario="";
        public TaskCompletionSource? Pause;
        public List<string> Calls=[];
        public async Task<T> Call<T>(string method,object? payload=null,CancellationToken cancellationToken=default)
        {
            Calls.Add(method);
            if(method=="profile.set") {
                if(Pause is not null)await Pause.Task;
                if(Scenario=="reject")throw new ServiceException(ServiceFailure.Rejected,reasonCode:"CLUB_ADMIN_MANAGED");
                if(Scenario=="savefail")throw new ServiceException(ServiceFailure.Rejected,reasonCode:"PROFILE_SAVE_FAILED");
                Profile=((Profile)payload!).Copy();
                if(Scenario=="normalize")Profile.Mode="DIRECT";
                if(Scenario=="timeout")throw new ServiceException(ServiceFailure.TimedOut,reasonCode:"IPC_TIMEOUT");
            }
            if(method=="gameudp.set") {
                if(Scenario=="partial")throw new ServiceException(ServiceFailure.Rejected,reasonCode:"NATIVE_CAPTURE_NOT_READY");
                Local=false;
            }
            object result=method switch {
                "profiles" or "profile.set"=>new[]{Profile.Copy()},
                "gameudp.status" or "gameudp.set"=>new GameUdpStatus{Profiles=[new(){ProfileId="fixture",Engine=new(){Enabled=Local,LocalOnly=Local}}]},
                "status"=>new Snapshot(),_=>throw new InvalidOperationException(method)
            };
            return (T)result;
        }
    }
    static IEnumerable<T> RouteChildren<T>(DependencyObject root) where T:DependencyObject
    {
        for(int i=0;i<VisualTreeHelper.GetChildrenCount(root);i++) {
            var child=VisualTreeHelper.GetChild(root,i);if(child is T t)yield return t;
            foreach(var nested in RouteChildren<T>(child))yield return nested;
        }
    }
    static void GameRouteChecks()
    {
        foreach(var scenario in new[]{"normalize","reject","savefail","timeout","partial","early"}) {
            var service=new RouteFixture{Scenario=scenario};
            var vm=new GameCatalogViewModel(service);vm.RefreshAsync().GetAwaiter().GetResult();
            var logs=new List<GuiFailure>();vm.Diagnostic+=logs.Add;
            var view=new GamesView{DataContext=vm};
            var window=new System.Windows.Window{Content=view,Width=1000,Height=760,ShowActivated=false,ShowInTaskbar=false};
            window.Show();Pump();
            try {
                var game=vm.Games.Single(g=>g.Id==(scenario=="early"?"valorant":"cs2"));
                var tile=RouteChildren<System.Windows.Controls.Button>(view).Single(b=>ReferenceEquals(b.DataContext,game));
                tile.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Button.ClickEvent));Pump();
                var mode=scenario=="early"?"DIRECT_PLUS":"AUTO";
                var option=RouteChildren<System.Windows.Controls.Button>(view).Single(b=>b.DataContext is RouteOption o&&o.Mode==mode);
                option.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Button.ClickEvent));Pump();
                var before=game.Mode;
                Require(before==(scenario=="early"?"DIRECT":"DIRECT_PLUS"),"draft mutated card");
                var panel=(FrameworkElement)view.FindName("RoutePanel");
                var apply=RouteChildren<System.Windows.Controls.Button>(panel).First(b=>b.DataContext is GameCatalogViewModel);
                if(scenario=="normalize")service.Pause=new();
                apply.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Button.ClickEvent));Pump();
                if(service.Pause is not null) {
                    Require(vm.Busy&&!apply.IsEnabled,"Apply remains enabled during write");
                    view.RaiseEvent(new System.Windows.Input.KeyEventArgs(Keyboard.PrimaryDevice,PresentationSource.FromVisual(view)!,0,System.Windows.Input.Key.Escape){RoutedEvent=Keyboard.KeyDownEvent});
                    vm.Close();
                    RouteChildren<System.Windows.Controls.Button>(view).First(b=>b.DataContext is GameCard other&&other!=game).RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Button.ClickEvent));
                    Require(vm.Selected==game&&vm.DraftMode=="AUTO","Busy allowed close/switch");
                    service.Pause.SetResult();
                }
                var deadline=DateTime.UtcNow.AddSeconds(5);while(vm.Busy&&DateTime.UtcNow<deadline)Pump();
                Require(!vm.Busy,"Apply did not finish");Pump();
                if(scenario=="normalize") {
                    Require(game.Mode=="DIRECT"&&!vm.HasSelection,"card ignored service response");
                    Require(vm.Notice.Contains("ещё не проверено"),"saved status promises traffic");
                }else {
                    var notice=(TextBlock)view.FindName("ApplyNotice");
                    Require(notice.IsVisible&&notice.Text==vm.Notice&&notice.Text.Length>0,"failure not visible next to Apply");
                    var expected=scenario switch{"reject"=>"CLUB_ADMIN_MANAGED","savefail"=>"PROFILE_SAVE_FAILED","timeout"=>"Результат не подтверждён","partial"=>"Профиль сохранён; отключить локальный режим не удалось",_=>"не проверен"};
                    Require(notice.Text.Contains(expected),"wrong failure status: "+scenario);
                    var sticky=notice.Text;vm.RefreshAsync().GetAwaiter().GetResult();Pump();Require(notice.Text==sticky,"refresh erased error");
                    vm.Close();Require(game.Mode==before,"close rolled back confirmed state");
                }
                Require(service.Calls.Count(m=>m=="profile.set")== (scenario=="early"?0:1),"write repeated");
                Require(logs.Count>0&&logs.All(l=>l.CorrelationId.Length==32),"missing correlation");
                Pass("native route "+scenario);
            }finally{window.Close();Pump();}
        }
    }
}
