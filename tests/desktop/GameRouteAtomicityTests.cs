using System.Text.Json;
using Veliq.Desktop;
using Xunit;
namespace Veliq.Tests;

public sealed class GameRouteAtomicityTests
{
    sealed class Service : IServiceClient
    {
        public Profile Profile = new() { Id="fixture", Mode="AUTO", Executables=[@"C:\Games\cs2.exe"] };
        public GameUdpStatus Udp = new() { Profiles=[new() { ProfileId="fixture", Engine=new() { Enabled=true, LocalOnly=true } }] };
        public Exception? ProfileError, UdpError;
        public bool CommitBeforeError, Normalize;
        public bool FailReads;
        public TaskCompletionSource? Pause;
        public List<string> Calls=[];
        public async Task<T> Call<T>(string method, object? payload=null, CancellationToken cancellationToken=default)
        {
            Calls.Add(method);
            if(method=="profiles"&&FailReads)throw new ServiceException(ServiceFailure.Unavailable);
            if(method=="profile.set") {
                if(Pause is not null) await Pause.Task;
                if(ProfileError is null || CommitBeforeError) {
                    Profile=((Profile)payload!).Copy();
                    if(Normalize)Profile.Mode="DIRECT";
                }
                if(ProfileError is not null)throw ProfileError;
            }
            if(method=="gameudp.set") {
                if(UdpError is not null)throw UdpError;
                Udp.Profiles[0].Engine.Enabled=JsonSerializer.SerializeToElement(payload).GetProperty("enabled").GetBoolean();
            }
            object result=method switch {
                "profiles" or "profile.set"=>new[]{Profile.Copy()},
                "gameudp.status" or "gameudp.set"=>Udp,
                "status"=>new Snapshot { Routes=[new(){Id="fixture-relay",Status="healthy"}] },
                _=>throw new InvalidOperationException(method)
            };
            return (T)result;
        }
    }
    static async Task<(Service service,GameCatalogViewModel vm,GameCard game)> Setup()
    {
        var s=new Service();var vm=new GameCatalogViewModel(s);await vm.RefreshAsync();
        return(s,vm,vm.Games.Single(g=>g.Id=="cs2"));
    }
    static void Choose(GameCatalogViewModel vm,GameCard game,string mode,string? relay=null)
    {vm.Select(game);vm.ChooseRoute(new(mode,mode,relay,"",""));}

    [Fact] public async Task ClosingDraftPreservesConfirmedCard()
    {
        var(s,vm,g)=await Setup();Choose(vm,g,"MANUAL","fixture-relay");
        Assert.Equal("DIRECT_PLUS",g.Mode);Assert.Equal("AUTO",g.Profile!.Mode);
        vm.Close();Assert.Equal("DIRECT_PLUS",g.Mode);Assert.Null(vm.DraftMode);
        Assert.DoesNotContain("profile.set",s.Calls);
    }
    [Fact] public async Task BusyBlocksCloseSwitchAndChoiceAndUsesReturnedProfile()
    {
        var(s,vm,g)=await Setup();s.Pause=new();s.Normalize=true;Choose(vm,g,"AUTO");
        var apply=vm.ApplyAsync(g);Assert.True(vm.Busy);
        vm.Close();vm.Select(vm.Games.First(x=>x!=g));vm.ChooseRoute(new("DIRECT","DIRECT",null,"",""));
        Assert.Same(g,vm.Selected);Assert.Equal("AUTO",vm.DraftMode);Assert.Equal("DIRECT_PLUS",g.Mode);
        s.Pause.SetResult();await apply;
        Assert.Equal("DIRECT",g.Mode);Assert.Equal("DIRECT",g.Profile!.Mode);Assert.False(vm.HasSelection);
        Assert.Contains("ещё не проверено",vm.Notice);
    }
    [Fact] public async Task EarlyRejectIsLoggedWithoutWriteAndSurvivesRefresh()
    {
        var(s,vm,_)=await Setup();var logs=new List<GuiFailure>();vm.Diagnostic+=logs.Add;
        var g=vm.Games.Single(x=>x.Id=="valorant");Choose(vm,g,"DIRECT_PLUS");await vm.ApplyAsync(g);
        var notice=vm.Notice;await vm.RefreshAsync();Assert.Equal(notice,vm.Notice);
        s.FailReads=true;await vm.RefreshAsync();Assert.Equal(notice,vm.Notice);
        Assert.DoesNotContain("profile.set",s.Calls);Assert.DoesNotContain("gameudp.set",s.Calls);
        Assert.Equal("LOCAL_GAME_UNVERIFIED",Assert.Single(logs).Code);Assert.Equal(32,logs[0].CorrelationId.Length);
    }
    [Fact] public async Task ServiceReasonAndRequestIdReachUiAndDiagnostics()
    {
        var(s,vm,g)=await Setup();s.ProfileError=new ServiceException(ServiceFailure.Rejected,"private detail","request_failed","CLUB_ADMIN_MANAGED","fixture-request");
        var logs=new List<GuiFailure>();vm.Diagnostic+=logs.Add;Choose(vm,g,"DIRECT");await vm.ApplyAsync(g);
        Assert.Contains("администратор",vm.Notice);Assert.DoesNotContain("private detail",vm.Notice);
        Assert.Equal("fixture-request",logs.Last().RequestId);Assert.Equal("CLUB_ADMIN_MANAGED",logs.Last().Code);
        Assert.Single(logs.Select(l=>l.CorrelationId).Distinct());Assert.Equal("DIRECT_PLUS",g.Mode);
    }
    [Fact] public async Task TimeoutAfterCommitReadsBackWithoutRepeatingWrite()
    {
        var(s,vm,g)=await Setup();s.CommitBeforeError=true;s.ProfileError=new ServiceException(ServiceFailure.TimedOut,reasonCode:"IPC_TIMEOUT");
        Choose(vm,g,"MANUAL","fixture-relay");await vm.ApplyAsync(g);
        Assert.Contains("Результат не подтверждён",vm.Notice);Assert.Equal("MANUAL",g.Mode);Assert.Equal("fixture-relay",g.RelayId);
        Assert.Equal(1,s.Calls.Count(x=>x=="profile.set"));Assert.DoesNotContain("gameudp.set",s.Calls);
        Assert.Equal(new[]{"profiles","gameudp.status"},s.Calls.TakeLast(2));
    }
    [Fact] public async Task SecondRequestFailureReportsPartialAndRetainsActualLocalMode()
    {
        var(s,vm,g)=await Setup();s.UdpError=new ServiceException(ServiceFailure.Rejected,reasonCode:"NATIVE_CAPTURE_NOT_READY");
        Choose(vm,g,"DIRECT");await vm.ApplyAsync(g);
        Assert.Contains("Профиль сохранён; отключить локальный режим не удалось",vm.Notice);
        Assert.Equal("DIRECT",g.Profile!.Mode);Assert.Equal("DIRECT_PLUS",g.Mode);
        vm.Close();Assert.Equal("DIRECT_PLUS",g.Mode);Assert.Equal(1,s.Calls.Count(x=>x=="profile.set"));
        Assert.Equal(1,s.Calls.Count(x=>x=="gameudp.set"));
    }
}
