using System.Text.Json;
using Veliq.Desktop;
using Xunit;
namespace Veliq.Tests;

public class BenefitTests
{
    [Fact]
    public void CardReadsWireFieldsAndOldStatus()
    {
        var model = new DesktopViewModel(new FakeService());
        var s = JsonSerializer.Deserialize<Snapshot>("""{"optimizing":true,"recovered_packets":7,"voice_packets_recovered":3,"local_qos":{"qos_active":true},"failover_count":2,"udp_sessions_resumed":1,"anticheat_safe_mode":{"active":true,"trigger_process":"cod.exe"}}""", WireJson.Options)!;
        model.Apply(s);
        foreach (var fact in new[]{"Спасённые пакеты: 10","Приоритет игре активен","Подхваты связи: 2","Возобновлено сессий: 1","(cod.exe)"})
            Assert.Contains(fact, model.BenefitSummary);
        model.Apply(new Snapshot { Optimizing=true, RecoveredPackets=0 });
        Assert.Equal("Защита активна · Всё стабильно", model.BenefitSummary);
        model.Apply(new Snapshot { Optimizing=true });
        Assert.Equal(Text.Get("NoData"), model.BenefitSummary);
    }

    [Fact]
    public void EachWakeRefreshesOnce()
    {
        int start=0, stop=0, refresh=0;
        var polling = new WindowPolling(()=>start++, ()=>stop++, ()=>refresh++);
        foreach(var visible in new[]{false,true,true,false,false,true}) polling.SetVisible(visible);
        Assert.Equal((2,1,2),(start,stop,refresh));
    }

    [Fact]
    public void FiltersSystemProcessesAndExpiresOnlySavedMessage()
    {
        var service = new FakeService();
        var model = new DesktopViewModel(service);
        service.State.ActiveApps=["host","game"];
        service.State.ActiveAppExecutables["host"]="svchost.exe";
        model.Apply(service.State);
        Assert.Equal("Игра", model.ActiveApps);
        model.SetNotice(Text.Get("ProfileSaved"));
        model.ExpireProfileNotice();
        Assert.Empty(model.Notice);
        model.SetNotice("Другая операция");
        model.ExpireProfileNotice();
        Assert.Equal("Другая операция",model.Notice);
    }
}
