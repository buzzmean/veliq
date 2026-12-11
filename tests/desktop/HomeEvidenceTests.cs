using System.Text.Json;
using Veliq.Desktop;
using Xunit;

namespace Veliq.Tests;

public class HomeEvidenceTests
{
    static DesktopViewModel Home(string json)
    {
        var model = new DesktopViewModel(new FakeService());
        model.Apply(JsonSerializer.Deserialize<Snapshot>(json, WireJson.Options)!);
        return model;
    }

    [Fact]
    public void NoRecoveriesDoNotProveNoLoss()
    {
        var m = Home("""{"optimizing":true,"voice_packets_recovered":0,"local_qos":{"qos_active":true}}""");
        Assert.Equal("Приоритет игре активен", m.BenefitSummary);
    }

    [Fact]
    public void CompatibilityPauseIsVisible()
    {
        var m = Home("""{"optimizing":true,"anticheat_safe_mode":{"active":true,"capture_suspended":true,"driver_unloaded":true,"trigger_process":"cod.exe"}}""");
        Assert.Contains("Захват трафика приостановлен", m.BenefitSummary);
        Assert.Contains("cod.exe", m.BenefitSummary);
    }

    [Fact]
    public void RestoreFailureSurvivesInactiveFlagAndClearsAfterRecovery()
    {
        var m = Home("""{"optimizing":false,"anticheat_safe_mode":{"active":false,"error":"CAPTURE_RESTORE_FAILED"}}""");
        Assert.Equal("Не удалось возобновить захват трафика", m.BenefitSummary);
        m.Apply(new Snapshot { Optimizing=true, RecoveredPackets=0 });
        Assert.Equal(Text.Get("NoData"), m.BenefitSummary);
    }

    [Fact]
    public void PendingStopIsNotConfirmed()
    {
        var m = Home("""{"optimizing":true,"anticheat_safe_mode":{"active":true,"capture_suspended":true}}""");
        Assert.Contains("пока не подтверждена", m.BenefitSummary);
    }

    [Theory]
    [InlineData(10, 20)]
    [InlineData(20, 10)]
    public void RelayMeasurementDoesNotPredictGameGain(double direct, double via)
    {
        var now = DateTimeOffset.UtcNow;
        var m = new DesktopViewModel(new FakeService());
        m.Apply(new Snapshot { Optimizing=true, Primary="DIRECT", Routes=[
            new Route { Id="DIRECT", RttMs=direct, Status="healthy", ObservedAt=now },
            new Route { Id="FI", RttMs=via, Status="healthy", ObservedAt=now }
        ]});
        Assert.Equal($"Напрямую: {Text.Milliseconds(direct)}", m.LatencyHint);
    }
}
