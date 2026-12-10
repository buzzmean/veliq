using System.Text.Json;
using Veliq.Desktop;
using Xunit;

public sealed class GameGuardCompatibilityTests
{
    [Fact]
    public void WireStatusShowsCompatibilityEvenWithDisabledEngine()
    {
        var status = JsonSerializer.Deserialize<GameUdpStatus>("""{"profiles":[{"profile_id":"cs2","gameguard_compatibility":true,"state":"COMPATIBILITY_DIRECT","engine":{"enabled":false}}]}""", WireJson.Options)!;
        var profile = Assert.Single(status.Profiles);
        Assert.True(profile.GameguardCompatibility);
        Assert.Contains("GameGuard", profile.Summary);
        Assert.Contains("DIRECT", profile.Summary);
        Assert.Contains("ещё не проверен", profile.Summary);
        profile.State = "COMPATIBILITY_PENDING";
        Assert.Contains("не подтверждено", profile.Summary);
        Assert.DoesNotContain("захват VELIQ остановлен", profile.Summary);
    }

    [Fact]
    public void SnapshotPreservesStopConfirmationAndError()
    {
        var status = JsonSerializer.Deserialize<Snapshot>("""{"anticheat_safe_mode":{"active":true,"gameguard_compatibility":true,"driver_unloaded":false,"error":"DRIVER_STOP_UNCONFIRMED"}}""", WireJson.Options)!;
        Assert.True(status.AnticheatSafeMode!.GameguardCompatibility);
        Assert.False(status.AnticheatSafeMode.DriverUnloaded);
        Assert.Equal("DRIVER_STOP_UNCONFIRMED", status.AnticheatSafeMode.Error);
        Assert.Contains("GameGuard", GameUdpMessages.Reason("GAMEGUARD_COMPATIBILITY_DIRECT"));
    }
}
