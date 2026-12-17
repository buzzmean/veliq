using Veliq.Desktop;
using Xunit;

namespace Veliq.Tests;

public sealed class RoutingStartupTests
{
    [Theory]
    [InlineData(true, false, StartupTarget.ExitQuietly)]
    [InlineData(true, true, StartupTarget.ShowState)]
    [InlineData(false, false, StartupTarget.ShowState)]
    public void RestartOnlyShowsTheClientWhenTheControllerIsActive(bool automatic, bool foreground, StartupTarget disabled)
    {
        RoutingState State(string state) => new() { State = state, Operation = "ABCDEFGHIJKLMNOPQRSTUVWXYZ" };
        Assert.Equal(disabled, RoutingStartup.Target(State("OFF"), automatic, foreground));
        Assert.Equal(StartupTarget.OpenClient, RoutingStartup.Target(State("ENABLED"), automatic, foreground));
        foreach (var state in new[] { "AWAITING_ENABLE", "CLEANUP_FAILED", "START_FAILED", "SAVE_FAILED", "STOPPING", "STARTING", "UNKNOWN" })
            Assert.Equal(StartupTarget.ShowState, RoutingStartup.Target(State(state), automatic, foreground));
        Assert.Equal(StartupTarget.ShowState, RoutingStartup.Target(null, automatic, foreground));
        Assert.Equal(StartupTarget.ShowState, RoutingStartup.Target(new() { State="ENABLED" }, automatic, foreground));
    }
}
