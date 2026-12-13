using Veliq.Desktop;
using Xunit;
namespace Veliq.Tests;

public sealed class TrayPollTests
{
    sealed class Client : IServiceClient
    {
        public int Reads;
        public TaskCompletionSource<string> Reply = new();
        public async Task<T> Call<T>(string method, object? payload = null, CancellationToken cancellationToken = default)
        {
            Reads++;
            if (method != "tray.status") throw new InvalidOperationException();
            return (T)(object)await Reply.Task;
        }
    }

    [Fact]
    public async Task HiddenWindowOnlyReadsAndDropsStaleReplies()
    {
        var c = new Client();
        var values = new List<TrayReading>();
        var poll = new TrayPoll(c, false, values.Add);
        await poll.ReadAsync();
        Assert.Equal(0, c.Reads);
        poll.SetHidden(true);
        var pending = poll.ReadAsync();
        await poll.ReadAsync();
        Assert.Equal(1, c.Reads);
        poll.SetHidden(false);
        poll.SetHidden(true);
        c.Reply.SetResult("off");
        await pending;
        Assert.Empty(values);
        c.Reply = new();
        c.Reply.SetResult("on");
        await poll.ReadAsync();
        Assert.Equal("on", Assert.Single(values).Icon);
        c.Reply = new();
        c.Reply.SetException(new TimeoutException());
        await poll.ReadAsync();
        Assert.Equal("error", values.Last().Icon);
    }

    [Theory]
    [InlineData("partial", "connecting")]
    [InlineData("paused", "connecting")]
    [InlineData("off", "off")]
    [InlineData("unknown", "error")]
    public void IconStates(string value, string icon) => Assert.Equal(icon, TrayReading.FromState(value).Icon);

    sealed class PolicyClient : IServiceClient
    {
        public bool Enabled;
        public Task<T> Call<T>(string method, object? payload = null, CancellationToken cancellationToken = default)
        {
            Assert.Equal("update.status", method);
            return Task.FromResult((T)(object)new UpdateSnapshot { PolicyKnown = true, ManagedAutoInstall = Enabled });
        }
    }

    [Fact]
    public async Task FirstSettingsReadSeesSetupDefaultAndKeepsAdminOptOut()
    {
        var client = new PolicyClient { Enabled = true };
        var vm = new DesktopViewModel(client);
        await vm.RefreshUpdateAsync(default);
        Assert.True(vm.AutoInstallEnabled);
        client.Enabled = false;
        await vm.RefreshUpdateAsync(default);
        Assert.False(vm.AutoInstallEnabled);
        Assert.False(client.Enabled);
    }

    [Fact]
    public async Task SwitchReflectsOnlyConfirmedPolicy()
    {
        var client = new PolicyClient { Enabled = true };
        var vm = new DesktopViewModel(client);
        vm.Apply(new Snapshot());
        Assert.False(vm.CanChangeAutoInstall);
        vm.ApplyUpdate(new() { PolicyKnown = true, ManagedAutoInstall = true });
        Assert.True(vm.AutoInstallEnabled);
        Assert.False(await vm.ChangeAutoInstallAsync(false, _ => Task.FromResult(false), default));
        Assert.False(await vm.ChangeAutoInstallAsync(false, _ => Task.FromResult(true), default));
        Assert.True(vm.AutoInstallEnabled);
        foreach (bool value in new[] { false, true })
        {
            Assert.True(await vm.ChangeAutoInstallAsync(value, requested =>
            {
                Assert.False(vm.CanChangeAutoInstall);
                client.Enabled = requested;
                return Task.FromResult(true);
            }, default));
            Assert.Equal(value, vm.AutoInstallEnabled);
        }
        vm.ApplyUpdate(new() { PolicyKnown = true, State = "INSTALLING" });
        Assert.False(vm.CanChangeAutoInstall);
    }
}
