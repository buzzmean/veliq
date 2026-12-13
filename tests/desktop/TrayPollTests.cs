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

    [Fact]
    public void PolicyRequiredIsVisibleWithoutOfferingInstallation()
    {
        var vm = new DesktopViewModel(new Client());
        vm.ApplyUpdate(new() { State = "DISABLED", Error = "UPDATE_POLICY_REQUIRED" });
        Assert.Contains("администратора", vm.AutoUpdateStatus);
        Assert.False(vm.CanUpdate);
        vm.ApplyUpdate(new() { State = "WAITING_SAFE_WINDOW", ManagedAutoInstall = true });
        Assert.Contains("отложена", vm.AutoUpdateStatus);
    }
}
