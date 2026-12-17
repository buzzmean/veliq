using Veliq.Desktop;
using Xunit;

namespace Veliq.Tests;

public sealed class DisconnectAttemptTests
{
    const string Id = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    static RoutingState State(string state) => new() { State = state, Operation = Id };

    sealed class Pipe(params RoutingState[] replies) : IServiceClient
    {
        public readonly List<string> Calls = [];
        public Task<T> Call<T>(string method, object? payload = null, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Assert.Equal("lifecycle.status", method);
            Assert.Null(payload);
            Calls.Add(method);
            return Task.FromResult((T)(object)replies[Calls.Count - 1]);
        }
    }

    [Theory, InlineData(false), InlineData(true)]
    public async Task UncertainResultSwitchesToObservationWithoutRetryingTheCommand(bool confirmed)
    {
        var flow = new DisconnectAttempt();
        var pipe = new Pipe(State("STOPPING"), State(confirmed ? "OFF" : "ENABLED"));
        int writes = 0;
        Task Action(CancellationToken _) { writes++; throw new ServiceException(ServiceFailure.TimedOut); }
        Assert.False(await flow.RunAsync(pipe, Action));
        Assert.False(flow.Pending);
        Assert.True(flow.CheckOnly);
        Assert.False(await flow.RunAsync(pipe, Action));
        Assert.True(flow.CheckOnly);
        Assert.Equal(confirmed, await flow.RunAsync(pipe, Action));
        Assert.Equal(1, writes);
        Assert.Equal(2, pipe.Calls.Count);
        if (!confirmed)
        {
            Assert.False(flow.CheckOnly);
            Assert.True(await flow.RunAsync(pipe, _ => { writes++; return Task.CompletedTask; }));
            Assert.Equal(2, writes);
        }
    }

    [Fact]
    public async Task RepeatedExitWhilePendingOnlySendsOneRequest()
    {
        var flow = new DisconnectAttempt();
        var pipe = new Pipe();
        var answer = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int writes = 0;
        Task Stop(CancellationToken _) { writes++; return answer.Task; }
        var pending = flow.RunAsync(pipe, Stop);
        Assert.True(flow.Pending);
        Assert.False(await flow.RunAsync(pipe, Stop));
        answer.SetResult();
        Assert.True(await pending);
        Assert.Equal(1, writes);
        Assert.Empty(pipe.Calls);
    }

    [Fact]
    public async Task KnownIncompleteCleanupOffersExplicitRetryAndShowsAllCauses()
    {
        var state = new RoutingState { Operation=Id, State="CLEANUP_FAILED", SaveError="ACCESS_DENIED", Recovery=["HOSTS","OWNER_SESSION"] };
        var flow = new DisconnectAttempt();
        Assert.False(await flow.RunAsync(new Pipe(), _ => throw new RoutingChangeException(state)));
        Assert.False(flow.CheckOnly);
        Assert.False(flow.Pending);
        Assert.Contains("администратора", flow.Explanation);
        Assert.Contains("пользователя", flow.Explanation);
        Assert.Contains("DNS", flow.Explanation);
    }

    [Fact]
    public void DelayedExplorerGetsOneIconAndNoRetiredWindow()
    {
        int shows = 0;
        var waiting = new TrayRegistration(() => shows++);
        Assert.False(waiting.TryAttach(false));
        waiting.Dispose();
        using var active = new TrayRegistration(() => shows++);
        for (var i = 0; i < 10; ++i) Assert.False(active.TryAttach(false));
        Assert.True(waiting.TryAttach(true));
        Assert.Equal(0, shows);
        for (var i = 0; i < 10; ++i) Assert.True(active.TryAttach(true));
        Assert.Equal(1, shows);
    }
}
