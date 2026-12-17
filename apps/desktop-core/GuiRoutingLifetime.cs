namespace Veliq.Desktop;

public sealed class RoutingState
{
    public string State { get; init; } = "";
    public string Operation { get; init; } = "";
    public string SaveError { get; init; } = "";
    public string[] Recovery { get; init; } = [];

    // Absence of a record is not consent. Nor is the presence of a service
    // process proof that shutdown succeeded or failed.
    internal bool Valid => Operation is { Length: >= 26 and <= 64 } &&
        Operation.All(c => c is >= 'A' and <= 'Z' or >= '2' and <= '7') &&
        SaveError is { Length: <= 48 } && Recovery is { Length: <= 12 } &&
        Recovery.All(issue => issue is { Length: > 0 and <= 48 }) && State switch
        {
            "ENABLED" or "STARTING" or "STOPPING" or "AWAITING_ENABLE" or "OFF" or "START_FAILED"
                => SaveError == "" && Recovery.Length == 0,
            "CLEANUP_FAILED" => Recovery.Length > 0,
            "SAVE_FAILED" => SaveError != "" && Recovery.Length == 0,
            _ => false
        };
    public bool CanResume => Valid && State is "OFF" or "AWAITING_ENABLE" or "START_FAILED";
    public bool ConfirmedOff => Valid && State == "OFF";
    public bool Active => Valid && State == "ENABLED";
    public bool Changing => Valid && State is "STARTING" or "STOPPING";
    public bool NeedsRepair => Valid && State is "CLEANUP_FAILED" or "SAVE_FAILED";
}

public sealed class RoutingChangeException(RoutingState state) : Exception("ROUTING_NOT_CONFIRMED")
{
    public RoutingState Status { get; } = state;
}

public static class GuiRoutingLifetime
{
    // A missing token, a stopped service and a missing IPC reply prove
    // nothing about the previous user's Windows settings.
    public static Task StopAsync(Func<Task> disable) => disable();

    static RoutingState Check(RoutingState? state) =>
        state?.Valid == true ? state : throw new ServiceException(ServiceFailure.Incompatible);

    public static async Task<RoutingState> ReadAsync(IServiceClient client, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var reply = await client.Call<RoutingState>("lifecycle.status", cancellationToken: ct).WaitAsync(ct);
        ct.ThrowIfCancellationRequested();
        return Check(reply);
    }

    static bool Transient(ServiceException e) =>
        e.Failure is ServiceFailure.TimedOut or ServiceFailure.Unavailable or ServiceFailure.Stopped;

    // Bounded observation also covers a delayed tray/service at logon.
    // After the deadline the user can read again, never an implicit start.
    public static async Task<RoutingState> WaitForStartupAsync(IServiceClient client, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(20));
        int delay = 150;
        for (int attempt = 0; attempt < 10; attempt++)
        {
            try
            {
                var reply = await ReadAsync(client, limit.Token);
                if (!reply.Changing || attempt == 9) return reply;
            }
            catch (ServiceException e) when (Transient(e) && attempt < 9) { }
            await Task.Delay(delay, limit.Token);
            delay = Math.Min(2000, delay * 2);
        }
        throw new ServiceException(ServiceFailure.TimedOut);
    }

    public static Task<RoutingState> DisableAsync(IServiceClient client, CancellationToken ct) =>
        ChangeAsync(client, null, ct);

    // Use the generation the user actually saw. Never fetch a fresh one
    // to re-authorize a delayed click after a different user's Stop.
    public static Task<RoutingState> ResumeAsync(IServiceClient client, RoutingState displayed, CancellationToken ct) =>
        displayed.CanResume
            ? ChangeAsync(client, displayed, ct)
            : throw new ServiceException(ServiceFailure.Rejected);

    static async Task<RoutingState> ChangeAsync(IServiceClient client, RoutingState? displayed, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(45));
        var token = limit.Token;
        token.ThrowIfCancellationRequested();
        bool enable = displayed is not null;
        RoutingState? reply;
        try
        {
            var write = enable
                ? client.Call<RoutingState>("lifecycle.resume", new { operation = displayed!.Operation }, token)
                : client.Call<RoutingState>("lifecycle.stop", cancellationToken: token);
            reply = Check(await write.WaitAsync(token));
        }
        catch (ServiceException e) when (Transient(e)) { reply = null; }

        // If a write or its response was lost, issue only reads. Accept only
        // the intended terminal state. An intervening command wins.
        string? operation = reply?.Operation;
        int delay = 150;
        for (;;)
        {
            token.ThrowIfCancellationRequested();
            if (reply != null)
            {
                if (operation != null && operation != reply.Operation)
                    throw new RoutingChangeException(reply);
                operation ??= reply.Operation;
                if (enable ? reply.Active : reply.ConfirmedOff) return reply;
                if (reply.State != (enable ? "STARTING" : "STOPPING"))
                    throw new RoutingChangeException(reply);
            }
            await Task.Delay(delay, token);
            delay = Math.Min(1200, delay * 2);
            try { reply = await ReadAsync(client, token); }
            catch (ServiceException e) when (Transient(e)) { reply = null; }
        }
    }
}
