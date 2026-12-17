namespace Veliq.Desktop;

// One instance per surface. An uncertain reply changes the next button to
// a query. Only an explicit retry of a known incomplete stop writes again.
public sealed class DisconnectAttempt
{
    public bool Pending { get; private set; }
    public bool CheckOnly { get; private set; }
    public string Explanation { get; private set; } = "";

    public async Task<bool> RunAsync(IServiceClient service, Func<CancellationToken, Task> stop,
                                    CancellationToken ct = default)
    {
        if (Pending) return false;
        Pending = true;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(CheckOnly ? 10 : 45));
        try
        {
            limit.Token.ThrowIfCancellationRequested();
            if (CheckOnly)
            {
                var current = await GuiRoutingLifetime.ReadAsync(service, limit.Token);
                if (!current.ConfirmedOff) return Incomplete(current);
            }
            else await stop(limit.Token).WaitAsync(limit.Token);
            return true;
        }
        catch (RoutingChangeException ex)
        {
            return Incomplete(ex.Status);
        }
        catch (Exception ex)
        {
            // A rejected command can be retried explicitly. Missing replies
            // and service restarts must be reconciled with a fresh read.
            Pending = false;
            CheckOnly = ex is not ServiceException { Failure: ServiceFailure.Rejected } || CheckOnly;
            Explanation = RoutingPresentation.Unknown(ex).Detail;
            return false;
        }
    }

    bool Incomplete(RoutingState state)
    {
        Pending = false;
        CheckOnly = state.ConfirmedOff || !state.Valid || state.State == "STOPPING";
        Explanation = state.NeedsRepair || state.Changing || !state.Valid
            ? RoutingPresentation.Describe(state).Detail
            : CheckOnly ? "Состояние службы изменилось. Проверьте его перед выходом."
                        : "Служба не подтвердила выход. Повторите отключение.";
        return false;
    }
}
