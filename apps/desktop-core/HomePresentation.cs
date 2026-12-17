namespace Veliq.Desktop;
public sealed partial class DesktopViewModel
{
    public string BenefitSummary {
        get {
            if (!Available || Snapshot is not {} s) return Text.Get("NoData");
            var lines = new List<string>();
            decimal packets = (decimal)s.RecoveredPackets.GetValueOrDefault() + s.VoicePacketsRecovered.GetValueOrDefault();
            if (packets > 0) lines.Add($"Спасённые пакеты: {packets:N0}");
            if (s.LocalQos?.QosActive == true) lines.Add("Приоритет игре активен");
            if (s.FailoverCount > 0) lines.Add($"Подхваты связи: {s.FailoverCount}");
            if (s.UdpSessionsResumed > 0) lines.Add($"Возобновлено сессий: {s.UdpSessionsResumed}");
            if (s.AnticheatSafeMode is {} ac)
            {
                var message = ac.Error switch
                {
                    "CAPTURE_RESTORE_FAILED" => "Не удалось возобновить захват трафика",
                    "CAPTURE_STOP_FAILED" or "CAPTURE_STOP_TIMEOUT" or "CAPTURE_STOP_CANCELLED" =>
                        "Остановка захвата не подтверждена",
                    "DRIVER_STOP_UNCONFIRMED" => "Остановка драйвера не подтверждена",
                    "PROCESS_LIST_UNAVAILABLE" => "Не удалось проверить запущенные приложения",
                    _ when !string.IsNullOrEmpty(ac.Error) => "Ошибка режима совместимости",
                    _ when ac.Active && ac.CaptureSuspended && !ac.DriverUnloaded => "Остановка захвата пока не подтверждена",
                    _ when ac.Active && ac.CaptureSuspended && s.ContinuityReady => "Захват трафика приостановлен. Для части сервисов доступен отдельный канал",
                    _ when ac.Active && ac.CaptureSuspended => "Захват трафика приостановлен. Доступность сервисов пока не подтверждена",
                    _ when ac.Active => "Совместимость с античитом",
                    _ => null
                };
                if (message != null)
                    lines.Insert(0, string.IsNullOrWhiteSpace(ac.TriggerProcess) ? message : $"{message} ({ac.TriggerProcess})");
            }
            if (lines.Count == 0) return Text.Get(Optimizing ? "NoData" : "OptimizationOff");
            return string.Join(Environment.NewLine, lines);
        }
    }
    public string LatencyHint => Available && BestRelay != null &&
        Snapshot?.Routes.FirstOrDefault(r => r.Id == "DIRECT" && Fresh(r)) is {} direct
        ? $"Напрямую: {Text.Milliseconds(direct.RttMs)}"
        : Text.Get("NoData");
    Route? BestRelay => Snapshot?.Routes.Where(r => r.Id != "DIRECT" && Fresh(r)).OrderBy(r => r.Id == Snapshot.Primary ? 0 : 1).ThenBy(r => r.Score ?? double.MaxValue).FirstOrDefault();
    public string HomeLead => Text.Get(!Available ? "HomeErrorLead" : Busy || Optimizing && Connection != Text.Get("Connected") ? "HomeConnectingLead" : Optimizing ? "HomeOnLead" : "HomeOffLead");
    public string Server => Available && BestRelay is { } r ? Text.Route(r.Id) : "—";
    public string ServerHint => Text.Get(Available && BestRelay is not null ? "ServerAuto" : "ServerPending");
    public string GoSub => !Available ? Text.Get("GoSubError") : Busy ? Text.Get("GoSubConnecting") : !Optimizing ? Text.Get("GoSubOff")
        : BestRelay is { } r ? $"{Text.Route(r.Id)}, {Text.Milliseconds(r.RttMs)}" : Text.Get("GoSubOn");
    void NotifyBusyHome(){Changed(nameof(HomeLead));Changed(nameof(GoSub));}
}
