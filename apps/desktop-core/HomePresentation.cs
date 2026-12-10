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
            if (s.AnticheatSafeMode is { Active: true } ac)
                lines.Add(ac.GameguardCompatibility
                    ? ac.DriverUnloaded ? "GameGuard: CS2 — DIRECT; захват остановлен, пользовательский прокси работает"
                        : "GameGuard: остановка захвата ещё не подтверждена" + (string.IsNullOrEmpty(ac.Error) ? "" : " · " + ac.Error)
                    : string.IsNullOrWhiteSpace(ac.TriggerProcess) ? "Совместимость с античитом" : $"Совместимость с античитом ({ac.TriggerProcess})");
            if (lines.Count == 0) return !Optimizing ? Text.Get("OptimizationOff") :
                s.RecoveredPackets is null && s.VoicePacketsRecovered is null && s.LocalQos is null && s.FailoverCount is null && s.UdpSessionsResumed is null && s.AnticheatSafeMode is null ? Text.Get("NoData") : "Защита активна · Всё стабильно";
            if (packets == 0 && (s.RecoveredPackets.HasValue || s.VoicePacketsRecovered.HasValue)) lines.Insert(0,"Потерь нет");
            return string.Join(Environment.NewLine, lines);
        }
    }
    public string LatencyHint {
        get {
            var direct = Snapshot?.Routes.FirstOrDefault(r => r.Id == "DIRECT" && Fresh(r));
            if (!Available || direct is null || BestRelay is not {} relay) return Text.Get("NoData");
            if (direct.RttMs > relay.RttMs) return $"−{Text.Milliseconds(direct.RttMs-relay.RttMs)} через сервер";
            return Snapshot?.Primary == "DIRECT" ? "Напрямую (оптимально)" : $"Напрямую: {Text.Milliseconds(direct.RttMs)}";
        }
    }
    Route? BestRelay => Snapshot?.Routes.Where(r => r.Id != "DIRECT" && Fresh(r)).OrderBy(r => r.Id == Snapshot.Primary ? 0 : 1).ThenBy(r => r.Score ?? double.MaxValue).FirstOrDefault();
    public string HomeLead => Text.Get(!Available ? "HomeErrorLead" : Busy || Optimizing && Connection != Text.Get("Connected") ? "HomeConnectingLead" : Optimizing ? "HomeOnLead" : "HomeOffLead");
    public string Server => Available && BestRelay is { } r ? Text.Route(r.Id) : "—";
    public string ServerHint => Text.Get(Available && BestRelay is not null ? "ServerAuto" : "ServerPending");
    public string GoSub => !Available ? Text.Get("GoSubError") : Busy ? Text.Get("GoSubConnecting") : !Optimizing ? Text.Get("GoSubOff")
        : BestRelay is { } r ? $"{Text.Route(r.Id)}, {Text.Milliseconds(r.RttMs)}" : Text.Get("GoSubOn");
    void NotifyBusyHome(){Changed(nameof(HomeLead));Changed(nameof(GoSub));}
}
