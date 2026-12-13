using System.Text.Json;

namespace Veliq.Desktop;

public sealed record TrayReading(string Icon, string Label)
{
    public static TrayReading FromState(string? state) => state switch
    {
        "on" => new("on", Text.Get("OptimizationOn")),
        "off" => new("off", Text.Get("OptimizationOff")),
        "partial" => new("connecting", "Частично работает"),
        "paused" => new("connecting", "Захват на паузе"),
        "starting" => new("connecting", "Подключение…"),
        "disconnected" => new("error", "Нет связи с сервером"),
        _ => new("error", Text.Get("NoData"))
    };
}

// Called on the UI thread. Discard replies from a previous visibility epoch.
public sealed class TrayPoll(IServiceClient client, bool club, Action<TrayReading> publish)
{
    bool hidden, pending;
    int epoch;

    public void SetHidden(bool value)
    {
        if (hidden == value) return;
        hidden = value;
        epoch++;
    }

    public async Task ReadAsync()
    {
        if (!hidden || pending) return;
        int started = epoch;
        pending = true;
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        TrayReading reading;
        try
        {
            if (club)
            {
                var info = await client.Call<JsonElement>("club.status", cancellationToken: limit.Token);
                reading = TrayReading.FromState(info.GetProperty("state").GetString() switch
                {
                    "BASELINE_PASS_RUNTIME_UNVERIFIED" => "on",
                    "ACTIVATION_ERROR" => "error",
                    _ => "starting"
                });
            }
            else reading = TrayReading.FromState(await client.Call<string>("tray.status", cancellationToken: limit.Token));
        }
        catch (Exception) { reading = TrayReading.FromState(null); }
        finally { pending = false; }
        if (hidden && started == epoch) publish(reading);
    }
}
