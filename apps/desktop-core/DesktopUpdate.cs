namespace Veliq.Desktop;

public sealed record UpdateSnapshot
{
    public string Attempt { get; set; } = "";
    public string State { get; set; } = "";
    public string Error { get; set; } = "";
    public bool PolicyKnown { get; set; }
    public bool ManagedAutoInstall { get; set; }
    public string CurrentBuild { get; set; } = "";
    public ulong AvailableBuild { get; set; }
    public string AvailableVersion { get; set; } = "";
    public long DownloadedBytes { get; set; }
    public long TotalBytes { get; set; }
}

public sealed partial class DesktopViewModel
{
    UpdateSnapshot update = new();
    bool updateAction, updateRetry, updateOffline;
    int updateGeneration;
    string updateMessage = "";
    bool HasNewerUpdate => ulong.TryParse(update.CurrentBuild, out var current) && current > 0 && update.AvailableBuild > current;
    public bool AutoInstallEnabled => update.PolicyKnown && update.ManagedAutoInstall;
    public bool CanChangeAutoInstall => Available && !updateOffline && update.PolicyKnown && !changingPolicy && !updateAction && update.State != "INSTALLING";
    bool changingPolicy;
    readonly SemaphoreSlim updateRead = new(1, 1);

    public async Task<bool> ChangeAutoInstallAsync(bool enabled, Func<bool, Task<bool>> confirm, CancellationToken ct)
    {
        if (!CanChangeAutoInstall || enabled == AutoInstallEnabled) return false;
        changingPolicy = true;
        UpdateChanged();
        try
        {
            if (!await confirm(enabled)) return false;
            await RefreshUpdateAsync(ct);
            return update.PolicyKnown && update.ManagedAutoInstall == enabled;
        }
        finally
        {
            changingPolicy = false;
            UpdateChanged();
        }
    }

    bool viewerUnavailable;
    public void ShowViewerUnavailable() { viewerUnavailable = true; UpdateChanged(); }
    public bool UpdateWillRetryDownload => IsRetry;
    bool IsRetry => update.State is "DOWNLOAD_FAILED" or "CHECK_FAILED";
    bool Managed => update.ManagedAutoInstall || update.Error is "UPDATE_AUTO_ATTEMPT_RECORDED" or "CLUB_ADMIN_MANAGED";
    bool ActiveUpdate => update.State is "CHECKING" or "DOWNLOADING" or "WAITING_SAFE_WINDOW" or "INSTALLING";
    public bool ShowUpdate => HasNewerUpdate && (ActiveUpdate || IsRetry || update.State is "READY" or "INSTALL_FAILED");
    public bool ShowUpdatePanel => ShowUpdate || updateAction || updateMessage.Length > 0;
    public bool UpdateDownloading => update.State == "DOWNLOADING" && !updateOffline;
    public bool CanUpdate => ShowUpdate && Available && !updateOffline && !updateAction &&
        (IsRetry || !Managed && update.State is ("READY" or "INSTALL_FAILED"));
    public bool CanRetryCheck => Available && !updateAction && !updateOffline && update.State == "CHECK_FAILED" && !HasNewerUpdate;
    public bool UpdateProgressVisible => !updateOffline && (updateAction || update.State is "CHECKING" or "INSTALLING" or "DOWNLOADING");
    public bool UpdateIndeterminate => UpdateProgressVisible && (updateAction || !UpdateDownloading || update.TotalBytes <= 0);
    public double UpdatePercent => update.TotalBytes > 0 ? Math.Clamp(100d * update.DownloadedBytes / update.TotalBytes, 0, 100) : 0;
    public string UpdateActionLabel => IsRetry || update.State == "INSTALL_FAILED" ? "Повторить" : "Установить";
    public bool CanWatchUpdate => Available && !updateOffline && !updateAction && Managed &&
        HasNewerUpdate && update.State is ("WAITING_SAFE_WINDOW" or "READY" or "INSTALLING");
    public string UpdateTargetVersion => Target;
    public string UpdateAttempt => update.State == "INSTALLING" ? update.Attempt ?? "" : "";
    public ulong TargetBuild => update.AvailableBuild;
    public bool UpdateInstalling => update.State == "INSTALLING";
    string Target => !string.IsNullOrEmpty(update.AvailableVersion) ? update.AvailableVersion :
        update.AvailableBuild > 0 ? $"0.3.{update.AvailableBuild}" : "";
    public string UpdateTitle => updateAction ? (updateRetry ? "Запрашиваем обновление…" : "Проверяем установщик…") :
        updateOffline ? "Ждём ответа службы" :
        updateMessage.Length > 0 ? "Не удалось обновить VELIQ" : update.State switch
        {
            "CHECKING" => "Проверяем обновления…",
            "DOWNLOADING" => UpdateIndeterminate ? "Загрузка обновления" : $"Загрузка · {Math.Floor(UpdatePercent)} %",
            "READY" => $"Доступна VELIQ {Target}",
            "INSTALLING" => "Установка обновления",
            "WAITING_SAFE_WINDOW" => "Ожидаем паузу в работе",
            "CHECK_FAILED" => "Не удалось проверить версию",
            "DOWNLOAD_FAILED" => "Загрузка прервалась",
            "INSTALL_FAILED" => "Не удалось установить",
            "UP_TO_DATE" => "Установлена последняя версия",
            "DISABLED" => "Обновление отключено",
            _ => "Ожидаем проверки обновлений"
        };

    static string Volume(long size) => size switch
    {
        < 0 => "0 Б",
        < 1024 => $"{size} Б",
        < 1048576 => (size / 1024d).ToString("0.#", Text.Russian) + " КБ",
        _ => (size / 1048576d).ToString("0.0", Text.Russian) + " МБ"
    };
    public string UpdateDetail => updateAction ? "Повторно нажимать не нужно." :
        updateOffline ? "Состояние временно недоступно. Повторно запускать установку не нужно." :
        updateMessage.Length > 0 ? updateMessage : update.State switch
        {
            "DOWNLOADING" when update.TotalBytes <= 0 => $"Получено {Volume(update.DownloadedBytes)}",
            "DOWNLOADING" => $"{Volume(Math.Clamp(update.DownloadedBytes, 0, update.TotalBytes))} из {Volume(update.TotalBytes)}",
            "READY" when Managed => "Автообновление установит версию при первой возможности.",
            "READY" => "Файлы загружены и проверены.",
            "CHECKING" => "Получаем сведения о версии.",
            "INSTALLING" when viewerUnavailable => "Окно прогресса недоступно. После запуска проверьте версию в разделе «О программе».",
            "INSTALLING" => "VELIQ закроется и запустится снова. Дождитесь завершения.",
            "WAITING_SAFE_WINDOW" => "Автообновление начнётся, когда компьютер освободится.",
            "INSTALL_FAILED" when Managed => "Автоповтор отключён. Обратитесь к администратору.",
            "INSTALL_FAILED" => "Проверьте свободное место и повторите установку.",
            "DOWNLOAD_FAILED" or "CHECK_FAILED" => "Проверьте подключение и повторите попытку.",
            "DISABLED" when update.Error == "UPDATE_POLICY_UNTRUSTED" => "Служба не смогла прочитать политику обновлений.",
            "DISABLED" when update.Error == "CLUB_IMAGE_MANAGED" => "Обновлениями управляет администратор клуба.",
            "DISABLED" => "Проверка отключена текущей политикой.",
            _ => ""
        };
    public string UpdateTooltip => update.State == "READY" && CanUpdate && updateMessage.Length == 0 ?
        string.Format(Text.Russian, Text.Get("UpdateReadyHint"), Target) : (UpdateTitle + " " + UpdateDetail).Trim();
    public string UpdateArc
    {
        get
        {
            var percent = Math.Clamp(UpdatePercent, 0.01, 99.99);
            var angle = percent / 100 * Math.PI * 2;
            return FormattableString.Invariant($"M 18,3 A 15,15 0 {(percent > 50 ? 1 : 0)} 1 {18 + 15 * Math.Sin(angle)},{18 - 15 * Math.Cos(angle)}");
        }
    }
    public void ApplyUpdate(UpdateSnapshot value)
    {
        if ((updateOffline || UpdateInstalling) && value.State == "NOT_STARTED" && HasNewerUpdate)
        {
            if (ulong.TryParse(value.CurrentBuild, out var actual) && actual >= update.AvailableBuild)
            {
                updateOffline = false;
            }
            else { UpdateConnectionLost(); return; }
        }
        if (value.State == "INSTALLING" && value.AvailableBuild == 0 && HasNewerUpdate)
            value = value with { AvailableBuild = update.AvailableBuild, CurrentBuild = update.CurrentBuild, AvailableVersion = Target };
        if (update == value && !updateOffline) return;
        updateOffline = false;
        if (update.State != value.State || update.CurrentBuild != value.CurrentBuild || update.AvailableBuild != value.AvailableBuild)
            updateMessage = "";
        if (update.Attempt != value.Attempt) viewerUnavailable = false;
        update = value with { };
        UpdateChanged();
    }
    void UpdateConnectionLost()
    {
        if (!ActiveUpdate && !updateAction && !updateOffline) { ApplyUpdate(new()); return; }
        // Keep the last accepted attempt. Never present old progress as live.
        if (updateOffline) return;
        updateOffline = true;
        UpdateChanged();
    }
    void UpdateChanged()
    {
        foreach (var name in new[] {
            nameof(AutoInstallEnabled), nameof(CanChangeAutoInstall), nameof(ShowUpdate), nameof(UpdateDownloading),
            nameof(CanUpdate), nameof(UpdatePercent), nameof(UpdateTooltip), nameof(UpdateArc),
            nameof(ShowUpdatePanel), nameof(UpdateProgressVisible), nameof(UpdateIndeterminate),
            nameof(UpdateActionLabel), nameof(CanRetryCheck), nameof(UpdateTitle), nameof(UpdateDetail),
            nameof(CanWatchUpdate), nameof(UpdateTargetVersion), nameof(TargetBuild), nameof(UpdateInstalling), nameof(UpdateAttempt)
        }) Changed(name);
    }

    // Only read while polling. An older response must not erase the result of a click.
    public async Task RefreshUpdateAsync(CancellationToken ct)
    {
        await updateRead.WaitAsync(ct);
        var generation = updateGeneration;
        try
        {
            if (updateAction) return;
            var result = await client.Call<UpdateSnapshot>("update.status", cancellationToken: ct);
            if (generation == updateGeneration) ApplyUpdate(result);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { if (generation == updateGeneration) UpdateConnectionLost(); }
        finally { updateRead.Release(); }
    }
    public async Task ApplyUpdateAsync(CancellationToken ct = default)
    {
        if (!CanUpdate && !CanRetryCheck) return;
        var target = update.AvailableBuild;
        updateGeneration++;
        updateRetry = IsRetry;
        updateAction = true;
        updateMessage = "";
        UpdateChanged();
        try
        {
            var method = updateRetry ? "update.retry" : "update.install";
            ApplyUpdate(await client.Call<UpdateSnapshot>(method, new { build = target }, ct));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (ServiceException error) when (error.OutcomeUnknown)
        {
            // Recover only by reading state. A timeout is not permission to replay Setup.
            updateOffline = true;
            try { ApplyUpdate(await client.Call<UpdateSnapshot>("update.status", cancellationToken: ct)); }
            catch { }
        }
        catch (ServiceException error) when (error.ReasonCode is "CLUB_ADMIN_MANAGED" or "CLUB_IMAGE_MANAGED")
        {
            updateMessage = "Установкой управляет администратор.";
            update = update with { ManagedAutoInstall = true };
        }
        catch { updateMessage = Text.Get("UpdateActionFailedHint"); }
        finally { updateAction = false; UpdateChanged(); }
    }
}
