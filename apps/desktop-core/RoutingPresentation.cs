namespace Veliq.Desktop;

// Strings are selected from a closed vocabulary. IPC error details, paths,
// identifiers and information about other Windows users never reach the UI.
public sealed record RoutingPresentation(string Heading, string Detail, string Action)
{
    public const string Check = "Проверить состояние";
    public const string Resume = "Включить VELIQ";
    public const string Retry = "Повторить отключение";

    public static RoutingPresentation Unknown(Exception? error = null)
    {
        var detail = error switch
        {
            ServiceException { Failure: ServiceFailure.AccessDenied } => "Windows запретила доступ к службе. Обратитесь к администратору компьютера.",
            ServiceException { Failure: ServiceFailure.Incompatible or ServiceFailure.Rejected } => "Окно и служба не смогли согласовать состояние. Проверьте его ещё раз. Если ошибка повторится, обратитесь в поддержку.",
            ServiceException { Failure: ServiceFailure.NotInstalled } => "Служба не найдена. Уточните у администратора, завершена ли установка.",
            _ => "Служба пока не ответила. Проверка доступна без интернета и не меняет настройки."
        };
        return new("Состояние не подтверждено", detail, Check);
    }

    public static RoutingPresentation Describe(RoutingState state)
    {
        if (!state.Valid) return Unknown();
        return state.State switch
        {
            "AWAITING_ENABLE" => new("Включить VELIQ на этом ПК?",
                "Обработка соединений ещё не запущена. Ваш выбор сохранится после перезагрузки.", Resume),
            "OFF" => new("VELIQ отключён",
                "Обработка соединений останется выключенной до ручного включения.", Resume),
            "START_FAILED" => new("Не удалось запустить VELIQ",
                "Автоматический запуск отключён. Попробуйте включить VELIQ ещё раз.", Resume),
            "STARTING" => new("Включаем VELIQ", "Служба готовится к работе. Повторно включать VELIQ не нужно.", Check),
            "STOPPING" => new("Отключаем VELIQ", "Служба завершает соединения и возвращает настройки сети.", Check),
            "ENABLED" => new("VELIQ запущен", "Служба готова. Состояние подключения видно в главном окне.", "Открыть VELIQ"),
            _ => new("Отключение не завершено", RecoveryText(state), Retry)
        };
    }

    static string RecoveryText(RoutingState state)
    {
        var messages = new List<string>();
        if (state.SaveError != "")
            messages.Add(state.SaveError switch
            {
                "NO_SPACE" => "Не хватило места для сохранения. Освободите место на системном диске и повторите отключение.",
                "ACCESS_DENIED" => "Windows запретила сохранение. Попросите администратора проверить доступ к данным VELIQ.",
                "UNRECOGNIZED" => "Файл настроек не распознан. Он оставлен на месте. Обратитесь в поддержку.",
                _ => "Не удалось подтвердить сохранение. После перезагрузки VELIQ может включиться снова."
            });
        if (state.Recovery.Length > 0)
        {
            if (state.Recovery.Contains("OWNER_SESSION"))
                messages.Add("Нужен вход прежнего пользователя Windows. После его входа повторите отключение.");
            if (state.Recovery.Contains("FOREIGN_SETTINGS"))
                messages.Add("Другая программа изменила настройки. Без подтверждения VELIQ их не заменит.");
            if (state.Recovery.Contains("MISSING_JOURNAL"))
                messages.Add("Не найден исходный снимок настроек. Обратитесь в поддержку.");
            var areas = state.Recovery.Select(issue => issue switch
            {
                "OWNER_SESSION" or "FOREIGN_SETTINGS" or "MISSING_JOURNAL" => "",
                "SYSTEM_PROXY" => "прокси Windows",
                "BROWSER_POLICY" or "BROWSER_GUARD" => "настройки браузера",
                "CAPTURE" => "остановку перехвата",
                "UWP" => "исключения приложений Windows",
                "HOSTS" => "файл hosts и кэш DNS",
                _ => "настройки сети"
            }).Where(area => area != "").Distinct().ToArray();
            if (areas.Length > 0) messages.Add($"Осталось проверить {string.Join(", ", areas)}.");
        }
        return string.Join(" ", messages);
    }
}
