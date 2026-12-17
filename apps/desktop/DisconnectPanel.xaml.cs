using System.Windows;
using System.Windows.Controls;

namespace Veliq.Desktop;

public partial class DisconnectPanel : UserControl
{
    readonly DisconnectAttempt attempt = new();
    internal event Action? Requested;
    internal bool Pending => attempt.Pending;
    internal bool CheckOnly => attempt.CheckOnly;

    public DisconnectPanel() => InitializeComponent();

    void Disconnect(object sender, RoutedEventArgs e) => Requested?.Invoke();

    internal async Task<bool> TryStopAsync(IServiceClient service, Func<CancellationToken, Task> stop)
    {
        if (Pending) return false;
        ActionButton.IsEnabled = false;
        ActionButton.Content = CheckOnly ? "Проверяем состояние…" : "Отключаем VELIQ…";
        Explanation.Text = CheckOnly ? "Ждём ответ службы" : "Возвращаем настройки сети";
        Explanation.Visibility = Visibility.Visible;
        if (await attempt.RunAsync(service, stop)) return true;
        Explanation.Text = attempt.Explanation;
        ActionButton.Content = CheckOnly ? RoutingPresentation.Check : RoutingPresentation.Retry;
        ActionButton.IsEnabled = true;
        return false;
    }
}
