namespace Veliq.Desktop;

public sealed class WindowPolling(Action start, Action stop, Action refresh)
{
    public bool Awake { get; private set; }

    public void SetVisible(bool visible)
    {
        if (Awake == visible) return;
        Awake = visible;
        if (!visible) { stop(); return; }
        start();
        refresh();
    }
}
