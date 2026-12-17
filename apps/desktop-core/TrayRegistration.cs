namespace Veliq.Desktop;

// A window owns one icon and one menu. Explorer may start later than
// the application. Retiring a window disarms its delayed callback.
public sealed class TrayRegistration(Action show) : IDisposable
{
    bool attached, retired;

    public bool TryAttach(bool shellReady)
    {
        if (retired || attached) return true;
        if (!shellReady) return false;
        attached = true;
        show();
        return true;
    }

    public void Dispose() => retired = true;
}
