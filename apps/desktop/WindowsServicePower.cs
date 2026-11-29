using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace Veliq.Desktop;

public sealed partial class WindowsServiceClient
{
    static IntPtr OpenPowerService(uint access)
    {
        var manager = OpenSCManager(null, null, 1);
        if (manager == IntPtr.Zero) throw PowerError();
        try
        {
            var service = OpenService(manager, "VELIQ", access);
            if (service == IntPtr.Zero) throw PowerError();
            return service;
        }
        finally { CloseServiceHandle(manager); }
    }
    static ServiceException PowerError() => new(Marshal.GetLastWin32Error() switch { 5 => ServiceFailure.AccessDenied, 1060 => ServiceFailure.NotInstalled, _ => ServiceFailure.Unavailable });
    static uint PowerState()
    {
        var service = OpenPowerService(4);
        try
        {
            if (!QueryServiceStatusEx(service, 0, out var s, Marshal.SizeOf<ServiceStatus>(), out _)) throw PowerError();
            return s.CurrentState;
        }
        finally { CloseServiceHandle(service); }
    }
    public Task<bool> IsStoppedAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        return Task.FromResult(PowerState() == 1);
    }
    public async Task StartAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        _ = InstalledServiceImage();
        var service = OpenPowerService(0x10 | 4); // START + QUERY; never change configuration.
        try
        {
            if (!StartService(service, 0, IntPtr.Zero) && Marshal.GetLastWin32Error() != 1056) throw PowerError();
        }
        finally { CloseServiceHandle(service); }
        var deadline = DateTime.UtcNow.AddSeconds(30);
        do
        {
            ct.ThrowIfCancellationRequested();
            if (PowerState() == 4) return;
            await Task.Delay(100, ct);
        } while (DateTime.UtcNow < deadline);
        throw new ServiceException(ServiceFailure.Unavailable, Text.Get("PowerStartFailed"));
    }
    static string InstalledServiceImage()
    {
        var service = OpenPowerService(1);
        try
        {
            QueryServiceConfig(service, IntPtr.Zero, 0, out var size);
            if (size == 0 || size > 65536) throw PowerError();
            var buffer = Marshal.AllocHGlobal((int)size);
            try
            {
                if (!QueryServiceConfig(service, buffer, size, out _)) throw PowerError();
                var config = Marshal.PtrToStructure<ServiceConfig>(buffer);
                var command = Marshal.PtrToStringUni(config.BinaryPathName) ?? "";
                var match = Regex.Match(command, "^\\s*\"([^\"]+)\"(?:\\s|$)");
                if (!match.Success || !Path.IsPathFullyQualified(match.Groups[1].Value) ||
                    !string.Equals(Path.GetFileName(match.Groups[1].Value), "veliq-service.exe", StringComparison.OrdinalIgnoreCase))
                    throw new ServiceException(ServiceFailure.Rejected, Text.Get("PowerServiceUnknown"));
                var image=Path.GetFullPath(match.Groups[1].Value);
                var expected="\""+image+"\" -config \""+Path.Combine(Path.GetDirectoryName(image)!,"service.json")+"\"";
                if(!string.Equals(command,expected,StringComparison.OrdinalIgnoreCase))
                    throw new ServiceException(ServiceFailure.Rejected,Text.Get("PowerServiceUnknown"));
                return image;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        finally { CloseServiceHandle(service); }
    }
    static bool OwnedImagesExited(string image)
    {
        foreach (var process in Process.GetProcessesByName("veliq-service"))
        {
            using (process)
            {
                var handle = OpenProcess(0x1000, false, process.Id); // QUERY_LIMITED_INFORMATION only.
                if (handle == IntPtr.Zero)
                {
                    var code = Marshal.GetLastWin32Error();
                    if (code == 87 || code == 1168) continue; // Already exited.
                    // A SYSTEM worker may still be visible while stopping and
                    // unreadable by the ordinary owner. Keep waiting for actual
                    // disappearance; access denial never proves a completed OFF.
                    if (code == 5) return false;
                    throw PowerError(); // Unknown is not proof that all workers exited.
                }
                try
                {
                    var path = new StringBuilder(32768); uint count = (uint)path.Capacity;
                    if (!QueryFullProcessImageName(handle, 0, path, ref count))
                    {
                        if (Marshal.GetLastWin32Error() == 5) return false;
                        throw PowerError();
                    }
                    if (string.Equals(Path.GetFullPath(path.ToString()), image, StringComparison.OrdinalIgnoreCase)) return false;
                }
                finally { CloseHandle(handle); }
            }
        }
        return true;
    }
    public async Task WaitStoppedAsync(CancellationToken ct)
    {
        var image = InstalledServiceImage();
        var deadline = DateTime.UtcNow.AddSeconds(30);
        do
        {
            ct.ThrowIfCancellationRequested();
            if (PowerState() == 1 && OwnedImagesExited(image)) return;
            await Task.Delay(100, ct);
        } while (DateTime.UtcNow < deadline);
        throw new ServiceException(ServiceFailure.Unavailable, Text.Get("PowerStopFailed"));
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ServiceConfig
    {
        public uint ServiceType, StartType, ErrorControl;
        public IntPtr BinaryPathName, LoadOrderGroup;
        public uint TagId;
        public IntPtr Dependencies, ServiceStartName, DisplayName;
    }
    [DllImport("advapi32.dll", EntryPoint="StartServiceW", SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)] static extern bool StartService(IntPtr service, uint argc, IntPtr argv);
    [DllImport("advapi32.dll", EntryPoint="QueryServiceConfigW", SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)] static extern bool QueryServiceConfig(IntPtr service, IntPtr config, uint size, out uint needed);
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint access, bool inherit, int id);
    [DllImport("kernel32.dll", EntryPoint="QueryFullProcessImageNameW", CharSet=CharSet.Unicode, SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)] static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder name, ref uint size);
    [DllImport("kernel32.dll")] [return:MarshalAs(UnmanagedType.Bool)] static extern bool CloseHandle(IntPtr handle);
}
