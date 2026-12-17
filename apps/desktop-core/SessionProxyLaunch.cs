using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;

namespace Veliq.Desktop;

public static class SessionProxyLaunch
{
    static readonly HashSet<string> ProxyKeys = new(StringComparer.OrdinalIgnoreCase)
        { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "WS_PROXY", "WSS_PROXY" };

    public static bool Ready(Snapshot? status) => status is
        { ServicePid: > 0, Connected: true, RelayConnected: true, Optimizing: true, Demo: false };

    public static int PrimaryPort(NativeBrowserStatus? native)
    {
        if (native is not { Optimizing: true, AuthorityTransport: { EndpointAvailable: true,
            Reason: "", State: "LOCAL_LISTENER_UPTAKE_PENDING" or "AUTHORITY_PROXY_APPLIED_UPTAKE_PENDING" or "AUTHORITY_REQUEST_OBSERVED",
            Listeners: { } listeners } }) return 0;
        var primary = listeners.Where(x => x?.Role == "primary").Take(2).ToArray();
        if (primary is not [{ Listening: true, Error: "", Address: { } address }] ||
            !IPEndPoint.TryParse(address, out var end) || end.Port == 0 ||
            !end.Address.Equals(IPAddress.Loopback) || address != end.ToString()) return 0;
        return end.Port;
    }

    public static bool Configure(ProcessStartInfo child, int port)
    {
        if (port is < 1 or > 65535 || child.UseShellExecute ||
            child.Environment.Keys.Any(ProxyKeys.Contains)) return false;
        child.Environment.Add("HTTPS_PROXY", $"http://{IPAddress.Loopback}:{port}");
        return true;
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern uint GetExtendedTcpTable([Out] byte[] data, ref uint size, int sort, uint family, int tableClass, uint reserved);

    public static bool OwnedByService(uint pid, int port)
    {
        if (!OperatingSystem.IsWindows() || pid == 0 || port is < 1 or > 65535) return false;
        uint size = 4096;
        for (int attempt = 0; attempt < 3 && size is >= 4 and <= 8388608; attempt++)
        {
            var data = new byte[size];
            // AF_INET, TCP_TABLE_OWNER_PID_LISTENER.
            var result = GetExtendedTcpTable(data, ref size, 0, 2, 3, 0);
            if (result == 122) continue;
            return result == 0 && size <= data.Length && Matches(data.AsSpan(0, (int)size), pid, port);
        }
        return false;
    }

    public static bool Matches(ReadOnlySpan<byte> table, uint pid, int port)
    {
        // MIB_TCPTABLE_OWNER_PID contains a DWORD count and 24-byte IPv4 rows.
        if (table.Length < 4 || pid == 0 || port is < 1 or > 65535) return false;
        uint count = BinaryPrimitives.ReadUInt32LittleEndian(table);
        if (count > (table.Length - 4) / 24) return false;
        bool found = false;
        for (int i = 0; i < count; i++)
        {
            var row = table.Slice(4 + 24 * i, 24);
            if (BinaryPrimitives.ReadUInt16BigEndian(row[8..]) != port) continue;
            if (found || BinaryPrimitives.ReadUInt32LittleEndian(row) != 2 ||
                BinaryPrimitives.ReadUInt32BigEndian(row[4..]) != 0x7f000001 ||
                BinaryPrimitives.ReadUInt32LittleEndian(row[20..]) != pid) return false;
            found = true;
        }
        return found;
    }
}
