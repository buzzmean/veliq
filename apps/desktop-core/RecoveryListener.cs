using System.Net;
using System.Text.Json;

namespace Veliq.Desktop;

public static class RecoveryListener
{
    public static IPEndPoint? Parse(JsonElement reply)
    {
        if (reply.ValueKind != JsonValueKind.Object ||
            !reply.TryGetProperty("address", out var address) ||
            address.ValueKind != JsonValueKind.String ||
            address.GetString() is not string value ||
            !IPEndPoint.TryParse(value, out var endpoint) ||
            !IPAddress.Loopback.Equals(endpoint.Address) || endpoint.Port == 0)
            return null;

        return endpoint;
    }
}
