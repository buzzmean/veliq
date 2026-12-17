using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Veliq.Desktop;
using Xunit;

namespace Veliq.Tests;

public sealed class SessionProxyLaunchTests
{
    static NativeBrowserStatus Native() => JsonSerializer.Deserialize<NativeBrowserStatus>("""
        {"optimizing":true,"authority_transport":{"system_proxy_applied":true,
        "state":"AUTHORITY_REQUEST_OBSERVED","listeners":[
        {"role":"primary","listening":true,"address":"127.0.0.1:12345"}]}}
        """, WireJson.Options)!;

    [Fact]
    public void RequiresFreshPrimary()
    {
        var native = Native();
        var authority = native.AuthorityTransport;
        Assert.Equal(12345, SessionProxyLaunch.PrimaryPort(native));
        authority.Reason = "OWNER_PROXY_VERIFICATION_EXPIRED";
        Assert.Equal(0, SessionProxyLaunch.PrimaryPort(native));
        authority.Reason = "";
        authority.SystemProxyApplied = false;
        Assert.Equal(0, SessionProxyLaunch.PrimaryPort(native));
        authority.LocalListenerReady = true;
        authority.State = "LOCAL_LISTENER_UPTAKE_PENDING";
        Assert.Equal(12345, SessionProxyLaunch.PrimaryPort(native));
        authority.Reason = "UNVERIFIED";
        Assert.Equal(0, SessionProxyLaunch.PrimaryPort(native));
        authority.Reason = "";
        authority.Listeners = [..authority.Listeners, ..authority.Listeners];
        Assert.Equal(0, SessionProxyLaunch.PrimaryPort(native));
        authority.Listeners = [];
        Assert.Equal(0, SessionProxyLaunch.PrimaryPort(native));
    }

    [Theory]
    [InlineData("localhost:12345")]
    [InlineData("127.0.0.1:0")]
    [InlineData("127.0.0.1:65536")]
    [InlineData("127.0.0.1:2000/")]
    [InlineData("0.0.0.0:12345")]
    [InlineData("127.0.0.2:12345")]
    public void RejectsOtherEndpoints(string address)
    {
        var native = Native();
        native.AuthorityTransport.Listeners[0].Address = address;
        Assert.Equal(0, SessionProxyLaunch.PrimaryPort(native));
    }

    [Fact]
    public void ProxyIsChildOnly()
    {
        var parent = Environment.GetEnvironmentVariable("HTTPS_PROXY");
        var child = new ProcessStartInfo("client.exe") { UseShellExecute = false };
        child.Environment.Clear();
        Assert.True(SessionProxyLaunch.Configure(child, 12345));
        Assert.Single(child.Environment);
        Assert.Equal("http://127.0.0.1:12345", child.Environment["HTTPS_PROXY"]);
        Assert.False(SessionProxyLaunch.Configure(child, 12346));
        Assert.Equal(parent, Environment.GetEnvironmentVariable("HTTPS_PROXY"));
        Assert.Empty(child.ArgumentList);
    }

    [Theory]
    [InlineData("Https_Proxy")]
    [InlineData("http_proxy")]
    [InlineData("ALL_PROXY")]
    [InlineData("NO_PROXY")]
    [InlineData("WS_PROXY")]
    [InlineData("WSS_PROXY")]
    public void PreservesExclusionsAndExistingSettings(string key)
    {
        var child = new ProcessStartInfo("client.exe") { UseShellExecute = false };
        child.Environment.Clear();
        child.Environment.Add(key, "existing");
        Assert.False(SessionProxyLaunch.Configure(child, 12345));
        Assert.Equal("existing", Assert.Single(child.Environment).Value);
    }

    [Fact]
    public void RequiresOneLocalListenerWithMatchingPid()
    {
        byte[] row = [2,0,0,0,127,0,0,1,0x30,0x39,0,0,0,0,0,0,0,0,0,0,7,0,0,0];
        byte[] table = [1,0,0,0,..row];
        Assert.True(SessionProxyLaunch.Matches(table,7,12345));
        Assert.False(SessionProxyLaunch.Matches(table,8,12345));
        Assert.False(SessionProxyLaunch.Matches(table,7,12346));
        Assert.False(SessionProxyLaunch.Matches(table[..^1],7,12345));
        Assert.False(SessionProxyLaunch.Matches([2,0,0,0,..row,..row],7,12345));
        table[8] = 0;
        Assert.False(SessionProxyLaunch.Matches(table,7,12345));
    }

    [Fact]
    public void RefuseInactiveOrDemoService()
    {
        var s = new Snapshot { ServicePid = 7, Connected = true, Optimizing = true, RelayConnected = true };
        Assert.True(SessionProxyLaunch.Ready(s));
        s.Demo = true;
        Assert.False(SessionProxyLaunch.Ready(s));
        s.Demo = false;
        s.RelayConnected = false;
        Assert.False(SessionProxyLaunch.Ready(s));
        s.RelayConnected = true;
        s.ServicePid = 0;
        Assert.False(SessionProxyLaunch.Ready(s));
    }

    [Fact]
    public void CheckWindowsListenerOwner()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.False(SessionProxyLaunch.OwnedByService(7, 12345));
            return;
        }
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Assert.True(SessionProxyLaunch.OwnedByService((uint)Environment.ProcessId, port));
        Assert.False(SessionProxyLaunch.OwnedByService(uint.MaxValue, port));
    }
}
