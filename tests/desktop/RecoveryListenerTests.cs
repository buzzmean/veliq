using System.Text.Json;
using Veliq.Desktop;
using Xunit;

namespace Veliq.Tests;

public class RecoveryListenerTests
{
    [Theory]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("""{"address":null}""")]
    [InlineData("""{"address":123}""")]
    [InlineData("""{"address":""}""")]
    [InlineData("""{"address":"invalid"}""")]
    [InlineData("""{"address":"127.0.0.1:0"}""")]
    [InlineData("""{"address":"192.0.2.1:443"}""")]
    public void RejectsInvalidReply(string json)
    {
        using var doc = JsonDocument.Parse(json);
        Assert.Null(RecoveryListener.Parse(doc.RootElement));
    }

    [Fact]
    public void AcceptsLoopbackListener()
    {
        using var doc = JsonDocument.Parse("""{"address":"127.0.0.1:12345"}""");
        Assert.Equal(12345, RecoveryListener.Parse(doc.RootElement)?.Port);
    }
}
