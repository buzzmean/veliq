using System.Text.Json;
using Veliq.Desktop;
using Xunit;

namespace Veliq.Tests;

public sealed class NativeObservationTests
{
    [Theory]
    [InlineData("DNS_ERROR", "DNS")]
    [InlineData("TLS_ALERT", "TLS")]
    [InlineData("CERTIFICATE_ERROR", "сертификат")]
    [InlineData("IO_ERROR_AFTER_EXCHANGE", "после двустороннего")]
    [InlineData("CLOSED_NO_REPLY", "без ответных данных")]
    [InlineData("AWAITING_BYTES", "пока нет")]
    [InlineData("EXCHANGE_ONLY", "Результат в приложении неизвестен")]
    public void ReadObservedStage(string signal, string text)
    {
        var json = $$$"""
            {"domain":"gemini.google.com","evidence":{"signal":"{{{signal}}}","application_state":"NOT_VERIFIED"}}
            """;
        var row = JsonSerializer.Deserialize<NativeBrowserRecord>(json, WireJson.Options)!.Connection();
        Assert.Contains(text, row.Outcome);
        Assert.DoesNotContain("PASS", row.Outcome);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("FUTURE_SIGNAL")]
    [InlineData("OPEN_FAILED")]
    [InlineData("DNS_ERROR")]
    public void PreserveTechnicalError(string? signal)
    {
        var r = new NativeBrowserRecord { FailureReason = "OPEN_FAILED",
            Evidence = signal is null ? null : new() { Signal = signal } };
        Assert.Contains("OPEN_FAILED", r.Connection().Outcome);
    }
}
