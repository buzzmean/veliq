using Xunit;
using Veliq.Desktop;

namespace Veliq.Tests;

public sealed class RelayLabelTests
{
    [Theory]
    [InlineData("VPS-FI", "\u0424\u0438\u043d\u043b\u044f\u043d\u0434\u0438\u044f")]
    [InlineData("F3-FI-01", "\u0424\u0438\u043d\u043b\u044f\u043d\u0434\u0438\u044f")]
    [InlineData("VPS-NL", "Нидерланды")]
    [InlineData("F3-NL-01", "Нидерланды")]
    [InlineData("VPS-DE", "Германия")]
    [InlineData("F3-DE-01", "Германия")]
    [InlineData("VPS-EXTRA", "VPS-EXTRA")]
    public void ShowsCountryWithoutMutatingTheId(string id, string label) => Assert.Equal(label, Text.Route(id));
}
