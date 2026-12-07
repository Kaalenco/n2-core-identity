using N2.Core.Identity.Services;

namespace N2.Core.Identity.UnitTests;

[TestClass]
public class UsingUtcDateTimeUtility {
    [TestMethod]
    public void ToUtc_UtcValue_ShouldReturnSameInstant() {
        var value = new DateTime(2030, 1, 1, 12, 0, 0, DateTimeKind.Utc);
        Assert.AreEqual(value, UtcDateTimeUtility.ToUtc(value));
        Assert.AreEqual(DateTimeKind.Utc, UtcDateTimeUtility.ToUtc(value).Kind);
    }

    [TestMethod]
    public void ToUtc_UnspecifiedValue_ShouldBeTakenAsUtc() {
        var value = new DateTime(2030, 1, 1, 12, 0, 0, DateTimeKind.Unspecified);
        var result = UtcDateTimeUtility.ToUtc(value);
        Assert.AreEqual(DateTimeKind.Utc, result.Kind);
        Assert.AreEqual(value.Ticks, result.Ticks);
    }

    [TestMethod]
    public void ToUtc_LocalValue_ShouldConvertToUniversalTime() {
        var value = new DateTime(2030, 6, 1, 12, 0, 0, DateTimeKind.Local);
        var result = UtcDateTimeUtility.ToUtc(value);
        Assert.AreEqual(DateTimeKind.Utc, result.Kind);
        Assert.AreEqual(value.ToUniversalTime(), result);
    }

    [TestMethod]
    public void ToUtc_NullValue_ShouldReturnNull() {
        Assert.IsNull(UtcDateTimeUtility.ToUtc((DateTime?)null));
    }
}
