namespace N2.Core.Identity.Services;

/// <summary>
/// Normalizes caller-supplied timestamps to UTC. PostgreSQL (Npgsql) maps <see cref="DateTime"/>
/// to <c>timestamp with time zone</c> and rejects values whose kind is not UTC, while SQL Server
/// stores any kind silently. Normalizing here keeps both providers behaving the same.
/// </summary>
public static class UtcDateTimeUtility {
    /// <summary>
    /// Returns <paramref name="value"/> as a UTC value: unspecified kinds are taken to be UTC,
    /// local values are converted.
    /// </summary>
    public static DateTime ToUtc(DateTime value) => value.Kind switch {
        DateTimeKind.Utc => value,
        DateTimeKind.Local => value.ToUniversalTime(),
        _ => DateTime.SpecifyKind(value, DateTimeKind.Utc)
    };

    /// <summary>Nullable overload of <see cref="ToUtc(DateTime)"/>.</summary>
    public static DateTime? ToUtc(DateTime? value) => value.HasValue ? ToUtc(value.Value) : null;
}
