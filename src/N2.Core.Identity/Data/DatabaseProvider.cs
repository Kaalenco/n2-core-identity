namespace N2.Core.Identity.Data;

// CA1027 (FlagsAttribute) is a false positive: the values skip 1 on purpose -- 1 was the removed
// MySql value, and it must keep throwing so a stale pre-2.0.0 configuration is never silently
// reinterpreted as PostgreSQL.
#pragma warning disable CA1027

/// <summary>
/// Specifies the database provider to use when creating an identity context.
/// </summary>
/// <remarks>
/// Since 2.0.0 the <c>N2.Core.Identity</c> package itself only configures SQL Server. The
/// former <c>MySql</c> value (1) was removed; passing it, or any other undefined value,
/// throws <see cref="IdentityConfigurationException"/>. MySQL support is planned as a
/// separate package (N2.Core.Identity.MySql) once a stable EF Core 10 MySQL provider exists.
/// Since 3.0.3, PostgreSQL is supported through the separate N2.Core.Identity.PostgreSql
/// package, which implements <see cref="IIdentityContextFactory"/> for
/// <see cref="PostgreSql"/>; the factory in this package still rejects the value.
/// </remarks>
public enum DatabaseProvider {
    /// <summary>Microsoft SQL Server database provider.</summary>
    SqlServer = 0,

    /// <summary>
    /// PostgreSQL database provider. Configure it with the factory from the
    /// N2.Core.Identity.PostgreSql package; the factory in the N2.Core.Identity package
    /// throws <see cref="IdentityConfigurationException"/> for this value.
    /// </summary>
    PostgreSql = 2
}
