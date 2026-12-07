using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Logging.Abstractions;

using N2.Core.Entity;
using N2.Core.Identity.Data;

namespace N2.Core.Identity.PostgreSql;

/// <summary>
/// Creates <see cref="N2IdentityContext"/> instances on PostgreSQL (Npgsql) through a named
/// connection string. The identity tables of N2.Core.Identity are provider-neutral by design
/// (see <c>ProviderAgnosticDesignTimeServices</c> in the core package), so the same
/// <see cref="N2IdentityContext"/> and the same migrations run on both providers.
/// </summary>
public class PostgreSqlIdentityContextFactory : IIdentityContextFactory {
    /// <summary>Default number of transient-fault retries.</summary>
    public const int DefaultMaxRetryCount = 5;

    /// <summary>Default maximum delay between transient-fault retries.</summary>
    public static readonly TimeSpan DefaultMaxRetryDelay = TimeSpan.FromSeconds(30);

    private readonly IConnectionStringService settingService;
    private readonly DatabaseProvider defaultProvider;
    private readonly string defaultConnectionName;
    private readonly string? migrationsHistoryTable;
    private readonly int maxRetryCount;
    private readonly TimeSpan maxRetryDelay;

    /// <summary>
    /// Initializes a new instance of the <see cref="PostgreSqlIdentityContextFactory"/> class.
    /// </summary>
    /// <param name="settingService">Resolves the named connection string.</param>
    /// <param name="defaultProvider">Must be <see cref="DatabaseProvider.PostgreSql"/>.</param>
    /// <param name="defaultConnectionName">Connection name used by the overloads without an explicit name.</param>
    /// <param name="migrationsHistoryTable">
    /// Optional name of a separate migrations history table, for when the identity context shares
    /// its database with another context (defaults to EF Core's <c>__EFMigrationsHistory</c>).
    /// </param>
    /// <param name="maxRetryCount">Transient-fault retries; set to 0 to disable retry-on-failure.</param>
    /// <param name="maxRetryDelay">Maximum delay between retries; defaults to 30 seconds.</param>
    public PostgreSqlIdentityContextFactory(
        IConnectionStringService settingService,
        DatabaseProvider defaultProvider,
        string defaultConnectionName,
        string? migrationsHistoryTable = null,
        int maxRetryCount = DefaultMaxRetryCount,
        TimeSpan? maxRetryDelay = null) {
        EnsureSupported(defaultProvider);
        ArgumentOutOfRangeException.ThrowIfNegative(maxRetryCount);
        if (maxRetryDelay is { } delay && delay <= TimeSpan.Zero) {
            throw new ArgumentOutOfRangeException(nameof(maxRetryDelay), maxRetryDelay, "The retry delay must be greater than zero.");
        }
        this.settingService = settingService;
        this.defaultProvider = defaultProvider;
        this.defaultConnectionName = defaultConnectionName;
        this.migrationsHistoryTable = migrationsHistoryTable;
        this.maxRetryCount = maxRetryCount;
        this.maxRetryDelay = maxRetryDelay ?? DefaultMaxRetryDelay;
    }

    /// <inheritdoc/>
    public Task<IIdentityContext> Create(CancellationToken cancellationToken) => Create(defaultProvider, defaultConnectionName, cancellationToken);

    /// <inheritdoc/>
    public Task<IIdentityContext> Create(string connectionName, CancellationToken cancellationToken) => Create(defaultProvider, connectionName, cancellationToken);

    /// <inheritdoc/>
    public Task<IIdentityContext> Create(DatabaseProvider provider, CancellationToken cancellationToken) => Create(provider, defaultConnectionName, cancellationToken);

    /// <inheritdoc/>
    public Task<IIdentityContext> Create(DatabaseProvider provider, string connectionName, CancellationToken cancellationToken) {
        cancellationToken.ThrowIfCancellationRequested();
        EnsureSupported(provider);
        var connectionString = settingService.GetConnectionString(connectionName);
        if (string.IsNullOrEmpty(connectionString)) {
            throw new InvalidOperationException($"Connection string '{connectionName}' not found.");
        }
        DbContextOptionsBuilder<N2IdentityContext> optionsBuilder = new();
        // The neutral migration snapshot carries SQL Server annotations (identity columns, index
        // filters) that the Npgsql model does not have, so EF's pending-model-changes check would
        // always fire on PostgreSQL. The migrations are validated by the integration tests instead.
        optionsBuilder.ConfigureWarnings(w => w.Ignore(RelationalEventId.PendingModelChangesWarning));
        optionsBuilder.UseNpgsql(connectionString, npgsqlOptions => {
            if (!string.IsNullOrEmpty(migrationsHistoryTable)) {
                npgsqlOptions.MigrationsHistoryTable(migrationsHistoryTable);
            }
            if (maxRetryCount > 0) {
                npgsqlOptions.EnableRetryOnFailure(maxRetryCount, maxRetryDelay, null);
            }
        });
        N2IdentityContext result = new(optionsBuilder.Options, NullLogger<N2IdentityContext>.Instance);
        return Task.FromResult<IIdentityContext>(result);
    }

    /// <summary>
    /// Returns <paramref name="provider"/> when it is supported; throws otherwise.
    /// </summary>
    /// <exception cref="IdentityConfigurationException">The provider is not PostgreSQL.</exception>
    private static DatabaseProvider EnsureSupported(DatabaseProvider provider) =>
        provider == DatabaseProvider.PostgreSql
            ? provider
            : throw new IdentityConfigurationException(
                $"Database provider value '{(int)provider}' is not supported by N2.Core.Identity.PostgreSql. " +
                $"Only '{nameof(DatabaseProvider.PostgreSql)}' is supported here; use the N2.Core.Identity package " +
                $"for '{nameof(DatabaseProvider.SqlServer)}' (and N2.Core.Identity.MySql, when it exists, for MySQL).");
}
