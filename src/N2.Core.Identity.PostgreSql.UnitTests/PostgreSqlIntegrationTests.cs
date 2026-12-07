using Microsoft.EntityFrameworkCore;

using Microsoft.Extensions.Configuration;

using Moq;

using N2.Core.Entity;
using N2.Core.Identity.Data;

using Npgsql;

using System.Diagnostics.CodeAnalysis;

namespace N2.Core.Identity.PostgreSql.UnitTests;

/// <summary>
/// Integration tests (WO-02): proves the provider-neutral migrations of N2.Core.Identity apply
/// cleanly on PostgreSQL and that the identity round trip works over the Npgsql provider.
/// </summary>
/// <remarks>
/// Requires <c>ConnectionStrings:UserDbPostgreSqlTest</c> in user secrets
/// (secrets ID <c>N2-Core-PostgreSql-7a1c2f4e-93b5-4f6a-8c2d-1e9b0a4d5f6c</c>) or the
/// <c>ConnectionStrings__UserDbPostgreSqlTest</c> environment variable. The connection string
/// must point at a dedicated test database; the test creates that database when it is missing
/// and runs the migrations into it. It never drops the database.
/// </remarks>
[TestCategory("Integration")]
[TestCategory("Integration.PostgreSql")]
[TestClass]
public class PostgreSqlIntegrationTests {
    private const string ConnectionName = "UserDbPostgreSqlTest";
    private const string HistoryTableName = "__EFMigrationsHistory_Identity";

    private static string? ResolveConnectionString() {
        var configuration = new ConfigurationBuilder()
            .AddUserSecrets<PostgreSqlIntegrationTests>()
            .AddEnvironmentVariables()   // local runs and manual CI jobs inject ConnectionStrings__UserDbPostgreSqlTest
            .Build();
        return configuration.GetConnectionString(ConnectionName);
    }

    /// <summary>Creates the target database when it does not exist yet (Npgsql error 3D000).</summary>
    /// <remarks>
    /// CA2100 suppressed: <c>CREATE DATABASE</c> accepts no parameters, so the database identifier
    /// must be interpolated. It is validated against <c>\A[A-Za-z0-9_]+\z</c> and quoted first, and it
    /// comes from the operator's connection string, never from end-user input.
    /// </remarks>
    [SuppressMessage("Security", "CA2100:Review if the query string passed to 'NpgsqlCommand.CommandText' accepts any user input", Justification = "CREATE DATABASE takes no parameters; the identifier is validated and quoted, and comes from operator configuration.")]
    private static async Task EnsureDatabaseExistsAsync(string connectionString) {
        var builder = new NpgsqlConnectionStringBuilder(connectionString);
        try {
            await using var probe = new NpgsqlConnection(builder.ConnectionString);
            await probe.OpenAsync();
            return;
        } catch (PostgresException ex) when (ex.SqlState == "3D000") {
            // fall through: database missing, create it on the maintenance database
        }

        var databaseName = builder.Database ?? throw new InvalidOperationException(
            "The connection string must name a database.");
        if (!System.Text.RegularExpressions.Regex.IsMatch(databaseName, @"\A[A-Za-z0-9_]+\z")) {
            throw new InvalidOperationException(
                $"Test database name '{databaseName}' contains characters outside [A-Za-z0-9_]; refusing to interpolate it into CREATE DATABASE.");
        }
        var databaseNameInvariant = databaseName;
        builder.Database = "postgres";
        await using var maintenance = new NpgsqlConnection(builder.ConnectionString);
        await maintenance.OpenAsync();
        await using var command = maintenance.CreateCommand();
        // CA2100: CREATE DATABASE accepts no parameters, so the (validated, quoted) identifier must be
        // interpolated. The name comes from the operator's connection string, never from end-user input.
#pragma warning disable CA2100
        command.CommandText = $"CREATE DATABASE \"{databaseNameInvariant}\"";
#pragma warning restore CA2100
        await command.ExecuteNonQueryAsync();
    }

    private static async Task<N2IdentityContext> CreateContextAsync() {
        var connectionString = ResolveConnectionString();
        Assert.IsFalse(string.IsNullOrEmpty(connectionString),
            $"Set ConnectionStrings:{ConnectionName} (user secrets or ConnectionStrings__{ConnectionName}) to run the PostgreSQL integration tests.");
        var builder = new NpgsqlConnectionStringBuilder(connectionString);
        Assert.IsFalse(string.IsNullOrEmpty(builder.Database),
            "The connection string must name a dedicated test database.");

        await EnsureDatabaseExistsAsync(connectionString);

        var mock = new Mock<IConnectionStringService>();
        mock.Setup(s => s.GetConnectionString(It.IsAny<string>())).Returns(connectionString);
        var factory = new PostgreSqlIdentityContextFactory(
            mock.Object, DatabaseProvider.PostgreSql, ConnectionName, migrationsHistoryTable: HistoryTableName);
        return (N2IdentityContext)await factory.Create(CancellationToken.None);
    }

    [TestMethod]
    public async Task MigrateAsync_NeutralMigrations_ShouldApplyOnPostgreSql() {
        // Arrange + Act
        using var context = await CreateContextAsync();
        await context.Database.MigrateAsync();

        // Assert: the migrations applied and none are pending.
        var pending = (await context.Database.GetPendingMigrationsAsync()).ToList();
        Assert.AreEqual(0, pending.Count,
            $"Unexpected pending migrations: {string.Join(", ", pending)}");

        // Assert: the separate history table was used, not __EFMigrationsHistory.
        var connection = context.Database.GetDbConnection();
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT COUNT(*) FROM information_schema.tables WHERE table_name = '{HistoryTableName}'";
        if (connection.State != System.Data.ConnectionState.Open) {
            await connection.OpenAsync();
        }
        var historyTables = Convert.ToInt32(await command.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
        Assert.AreEqual(1, historyTables, $"The history table {HistoryTableName} should exist after migrating.");
    }

    [TestMethod]
    public async Task ApplicationUserAdd_NewUser_ShouldPersistAndBeRetrievable() {
        // Arrange
        using var context = await CreateContextAsync();
        await context.Database.MigrateAsync();
        var userId = Guid.NewGuid();
        var uniqueName = $"pgintg_{userId:N}";
        var user = new ApplicationUser {
            Id = userId,
            UserName = uniqueName,
            NormalizedUserName = uniqueName.ToUpperInvariant(),
            Email = $"{uniqueName}@test.com",
            NormalizedEmail = uniqueName.ToUpperInvariant() + "@TEST.COM",
            SecurityStamp = Guid.NewGuid().ToString()
        };

        // Act
        var count = await context.UserAdd(user, CancellationToken.None);
        var retrieved = await context.UserFindRecord(userId, CancellationToken.None);

        // Assert
        Assert.IsTrue(count > 0, "SaveChanges should report at least one row affected.");
        Assert.IsNotNull(retrieved, "The user should be retrievable after the insert.");
        Assert.AreEqual(uniqueName, retrieved.UserName);
    }

    private static async Task<Guid> AddUserAsync(N2IdentityContext context) {
        var userId = Guid.NewGuid();
        var uniqueName = $"pgintg_{userId:N}";
        var user = new ApplicationUser {
            Id = userId,
            UserName = uniqueName,
            NormalizedUserName = uniqueName.ToUpperInvariant(),
            Email = $"{uniqueName}@test.com",
            NormalizedEmail = uniqueName.ToUpperInvariant() + "@TEST.COM",
            SecurityStamp = Guid.NewGuid().ToString()
        };
        await context.UserAdd(user, CancellationToken.None);
        return userId;
    }

    [TestMethod]
    public async Task ClaimTables_IdColumns_ShouldBeIdentityColumns() {
        using var context = await CreateContextAsync();
        await context.Database.MigrateAsync();

        var connection = context.Database.GetDbConnection();
        if (connection.State != System.Data.ConnectionState.Open) {
            await connection.OpenAsync();
        }
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT COUNT(*) FROM information_schema.columns " +
            "WHERE table_schema = current_schema() AND column_name = 'Id' AND is_identity = 'YES' " +
            "AND table_name IN ('AspNetRoleClaims', 'AspNetUserClaims')";
        var identityColumns = Convert.ToInt32(await command.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
        Assert.AreEqual(2, identityColumns);
    }

    [TestMethod]
    public async Task UserClaimAdd_NewClaim_ShouldGenerateKey() {
        using var context = await CreateContextAsync();
        await context.Database.MigrateAsync();
        var userId = await AddUserAsync(context);

        var claim = new Microsoft.AspNetCore.Identity.IdentityUserClaim<Guid> { UserId = userId, ClaimType = "n2:test", ClaimValue = "1" };
        context.UserClaims.Add(claim);
        await context.SaveChangesAsync();

        Assert.IsTrue(claim.Id > 0, "The database should generate the claim key.");
    }

    [TestMethod]
    public async Task RoleClaimAdd_NewClaim_ShouldGenerateKey() {
        using var context = await CreateContextAsync();
        await context.Database.MigrateAsync();
        var roleName = $"pgrole_{Guid.NewGuid():N}";
        var role = new ApplicationRole { Id = Guid.NewGuid(), Name = roleName, NormalizedName = roleName.ToUpperInvariant() };
        context.Roles.Add(role);
        await context.SaveChangesAsync();

        var claim = new Microsoft.AspNetCore.Identity.IdentityRoleClaim<Guid> { RoleId = role.Id, ClaimType = "n2:test", ClaimValue = "1" };
        context.RoleClaims.Add(claim);
        await context.SaveChangesAsync();

        Assert.IsTrue(claim.Id > 0, "The database should generate the claim key.");
    }

    [TestMethod]
    public async Task RefreshTokenAdd_LongSecurityStamp_ShouldPersist() {
        using var context = await CreateContextAsync();
        await context.Database.MigrateAsync();
        var userId = await AddUserAsync(context);
        var token = new ApplicationRefreshToken {
            ApplicationUserId = userId,
            Token = Convert.ToBase64String(Guid.NewGuid().ToByteArray()) + Guid.NewGuid().ToString("N"),
            SecurityStamp = new string('s', 128),
            ExpiresAt = DateTime.UtcNow.AddDays(1)
        };

        context.RefreshTokens.Add(token);
        var saved = await context.SaveChangesAsync();

        Assert.IsTrue(saved > 0);
    }

    [TestMethod]
    public async Task UserFindRecord_NormalizedName_ShouldFindUser() {
        using var context = await CreateContextAsync();
        await context.Database.MigrateAsync();
        var userId = await AddUserAsync(context);
        var normalized = $"pgintg_{userId:N}".ToUpperInvariant();

        var found = await context.UserFindRecord(normalized, CancellationToken.None);

        Assert.IsNotNull(found);
        Assert.AreEqual(userId, found.Id);
    }
}
