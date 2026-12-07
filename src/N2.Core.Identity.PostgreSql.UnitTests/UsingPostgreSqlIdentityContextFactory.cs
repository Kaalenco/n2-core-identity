using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;

using Microsoft.Extensions.DependencyInjection;

using Moq;

using N2.Core.Entity;
using N2.Core.Identity.Data;

using Npgsql.EntityFrameworkCore.PostgreSQL.Infrastructure.Internal;

// EF1001: NpgsqlOptionsExtension is internal API; it is the only way to assert the configured
// migrations history table and retry strategy without connecting to a database.
#pragma warning disable EF1001

namespace N2.Core.Identity.PostgreSql.UnitTests;

[TestClass]
public class UsingPostgreSqlIdentityContextFactory {
    private const string ConnectionName = "UserDbPostgreSqlTest";
    private const string ConnectionString = "Host=localhost;Database=n2identity;Username=test;Password=test";

    private static Mock<IConnectionStringService> BuildMock(string value = ConnectionString) {
        var mock = new Mock<IConnectionStringService>();
        mock.Setup(s => s.GetConnectionString(It.IsAny<string>())).Returns(value);
        return mock;
    }

    [TestMethod]
    public void Constructor_SqlServerProvider_ShouldThrowIdentityConfigurationException() {
        // Arrange
        var mock = new Mock<IConnectionStringService>();

        // Act & Assert
        var ex = Assert.ThrowsExactly<IdentityConfigurationException>(
            () => new PostgreSqlIdentityContextFactory(mock.Object, DatabaseProvider.SqlServer, ConnectionName));
        StringAssert.Contains(ex.Message, "PostgreSql");
        mock.Verify(s => s.GetConnectionString(It.IsAny<string>()), Times.Never);
    }

    [TestMethod]
    public void Constructor_RemovedMySqlProvider_ShouldThrowIdentityConfigurationException() {
        // Arrange: value 1 was DatabaseProvider.MySql before 2.0.0.
        const DatabaseProvider removedMySql = (DatabaseProvider)1;
        var mock = new Mock<IConnectionStringService>();

        // Act & Assert
        Assert.ThrowsExactly<IdentityConfigurationException>(
            () => new PostgreSqlIdentityContextFactory(mock.Object, removedMySql, ConnectionName));
    }

    [TestMethod]
    public async Task Create_NpgsqlProvider_ShouldConfigureNpgsqlProvider() {
        // Arrange
        var factory = new PostgreSqlIdentityContextFactory(BuildMock().Object, DatabaseProvider.PostgreSql, ConnectionName);

        // Act
        using var context = await factory.Create(DatabaseProvider.PostgreSql, ConnectionName, CancellationToken.None);

        // Assert
        var dbContext = (N2IdentityContext)context;
        Assert.AreEqual("Npgsql.EntityFrameworkCore.PostgreSQL", dbContext.Database.ProviderName);
    }

    [TestMethod]
    public async Task Create_NoArgsOverload_ShouldUseConfiguredProviderAndConnection() {
        // Arrange
        var factory = new PostgreSqlIdentityContextFactory(BuildMock().Object, DatabaseProvider.PostgreSql, ConnectionName);

        // Act
        using var context = await factory.Create(CancellationToken.None);

        // Assert
        Assert.AreEqual("Npgsql.EntityFrameworkCore.PostgreSQL", ((N2IdentityContext)context).Database.ProviderName);
    }

    [TestMethod]
    public async Task Create_ShouldResolveNamedConnectionString() {
        // Arrange
        var mock = BuildMock();
        var factory = new PostgreSqlIdentityContextFactory(mock.Object, DatabaseProvider.PostgreSql, ConnectionName);

        // Act
        using var context = await factory.Create(ConnectionName, CancellationToken.None);

        // Assert
        mock.Verify(s => s.GetConnectionString(ConnectionName), Times.Once);
    }

    [TestMethod]
    public async Task Create_MissingConnectionString_ShouldThrowInvalidOperationException() {
        // Arrange
        var factory = new PostgreSqlIdentityContextFactory(BuildMock(string.Empty).Object, DatabaseProvider.PostgreSql, ConnectionName);

        // Act & Assert
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(
            () => factory.Create(DatabaseProvider.PostgreSql, ConnectionName, CancellationToken.None));
    }

    [TestMethod]
    public async Task Create_CancelledToken_ShouldThrowOperationCanceledException() {
        // Arrange
        var factory = new PostgreSqlIdentityContextFactory(BuildMock().Object, DatabaseProvider.PostgreSql, ConnectionName);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        // Act & Assert
        await Assert.ThrowsExactlyAsync<OperationCanceledException>(
            () => factory.Create(cts.Token));
    }

    [TestMethod]
    public async Task Create_HistoryTableName_ShouldConfigureMigrationsHistoryTable() {
        // Arrange
        var factory = new PostgreSqlIdentityContextFactory(
            BuildMock().Object, DatabaseProvider.PostgreSql, ConnectionName, migrationsHistoryTable: "__EFMigrationsHistory_Identity");

        // Act
        using var context = await factory.Create(CancellationToken.None);

        // Assert
        var extension = GetNpgsqlOptionsExtension((N2IdentityContext)context);
        Assert.AreEqual("__EFMigrationsHistory_Identity", extension.MigrationsHistoryTableName);
    }

    [TestMethod]
    public async Task Create_DefaultSettings_ShouldEnableRetryOnFailureWithoutHistoryTable() {
        // Arrange
        var factory = new PostgreSqlIdentityContextFactory(BuildMock().Object, DatabaseProvider.PostgreSql, ConnectionName);

        // Act
        using var context = await factory.Create(CancellationToken.None);

        // Assert
        var extension = GetNpgsqlOptionsExtension((N2IdentityContext)context);
        Assert.IsNull(extension.MigrationsHistoryTableName);
        Assert.IsTrue(extension.ExecutionStrategyFactory is not null, "Retry-on-failure should be configured by default.");
    }

    [TestMethod]
    public async Task Create_ZeroRetries_ShouldNotConfigureRetryOnFailure() {
        // Arrange
        var factory = new PostgreSqlIdentityContextFactory(BuildMock().Object, DatabaseProvider.PostgreSql, ConnectionName, maxRetryCount: 0);

        // Act
        using var context = await factory.Create(CancellationToken.None);

        // Assert
        var extension = GetNpgsqlOptionsExtension((N2IdentityContext)context);
        Assert.IsNull(extension.ExecutionStrategyFactory);
    }

    [TestMethod]
    public void Constructor_NegativeRetryCount_ShouldThrowArgumentOutOfRangeException() {
        var mock = new Mock<IConnectionStringService>();
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(
            () => new PostgreSqlIdentityContextFactory(mock.Object, DatabaseProvider.PostgreSql, ConnectionName, maxRetryCount: -1));
    }

    [TestMethod]
    public void Constructor_NonPositiveRetryDelay_ShouldThrowArgumentOutOfRangeException() {
        var mock = new Mock<IConnectionStringService>();
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(
            () => new PostgreSqlIdentityContextFactory(mock.Object, DatabaseProvider.PostgreSql, ConnectionName, maxRetryDelay: TimeSpan.Zero));
    }

    private static NpgsqlOptionsExtension GetNpgsqlOptionsExtension(N2IdentityContext context) =>
        context.Database.GetService<IDbContextOptions>()
            .Extensions
            .OfType<NpgsqlOptionsExtension>()
            .Single();
}
