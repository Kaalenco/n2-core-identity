using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;

using N2.Core.Identity.Data;

namespace N2.Core.Identity.UnitTests;

/// <summary>
/// Guards the provider neutrality of the shipped migrations: any explicit SQL Server column type
/// or index filter makes the migration fail (or misbehave) on PostgreSQL.
/// </summary>
[TestClass]
public class UsingProviderNeutralMigrations {
    private static IEnumerable<Migration> AllMigrations() =>
        typeof(N2IdentityContext).Assembly.GetTypes()
            .Where(t => typeof(Migration).IsAssignableFrom(t) && !t.IsAbstract)
            .Select(t => (Migration)Activator.CreateInstance(t)!);

    private static IEnumerable<string?> ColumnTypes(IEnumerable<MigrationOperation> operations) {
        foreach (var op in operations) {
            switch (op) {
                case CreateTableOperation create:
                    foreach (var column in create.Columns) {
                        yield return column.ColumnType;
                    }
                    break;
                case AddColumnOperation add:
                    yield return add.ColumnType;
                    break;
                case AlterColumnOperation alter:
                    yield return alter.ColumnType;
                    yield return alter.OldColumn.ColumnType;
                    break;
            }
        }
    }

    [TestMethod]
    public void Migrations_ShouldFindAtLeastOneMigration() {
        Assert.IsTrue(AllMigrations().Any());
    }

    [TestMethod]
    public void Migrations_ShouldNotCarryExplicitColumnTypes() {
        foreach (var migration in AllMigrations()) {
            var types = ColumnTypes(migration.UpOperations).Concat(ColumnTypes(migration.DownOperations));
            var explicitTypes = types.Where(t => t is not null).ToList();
            Assert.AreEqual(0, explicitTypes.Count,
                $"{migration.GetType().Name} has explicit column types: {string.Join(", ", explicitTypes)}");
        }
    }

    [TestMethod]
    public void Migrations_ShouldNotCarryIndexFilters() {
        foreach (var migration in AllMigrations()) {
            var filters = migration.UpOperations.Concat(migration.DownOperations)
                .OfType<CreateIndexOperation>()
                .Where(i => i.Filter is not null)
                .Select(i => i.Name)
                .ToList();
            Assert.AreEqual(0, filters.Count,
                $"{migration.GetType().Name} has filtered indexes: {string.Join(", ", filters)}");
        }
    }
}
