# N2.Core.Identity.PostgreSql

PostgreSQL configuration for the identity data context of
[N2.Core.Identity](https://github.com/kaalenco/n2-core-identity). The identity tables are
provider-neutral (the core package generates provider-agnostic migrations), so the same
`N2IdentityContext` and the same migrations run on SQL Server and PostgreSQL.

## Usage

```csharp
IIdentityContextFactory factory = new PostgreSqlIdentityContextFactory(
    connectionStringService,        // IConnectionStringService
    DatabaseProvider.PostgreSql,
    "IdentityDb",                   // named connection string
    migrationsHistoryTable: "__EFMigrationsHistory_Identity"); // optional
```

- The factory resolves the named connection string through `IConnectionStringService`
  (N2.Core.Abstractions) and configures the Npgsql provider with retry-on-failure
  (5 retries, 30 s maximum delay by default; pass `maxRetryCount: 0` to disable).
- `migrationsHistoryTable` is optional; pass it when the identity context shares its
  database with another context that owns `__EFMigrationsHistory`.
- `DatabaseProvider.PostgreSql` is only accepted by this package: the factory inside
  N2.Core.Identity itself still configures SQL Server only.
