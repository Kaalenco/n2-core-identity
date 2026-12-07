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
- Date columns: Npgsql stores `DateTime` as `timestamp with time zone` and rejects values whose kind is
  not UTC. The library normalizes caller-supplied secret expirations to UTC; pass UTC values elsewhere.
- Case sensitivity: PostgreSQL compares strings case-sensitively. All lookups use the normalized
  (upper-case) columns, so identity lookups behave as on SQL Server; raw lookups on other text
  columns (for example tokens) are stricter than on SQL Server.
- Retry-on-failure is on by default. For the authentication context consider `maxRetryCount: 0`: a
  retried transient fault lengthens the existing-user login path relative to the unknown-user path.
- The factory suppresses EF Core's pending-model-changes check, because the neutral migration snapshot
  carries SQL Server annotations that the Npgsql model does not have. The migrations are verified by the
  PostgreSQL integration tests.
