# UdapEd's database

UdapEd can run with a PostgreSQL database. It is optional: with no `ConnectionStrings:UdapEd` setting, UdapEd
keeps everything in the browser, as it always has.

- `migration/` holds the Flyway scripts. They are the source of truth for the tables. The server never
  creates or changes tables.
- `V*__*.sql` scripts run once, in order. `R__runtime_grants.sql` runs again whenever its text changes; it
  gives the server's own login the right to read and write rows and nothing more. The login's name comes
  from the Flyway placeholder `runtimeLogin`.
- Flyway keeps its own record in the schema `flyway`.

## On a developer's machine

```
dotnet run --project tools/apphost/UdapEd.AppHost
```

starts PostgreSQL in a container that is kept between runs, runs Flyway, then starts UdapEd.Server with the
connection string. The AppHost is for Windows development only and is not part of `UdapEd.sln`.

By default the AppHost makes its own container, `udaped-postgres`. To use a PostgreSQL container other
AppHosts on the machine already share, give this AppHost the same values they use, in its user secrets
(`UserSecretsId` `udaped-apphost`): `Postgres:ContainerName`, `Postgres:DataVolume`,
`Postgres:AspireVersionVariable` when they stamp the container, `Parameters:postgres-password` and
`Resources:postgres:tcp:port`. Aspire then reuses the container instead of recreating it. The AppHost starts
no pgAdmin of its own; the databases `udaped` and `accounts` appear in the one that already looks at the
shared container.

When the accounts server's source is in the folder `securedcontrols-accounts` beside this repository, the
AppHost starts it too, at `https://accounts.dev.localhost:7300`, with its own database in the same container,
and UdapEd has sign-in. The first account is `admin@udaped.dev.localhost`, an administrator. Its setup
password is made on the first run and shown in the dashboard under Parameters as `accounts-setup-password`;
the first sign-in asks for a new one. The names are in the AppHost's `appsettings.json` under `LocalAccounts`.

The accounts server's emails (confirm your address, reset your password) go to Mailpit, a local inbox at
`http://localhost:8025`; nothing leaves the machine. The container, `dev-mailpit`, is the one Sigyll's AppHost
uses: whichever starts first creates it and the other reuses it.

The accounts server's per-address rate limits are off here, because on one machine everything comes from one
address. `LocalAccounts:RateLimits` = `on` in the AppHost's settings keeps them, for a run that proves them.

There is one accounts server on a machine. When another AppHost (Sigyll's, for example) has already started
it, this AppHost starts no second one and UdapEd signs people in with the one that is there. It stops with the
AppHost that started it; restart this AppHost afterwards and it starts its own.

## Tests

`_tests/UdapEd.Server.Tests` starts PostgreSQL and Flyway in containers, so it needs Docker.

## In production

The database is `udaped` on the Cloud SQL instance `udap-pg`. Nobody signs in to it with a password:

- The deploy workflow runs Flyway as the service account `udaped-migrate`, through the Cloud SQL proxy, before
  it deploys the image. That login owns the schemas.
- The server signs in as its own service account through a Cloud SQL proxy container beside it in the Cloud
  Run service. Its connection string is `Host=127.0.0.1;Port=5432;Database=udaped;Username=<login>;SSL Mode=Disable`.
- One-time grants, made as the instance's `postgres` user: `CONNECT, CREATE` on the database to the migration
  login, `CONNECT` to the server's login, and `CONNECT` taken away from `PUBLIC`.

### Private keys are not in the database

A table that records a key holds only `vault_reference`. The key itself is a version of a Secret Manager
secret, one secret for each kind of key. An operator makes each secret once, empty, and gives the server's
service account three roles on that secret alone: Secret Accessor, Secret Version Adder and Secret Version
Manager (to disable, enable and destroy a version). The server adds, reads and disables versions; for people's
own certificates it also enables the key of a certificate revoked before keys were kept, and destroys the key of
a certificate its owner deletes. It cannot make a secret.

| Kind of key | Setting | Name when the setting is left out |
|---|---|---|
| UdapEd's client key for Sigyll | `SigyllApi:KeySecret` | none: without it there is no vault |
| UdapEd's key for the accounts server | `Accounts:KeySecret` | `udaped-accounts-client-key` |
| The keys of people's own certificates (`account_certificate`) | `AccountCertificates:KeySecret` | `udaped-account-certificate-keys` |

A name without its project is looked for in the project of the Sigyll key's secret. On a developer's machine
the keys are files under the user's local application data instead, and none of this is needed.

`AccountCertificates:PublicOrigin` is the address a person's own certificate is named under. Both deploys set
it to the public address; on a developer's machine it is left out and the address in the browser is used.
