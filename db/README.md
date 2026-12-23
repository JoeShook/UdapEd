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

## Tests

`_tests/UdapEd.Server.Tests` starts PostgreSQL and Flyway in containers, so it needs Docker.
