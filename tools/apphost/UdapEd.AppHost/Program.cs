// Runs UdapEd on a developer's Windows machine with its database: PostgreSQL in a container that is kept
// between runs, Flyway to bring its tables up to date from db/migration, then UdapEd.Server at its usual
// address, https://udaped.dev.localhost:7041.
//
// It sits beside the other AppHosts on the same machine: its own container name, volume and ports.
// It is not part of UdapEd.sln. Without it, `dotnet run` in Server still works, with no database.

var builder = DistributedApplication.CreateBuilder(args);
var root = Path.GetFullPath(Path.Combine(builder.AppHostDirectory, "..", "..", ".."));

// PostgreSQL: a persistent container. Name, volume and image tag come from appsettings.json and can be
// overridden in user secrets. The password is generated on first run and kept in user secrets.
var pg = builder.Configuration.GetSection("Postgres");
var postgres = builder.AddPostgres("udaped-postgres")
    .WithImageTag(pg["ImageTag"] ?? "18.7")
    .WithContainerName(pg["ContainerName"] ?? "udaped-postgres")
    .WithDataVolume(pg["DataVolume"] ?? "udaped-postgres-data-18")
    .WithLifetime(ContainerLifetime.Persistent);

var udapedDb = postgres.AddDatabase("udaped-db", databaseName: "udaped");

// Tables (Flyway). The scripts in db/migration are the source of truth; the server never creates or changes
// tables. After adding a script, restart this resource.
var flyway = builder.AddContainer("udaped-flyway", "flyway/flyway", "11")
    .WithBindMount(Path.Combine(root, "db", "migration"), "/flyway/sql", isReadOnly: true)
    .WithEnvironment("FLYWAY_URL", $"jdbc:postgresql://{postgres.Resource.Name}:5432/udaped")
    .WithEnvironment("FLYWAY_USER", "postgres")
    .WithEnvironment(context => context.EnvironmentVariables["FLYWAY_PASSWORD"] = postgres.Resource.PasswordParameter)
    .WithEnvironment("FLYWAY_LOCATIONS", "filesystem:/flyway/sql")
    .WithEnvironment("FLYWAY_DEFAULT_SCHEMA", "flyway")
    // The server's production login does not exist here, so the grants script finds nothing to do.
    .WithEnvironment("FLYWAY_PLACEHOLDERS_RUNTIMELOGIN", "udaped-server-not-on-this-machine")
    .WithEnvironment("FLYWAY_CONNECT_RETRIES", "10")
    .WithArgs("migrate")
    .WaitFor(udapedDb);

// UdapEd itself, with its own launch profile (https://udaped.dev.localhost:7041).
builder.AddDotnetProject("udaped", Path.Combine(root, "Server", "UdapEd.Server.csproj"))
    .WithReference(udapedDb, connectionName: "UdapEd")
    .WaitForCompletion(flyway);

builder.Build().Run();
