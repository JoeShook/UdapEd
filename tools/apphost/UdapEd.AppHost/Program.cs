// Runs UdapEd on a developer's Windows machine with its database: PostgreSQL in a container that is kept
// between runs, Flyway to bring its tables up to date from db/migration, then UdapEd.Server at its usual
// address, https://udaped.dev.localhost:7041.
//
// When the accounts server's source is beside this repository, it runs too and UdapEd has sign-in.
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
var udaped = builder.AddDotnetProject("udaped", Path.Combine(root, "Server", "UdapEd.Server.csproj"))
    .WithReference(udapedDb, connectionName: "UdapEd")
    .WaitForCompletion(flyway);

// Sign-in. When the accounts server's source is on this machine it runs here too, with its own database in
// the same PostgreSQL container, and UdapEd signs people in with it. Its folder is LocalAccounts:Repository
// in appsettings.json, by default the folder "securedcontrols-accounts" beside this repository. Without that
// folder UdapEd starts as before, with no sign-in.
var local = builder.Configuration.GetSection("LocalAccounts");
var accountsRoot = Path.GetFullPath(Path.Combine(root, local["Repository"] ?? Path.Combine("..", "securedcontrols-accounts")));
var accountsProject = Path.Combine(accountsRoot, "src", "Accounts.Server", "Accounts.Server.csproj");

if (File.Exists(accountsProject))
{
    var accountsDb = postgres.AddDatabase("accounts-db", databaseName: "accounts");

    var accountsFlyway = builder.AddContainer("accounts-flyway", "flyway/flyway", "11")
        .WithBindMount(Path.Combine(accountsRoot, "db", "migration"), "/flyway/sql", isReadOnly: true)
        .WithEnvironment("FLYWAY_URL", $"jdbc:postgresql://{postgres.Resource.Name}:5432/accounts")
        .WithEnvironment("FLYWAY_USER", "postgres")
        .WithEnvironment(context => context.EnvironmentVariables["FLYWAY_PASSWORD"] = postgres.Resource.PasswordParameter)
        .WithEnvironment("FLYWAY_LOCATIONS", "filesystem:/flyway/sql")
        .WithEnvironment("FLYWAY_DEFAULT_SCHEMA", "flyway")
        .WithEnvironment("FLYWAY_CONNECT_RETRIES", "10")
        .WithArgs("migrate")
        .WaitFor(accountsDb);

    // The first account on this machine, an administrator. Its setup password is made on the first run, kept
    // in user secrets and shown under Parameters in the dashboard; the first sign-in replaces it.
    var setupPassword = builder.AddParameter("accounts-setup-password",
        new GenerateParameterDefault { MinLength = 20, Special = false }, secret: true, persist: true);

    // The accounts server's own launch profile (https://accounts.dev.localhost:7300) and its development
    // settings, which already know UdapEd at this address as the app "udaped-local".
    var accounts = builder.AddDotnetProject("accounts", accountsProject)
        .WithReference(accountsDb, connectionName: "Accounts")
        .WithEnvironment("Accounts__BootstrapAdmin__Email", local["AdminEmail"] ?? "admin@udaped.dev.localhost")
        .WithEnvironment("Accounts__BootstrapAdmin__Password", setupPassword)
        .WaitForCompletion(accountsFlyway);

    udaped
        .WithEnvironment("Accounts__Authority", local["Authority"] ?? "https://accounts.dev.localhost:7300")
        .WithEnvironment("Accounts__ClientId", local["ClientId"] ?? "udaped-local")
        .WaitFor(accounts);
}

builder.Build().Run();
