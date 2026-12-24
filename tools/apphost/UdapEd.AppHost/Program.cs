using UdapEd.AppHost;

// Runs UdapEd on a developer's Windows machine with its database: PostgreSQL in a container that is kept
// between runs, Flyway to bring its tables up to date from db/migration, then UdapEd.Server at its usual
// address, https://udaped.dev.localhost:7041.
//
// When the accounts server's source is beside this repository, it runs too and UdapEd has sign-in.
//
// It sits beside the other AppHosts on the same machine: by default its own PostgreSQL container, or the
// one they share when user secrets say so (see below).
// It is not part of UdapEd.sln. Without it, `dotnet run` in Server still works, with no database.

var builder = DistributedApplication.CreateBuilder(args);
var root = Path.GetFullPath(Path.Combine(builder.AppHostDirectory, "..", "..", ".."));

// PostgreSQL: a persistent container, created on first run or reused when one with the same name and spec is
// already there. Name, volume and image tag come from appsettings.json. To share the PostgreSQL another
// AppHost on this machine runs, give this AppHost the same values in its user secrets (UserSecretsId
// udaped-apphost): Postgres:ContainerName, Postgres:DataVolume, Postgres:AspireVersionVariable when the
// others stamp the container, Parameters:postgres-password and Resources:postgres:tcp:port. The resource is
// named "postgres" as in those AppHosts, so the container is described the same way and is not recreated.
// This AppHost starts no pgAdmin of its own: the databases show up in whichever one already looks at the
// shared container.
var pg = builder.Configuration.GetSection("Postgres");
var pgContainer = pg["ContainerName"] ?? "udaped-postgres";
var postgres = builder.AddPostgres("postgres")
    .WithImageTag(pg["ImageTag"] ?? "18.7")
    .WithContainerName(pgContainer)
    .WithDataVolume(pg["DataVolume"] ?? "udaped-postgres-data-18")
    .WithLifetime(ContainerLifetime.Persistent)
    .WithSharedAspireVersion(pgContainer, pg["AspireVersionVariable"])
    .WithMajorVersionUpgrade();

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
    .WithParentRelationship(udapedDb)
    .WaitFor(udapedDb);

// UdapEd itself, with its own launch profile (https://udaped.dev.localhost:7041).
var udaped = builder.AddDotnetProject("udaped", Path.Combine(root, "Server", "UdapEd.Server.csproj"))
    .WithReference(udapedDb, connectionName: "UdapEd")
    .WaitForCompletion(flyway);

// Sign-in. When the accounts server's source is on this machine it runs here too, with its own database in
// the same PostgreSQL container, and UdapEd signs people in with it. Its folder is LocalAccounts:Repository
// in appsettings.json, by default the folder "securedcontrols-accounts" beside this repository. Without that
// folder UdapEd starts as before, with no sign-in.
//
// There is one accounts server on a machine. When one already answers at its address (another AppHost
// started it, Sigyll's for example) this AppHost starts no second one and UdapEd signs people in with the
// one that is there. That one stops with the AppHost that started it; restart this AppHost afterwards and
// it starts its own.
var local = builder.Configuration.GetSection("LocalAccounts");
var authority = local["Authority"] ?? "https://accounts.dev.localhost:7300";
var accountsRoot = Path.GetFullPath(Path.Combine(root, local["Repository"] ?? Path.Combine("..", "securedcontrols-accounts")));
var accountsProject = Path.Combine(accountsRoot, "src", "Accounts.Server", "Accounts.Server.csproj");

if (AlreadyAnswers(authority))
{
    Console.WriteLine($"[udaped] An accounts server already answers at {authority}. UdapEd uses it; none is started here.");

    udaped
        .WithEnvironment("Accounts__Authority", authority)
        .WithEnvironment("Accounts__ClientId", local["ClientId"] ?? "udaped-local");
}
else if (File.Exists(accountsProject))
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
        .WithParentRelationship(accountsDb)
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

    // On this machine everything comes from one address, so the accounts server's per-address limits (five
    // new accounts an hour, for one) would stop ordinary work and repeated test runs. They are off unless
    // LocalAccounts:RateLimits is "on", for a run that proves the limits. Lockout after wrong passwords stays.
    if (!string.Equals(local["RateLimits"], "on", StringComparison.OrdinalIgnoreCase))
    {
        accounts.WithEnvironment("RateLimits__Enabled", "false");
    }

    // Mail on this machine: Mailpit takes what the accounts server sends (confirm your address, reset your
    // password) and shows it in a web inbox, http://localhost:8025; nothing leaves the machine. A persistent
    // container on fixed ports, described exactly as Sigyll's AppHost describes it (resource "mailpit", the
    // same name, image and ports), so whichever AppHost starts first creates it and the other reuses it.
    // Mail:Mode "none" in user secrets leaves the accounts server's own Smtp settings alone.
    var mail = builder.Configuration.GetSection("Mail");
    if (!string.Equals(mail["Mode"], "none", StringComparison.OrdinalIgnoreCase))
    {
        var smtpPort = int.TryParse(mail["SmtpPort"], out var smtp) ? smtp : 1025;
        var mailpit = builder.AddContainer("mailpit", "axllent/mailpit", mail["ImageTag"] ?? "v1.35.1")
            .WithContainerName(mail["ContainerName"] ?? "dev-mailpit")
            .WithLifetime(ContainerLifetime.Persistent)
            .WithEndpoint(port: smtpPort, targetPort: 1025, name: "smtp", scheme: "tcp", isProxied: false)
            .WithHttpEndpoint(port: int.TryParse(mail["InboxPort"], out var inbox) ? inbox : 8025, targetPort: 8025, name: "inbox", isProxied: false);

        accounts
            .WithEnvironment("Smtp__Host", "localhost")
            .WithEnvironment("Smtp__Port", smtpPort.ToString(System.Globalization.CultureInfo.InvariantCulture))
            .WithEnvironment("Smtp__UseTls", "false")
            .WithEnvironment("Smtp__From", mail["FromAddress"] ?? "accounts@accounts.dev.localhost")
            .WithEnvironment("Smtp__FromName", "SecuredControls (local)")
            .WaitFor(mailpit);
    }

    udaped
        .WithEnvironment("Accounts__Authority", authority)
        .WithEnvironment("Accounts__ClientId", local["ClientId"] ?? "udaped-local")
        .WaitFor(accounts);
}

builder.Build().Run();

// True when something accepts a connection on the address's port on this machine.
static bool AlreadyAnswers(string address)
{
    if (!Uri.TryCreate(address, UriKind.Absolute, out var uri))
    {
        return false;
    }

    try
    {
        using var client = new System.Net.Sockets.TcpClient();
        return client.ConnectAsync(System.Net.IPAddress.Loopback, uri.Port).Wait(TimeSpan.FromSeconds(1)) && client.Connected;
    }
    catch (Exception exception) when (exception is AggregateException or System.Net.Sockets.SocketException)
    {
        return false;
    }
}
