#Requires -Version 7.4
<#
.SYNOPSIS
    Runs UdapEd's tests against a real, throwaway Sigyll: its admin application, its portal and its CA, with real certificates.

.DESCRIPTION
    Nobody has to do anything while it runs. "test" (the default) builds Sigyll from a checkout, starts it on a
    PostgreSQL container of its own, sets it up, runs the tests in _tests/UdapEd.Server.Tests that need it, and
    removes all of it again. "up" and "down" do the two ends apart, to run the tests more than once in between.

    Sigyll is set up with its own services by tools/sigyll-e2e/Setup, not through its pages: a trust domain with
    a root and an issuing CA, a client profile, a recipe with good and bad certificates. The test then has
    UdapEd's key registered as an app of the portal, the same way.

    Everything listens on this machine only, on ports that are free at the time. Nothing here uses or changes
    another Sigyll, UdapEd or database on this machine: the container is named udaped-sigyll-e2e-pg, keeps its
    data in memory, and all other files are in one folder that "down" deletes.

    It needs Docker, the .NET SDK, and the ASP.NET Core development certificate trusted (dotnet dev-certs https --trust).

.PARAMETER Action
    test, up or down.

.PARAMETER SigyllRepo
    The Sigyll checkout to build, 1.73.0 or later. Its files are not changed: the build goes to UdapEd's .claude-art folder.

.EXAMPLE
    ./tools/sigyll-e2e/sigyll-e2e.ps1 -SigyllRepo C:\Source\worktrees\Sigyll\udaped-e2e

.EXAMPLE
    ./tools/sigyll-e2e/sigyll-e2e.ps1 up -SigyllRepo C:\Source\worktrees\Sigyll\udaped-e2e
    ./tools/sigyll-e2e/sigyll-e2e.ps1 down
#>
[CmdletBinding()]
param(
    [ValidateSet('test', 'up', 'down')]
    [string] $Action = 'test',
    [string] $SigyllRepo = $env:SIGYLL_REPO,
    [string] $Lab = (Join-Path ([IO.Path]::GetTempPath()) 'udaped-sigyll-e2e')
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

$repo = (Resolve-Path "$PSScriptRoot/../..").Path
$artifacts = Join-Path $repo '.claude-art'
$bin = Join-Path $artifacts 'sigyll/bin'
$container = 'udaped-sigyll-e2e-pg'
$processFile = Join-Path $Lab 'processes.json'

function Get-FreePort([int] $Count) {
    # All are held at once, so that no two are the same.
    $listeners = 1..$Count | ForEach-Object { [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0) }
    $listeners | ForEach-Object { $_.Start() }
    $listeners | ForEach-Object { $_.LocalEndpoint.Port }
    $listeners | ForEach-Object { $_.Stop() }
}

function New-Secret([int] $Bytes = 32) {
    [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes($Bytes))
}

function Wait-Until([string] $What, [scriptblock] $Ready, [int] $Seconds = 90) {
    $end = (Get-Date).AddSeconds($Seconds)
    while (-not (& $Ready)) {
        if ((Get-Date) -gt $end) { throw "$What did not get ready in $Seconds seconds. Its log is in $Lab." }
        Start-Sleep -Milliseconds 500
    }
}

function Start-Application([string] $Name, [string] $Url, [hashtable] $Environment, [string[]] $Arguments = @()) {
    # Production, as Sigyll's own integration tests run it: Development would read this machine's user secrets.
    $settings = $Environment + @{ ASPNETCORE_URLS = $Url }
    $settings.ASPNETCORE_ENVIRONMENT = 'Production'
    $process = Start-Process dotnet -ArgumentList (@("`"$bin/$Name/release/$Name.dll`"") + $Arguments) `
        -WorkingDirectory (Join-Path $SigyllRepo $Name) -Environment $settings -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $Lab "$Name.log") -RedirectStandardError (Join-Path $Lab "$Name.err.log")

    $started = @(if (Test-Path $processFile) { Get-Content $processFile -Raw | ConvertFrom-Json })
    $started += @{ id = $process.Id; startTicks = $process.StartTime.ToUniversalTime().Ticks.ToString(); name = $Name }
    ConvertTo-Json @($started) | Set-Content $processFile

    Wait-Until $Name {
        if ($process.HasExited) { throw "$Name stopped while it was starting. Its log is in $Lab." }
        try { $null = Invoke-WebRequest $Url -SkipHttpErrorCheck -MaximumRedirection 0 -ErrorAction SilentlyContinue; $true } catch { $false }
    }
}

function Invoke-Setup([string] $Command) {
    dotnet "$bin/SigyllE2E.Setup/release/SigyllE2E.Setup.dll" $Command $Lab
}

function Stop-Sigyll {
    if (Test-Path $processFile) {
        foreach ($started in Get-Content $processFile -Raw | ConvertFrom-Json) {
            $process = Get-Process -Id $started.id -ErrorAction Ignore
            # A number can belong to another program by now; the time it started tells.
            if ($process -and $process.StartTime.ToUniversalTime().Ticks.ToString() -eq $started.startTicks) {
                Stop-Process -InputObject $process -Force
                $process.WaitForExit()
            }
        }
    }

    if (docker ps --all --quiet --filter "name=^$container`$") { $null = docker rm --force --volumes $container }

    # Only a folder this script made.
    if (Test-Path (Join-Path $Lab 'settings.json')) { Remove-Item $Lab -Recurse -Force }
}

function Start-Sigyll {
    if (-not $SigyllRepo) { throw 'Name the Sigyll checkout to run: -SigyllRepo, or the variable SIGYLL_REPO.' }
    $script:SigyllRepo = (Resolve-Path $SigyllRepo).Path

    Write-Host "Building Sigyll from $SigyllRepo"
    $build = @('--configuration', 'Release', '--artifacts-path', (Join-Path $artifacts 'sigyll'), '--verbosity', 'quiet', '-nologo', '-clp:ErrorsOnly;NoSummary')
    foreach ($project in 'Sigyll', 'Sigyll.Portal', 'Sigyll.Certificate.Server') {
        dotnet build "$SigyllRepo/$project/$project.csproj" @build
    }
    dotnet build "$PSScriptRoot/Setup/SigyllE2E.Setup.csproj" "-p:SigyllRepo=$SigyllRepo" @build

    Stop-Sigyll
    if ((Test-Path $Lab) -and (Get-ChildItem $Lab -Force)) { throw "$Lab holds files this script did not make. Choose another folder with -Lab." }
    $published = (New-Item -ItemType Directory -Force (Join-Path $Lab 'published')).FullName

    $adminPort, $portalPort, $publishPort, $databasePort = Get-FreePort 4
    $adminUrl = "https://localhost:$adminPort"
    $portalUrl = "https://localhost:$portalPort"
    $publishUrl = "http://localhost:$publishPort"
    $password = New-Secret
    $masterKey = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    $database = "Host=127.0.0.1;Port=$databasePort;Username=postgres;Password=$password;Database="
    # The portal signs its calls to the CA with this key; the two share no secret.
    $callKey = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256'))

    $portalEnvironment = @{
        ASPNETCORE_ENVIRONMENT          = 'Production'
        ConnectionStrings__PortalDb     = "${database}portal"
        KeyProtection__MasterKey        = $masterKey
        Portal__CaBaseUrl               = $adminUrl
        Portal__CaCall__PrivateKey      = $callKey.ExportPkcs8PrivateKeyPem()
        Portal__CaCall__SignedOnly      = 'true'
        Auth__Provider__RefreshSeconds  = '0'
    }

    @{
        sigyllRepo = $SigyllRepo; sigyllDb = "${database}sigil"; portalDb = "${database}portal"; portalUrl = $portalUrl
        publishUrl = $publishUrl; publishFolder = $published; masterKey = $masterKey; portalEnvironment = $portalEnvironment
    } | ConvertTo-Json | Set-Content (Join-Path $Lab 'settings.json')

    Write-Host 'Starting PostgreSQL'
    $env:POSTGRES_PASSWORD = $password
    try {
        $null = docker run --detach --rm --name $container --env POSTGRES_PASSWORD --tmpfs /var/lib/postgresql `
            --publish "127.0.0.1:${databasePort}:5432" postgres:18
    }
    finally { Remove-Item Env:POSTGRES_PASSWORD }
    # The image starts the server once to set it up, on its socket only, and then again for good.
    Wait-Until 'PostgreSQL' { $PSNativeCommandUseErrorActionPreference = $false; docker exec $container pg_isready --quiet --host 127.0.0.1; $LASTEXITCODE -eq 0 }
    Invoke-Setup schema

    Write-Host "Starting Sigyll: admin $adminUrl, portal $portalUrl, published files $publishUrl"
    Start-Application 'Sigyll' $adminUrl @{
        ConnectionStrings__SigyllDb = "${database}sigil"
        KeyProtection__MasterKey    = $masterKey
        Publishing__AllowedRoots__0 = $published
        Ra__SignedCallsOnly         = 'true'
        Ra__CallerKeys__0__Name     = 'udaped-e2e-portal'
        Ra__CallerKeys__0__PublicKey = $callKey.ExportSubjectPublicKeyInfoPem()
    }
    Start-Application 'Sigyll.Certificate.Server' $publishUrl @{} @('--webroot', "`"$published`"")
    Write-Host 'Setting up its CA, trust domain, profile and recipe'
    Invoke-Setup ca
    Start-Application 'Sigyll.Portal' $portalUrl $portalEnvironment
}

function Invoke-Tests {
    # A failed test is a result to pass on, not an error of this script.
    $PSNativeCommandUseErrorActionPreference = $false
    $env:UDAPED_REPO = $repo
    $env:UDAPED_SIGYLL_LAB = $Lab
    try {
        dotnet test "$repo/_tests/UdapEd.Server.Tests/UdapEd.Server.Tests.csproj" --artifacts-path $artifacts `
            --filter 'Category=RealSigyll'
        $script:testResult = $LASTEXITCODE
    }
    finally { Remove-Item Env:UDAPED_REPO, Env:UDAPED_SIGYLL_LAB }
}

switch ($Action) {
    'up' {
        Start-Sigyll
        Write-Host "Sigyll is up. Run the tests with UDAPED_SIGYLL_LAB=$Lab and --filter Category=RealSigyll."
    }
    'down' { Stop-Sigyll }
    'test' {
        try { Start-Sigyll; Invoke-Tests }
        finally { Stop-Sigyll }
        exit $testResult
    }
}
