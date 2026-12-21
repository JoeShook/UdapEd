<#
.SYNOPSIS
    Runs UdapEd locally in its Linux (Cloud Run) container, over HTTPS.

.DESCRIPTION
    UdapEd running directly on Windows uses the Windows TLS stack, which cannot do hybrid
    post-quantum key exchange, so the "Require hybrid post-quantum TLS" switch in Settings
    is unavailable there. The Linux image (Server/Dockerfile.gcp) has OpenSSL 3.5 and the
    switch works. This script builds that image from the current checkout and runs it on
    https://udaped.dev.localhost:<Port> with the ASP.NET development certificate, the same
    address a run from the IDE uses. A *.localhost name resolves to this machine without a hosts
    file, and the development certificate of the .NET 10 SDK covers *.dev.localhost.

    The first run exports the development certificate to ~/.udaped-devcert with a random
    password kept beside it. Press Ctrl+C to stop; the container is removed.

.PARAMETER Port
    Local HTTPS port. Default 7041.

.PARAMETER NoBuild
    Skip the image build and run the last image built.

.PARAMETER HybridByDefault
    Start every new session with the hybrid switch on (Tls__HybridPqcByDefault=true).

.PARAMETER RequireHybrid
    Require hybrid post-quantum TLS for the whole process (Tls__RequireHybridPqc=true).
    The switch shows as locked on. Note: this also applies to the container's own HTTPS
    listener, so only browsers with ML-KEM support (Chrome, Edge) can connect.

.EXAMPLE
    .\tools\run-linux.ps1
.EXAMPLE
    .\tools\run-linux.ps1 -NoBuild -Port 7500
#>
[CmdletBinding()]
param(
    [int]$Port = 7041,
    [switch]$NoBuild,
    [switch]$HybridByDefault,
    [switch]$RequireHybrid
)

$ErrorActionPreference = 'Stop'

$repoRoot  = Split-Path -Parent $PSScriptRoot
$image     = 'udaped-linux:local'
$container = 'udaped-linux'
$certDir   = Join-Path $HOME '.udaped-devcert'
$certFile  = Join-Path $certDir 'localhost.pfx'
$passFile  = Join-Path $certDir 'password.txt'

docker info --format '{{.ServerVersion}}' *> $null
if ($LASTEXITCODE -ne 0) {
    throw 'Docker is not running. Start Docker Desktop and try again.'
}

if (-not (Test-Path $certFile) -or -not (Test-Path $passFile)) {
    Write-Host 'Exporting the ASP.NET development certificate (first run only)...'
    New-Item -ItemType Directory -Force $certDir | Out-Null
    $password = [guid]::NewGuid().ToString('N')
    dotnet dev-certs https -ep $certFile -p $password | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not export the development certificate. Run "dotnet dev-certs https --trust" first.'
    }
    Set-Content -Path $passFile -Value $password -NoNewline
}
$password = (Get-Content -Path $passFile -Raw).Trim()

if (-not $NoBuild) {
    Write-Host "Building $image from $repoRoot ..."
    docker build -f (Join-Path $repoRoot 'Server/Dockerfile.gcp') -t $image $repoRoot
    if ($LASTEXITCODE -ne 0) { throw 'docker build failed.' }
}

docker rm -f $container *> $null

$runArgs = @(
    'run', '--rm', '--name', $container,
    '-p', "${Port}:8443",
    '-v', "${certDir}:/devcert:ro",
    '-e', 'ASPNETCORE_URLS=https://+:8443',
    '-e', 'ASPNETCORE_Kestrel__Certificates__Default__Path=/devcert/localhost.pfx',
    '-e', "ASPNETCORE_Kestrel__Certificates__Default__Password=$password"
)
if ($HybridByDefault) { $runArgs += @('-e', 'Tls__HybridPqcByDefault=true') }
if ($RequireHybrid)   { $runArgs += @('-e', 'Tls__RequireHybridPqc=true') }
$runArgs += $image

Write-Host ''
Write-Host "UdapEd (Linux) on https://udaped.dev.localhost:$Port  -  Ctrl+C to stop" -ForegroundColor Green
Write-Host ''

try {
    & docker @runArgs
}
finally {
    docker rm -f $container *> $null
}
