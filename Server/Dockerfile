#See https://aka.ms/containerfastmode to understand how Visual Studio uses this Dockerfile to build your images for faster debugging.

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS base
ARG TAG_NAME
WORKDIR /app
EXPOSE 8080
EXPOSE 8081
COPY ./Server/SureFhirLabs_CA.cer /etc/ssl/certs
COPY ./Server/ngnix-proxy-TestCA.cer /etc/ssl/certs
RUN update-ca-certificates

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

ENV GCPDeploy=true
ENV UseMauiEssentials=false
ARG TAG_NAME
ENV TAG_NAME_ENV=$TAG_NAME

COPY ["nuget.config*", "."]
COPY ["Server", "Server/"]
COPY ["Client", "Client/"]
COPY ["Shared", "Shared/"]

RUN dotnet restore -p:TargetFramework=net10.0 "Server/UdapEd.Server.csproj"

# Stamp the assembly version from TAG_NAME (leading 'v' stripped) when provided.
RUN dotnet build "Server/UdapEd.Server.csproj" -p:TargetFramework=net10.0 ${TAG_NAME:+-p:Version=${TAG_NAME#v}} -c Release --no-restore -o /app/build -v diag


FROM build AS publish
ARG TAG_NAME
ENV UseMauiEssentials=false
RUN dotnet publish "Server/UdapEd.Server.csproj" -p:TargetFramework=net10.0 ${TAG_NAME:+-p:Version=${TAG_NAME#v}} -c Release --no-restore -o /app/publish /p:UseAppHost=false

FROM base AS final
WORKDIR /app
COPY --from=publish /app/publish .
ENV GCPDeploy=true
ENTRYPOINT ["dotnet", "UdapEd.Server.dll"]