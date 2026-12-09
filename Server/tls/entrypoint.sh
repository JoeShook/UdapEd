#!/bin/sh
# Tls__RequireHybridPqc=true selects the OpenSSL configuration that allows only hybrid post-quantum key exchange.
# It has to happen here: OpenSSL reads OPENSSL_CONF from the process environment when .NET loads it.
case "$(printf %s "${Tls__RequireHybridPqc:-false}" | tr "[:upper:]" "[:lower:]")" in
  true) export OPENSSL_CONF=/etc/ssl/udaped-hybrid-pqc.cnf ;;
esac
exec dotnet UdapEd.Server.dll "$@"
