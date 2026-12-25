# UdapEd end-to-end tests

Playwright tests that drive the UdapEd UI through real UDAP flows against the deployed FhirLabs servers
(fhirlabs.net FHIR proxy, securedcontrols.net authorization server, idp1.securedcontrols.net).

| Test | Flow |
|---|---|
| `ClientCredentialsTests.Register_And_Get_Access_Token` | discovery → DCR for `client_credentials` → token request |
| `TieredOAuthTests.Register_Sign_In_At_IdP_And_Get_Access_Token` | discovery → DCR for `authorization_code` with Tiered OAuth (`udap` + `openid`) → authorize naming `idp=https://idp1.securedcontrols.net` with PKCE → authorization server hands off to idp1 → sign in and allow consent at idp1, then at the authorization server → code exchange; the identity token must show `idp: TieredOAuth` and `amr: external` |
| `MyCertificatesTests.A_Person_Asks_For_A_Certificate_Uses_It_And_Revokes_It` | opt-in (see below): sign in → ask for a certificate of one's own → read how it was issued → use it → revoke it |
| `AuthorizationCodeTests.Register_Sign_In_And_Get_Access_Token` | discovery → DCR for `authorization_code` (user scopes, B2B redirect) → authorize with PKCE → sign in with a test account and allow consent → code exchange |
| `AuthorizationCodeTests.Register_Push_Sign_In_And_Get_Access_Token` | the same flow with a Pushed Authorization Request (RFC 9126): the authorization request is pushed to the PAR endpoint in the server's signed metadata, the browser carries only `client_id` and `request_uri` |
| `IdentityProviderSignInTests.Sign_In_At_Identity_Provider_Push_Identity_Token_And_Get_Access_Token` | sign in at the identity provider from the Consumer page → push an authorization request whose client assertion carries the identity token (`udap-user-id-token`) → authorize → code exchange. Passes whether or not the data holder asks the user to sign in again |
| `IdentityProviderSignInTests.Identity_Token_In_Pushed_Request_Signs_The_User_In_At_The_Data_Holder_Without_A_Second_Sign_In` | the same flow, and the data holder's sign-in page must not appear: the browser has no session there, so only the identity token can have signed the user in |

The second of these needs the data holder's authorization server to trust the identity provider: the issuer
(`https://idp1.securedcontrols.net`) is one of its trusted identity services. If the server also restricts that issuer
to particular audiences, the client id of the UdapEd under test at the identity provider must be one of them; each
UdapEd (deployed, local) is a different client there. When the test fails because the sign-in page appeared, its
message names the token's issuer and audience.

The tests are skipped unless `UDAPED_URL` is set, so `dotnet test UdapEd.sln` never touches the live servers by accident.

They run one at a time. Each test loads UdapEd in a fresh browser, and several first loads at once overrun the single
Cloud Run instance, which then answers part of the `_framework` downloads with 429 and UdapEd never starts.

## One-time setup

```bash
dotnet build _tests/UdapEd.E2E
pwsh _tests/UdapEd.E2E/bin/Debug/net10.0/playwright.ps1 install chromium
```

## Run against a local UdapEd

```bash
# terminal 1
cd Server
ASPNETCORE_ENVIRONMENT=Development ASPNETCORE_URLS=https://udaped.dev.localhost:7041 dotnet run --no-launch-profile

# terminal 2
UDAPED_URL=https://udaped.dev.localhost:7041 dotnet test _tests/UdapEd.E2E
```

PowerShell: `$env:UDAPED_URL="https://udaped.dev.localhost:7041"; dotnet test _tests/UdapEd.E2E`

## Run against the deployed UdapEd

```bash
UDAPED_URL=https://fhirlabs-udaped-v46zp6zteq-uw.a.run.app dotnet test _tests/UdapEd.E2E
```

The tests find UI elements by their `data-testid` attributes. Where a hook was added after a deployed build, the
test falls back to the element's visible label (field label, button text, panel title), so it also runs against a
UdapEd deployed before that hook existed.

Watch a run: add `UDAPED_HEADED=1 UDAPED_SLOWMO=500`. The browser opens maximized at 67% zoom
(`UDAPED_ZOOM=0.8` for 80%, and so on).

## Signing in to UdapEd (`AccountSignInTests`)

These need a UdapEd that is connected to an accounts server (the AppHost in `tools/apphost` gives a local one).
Without the settings below they are skipped.

| Test | Needs | What it does |
|---|---|---|
| `A_New_Person_Creates_An_Account_Signs_In_And_Recovers_A_Forgotten_Password` | `UDAPED_MAILPIT_URL` | opens a certificate page as a visitor and takes "Create an account" → creates the account at the accounts server → sign-in is refused until the address is confirmed → follows the link in the confirmation email and takes "Continue to UdapEd" → signs in and is back on the certificate page it started from (not an administrator, certificate pages open) → signs out → asks for a password reset, follows the link in that email, sets a new password → the old password is refused and the new one signs in |
| `A_Person_Who_Is_Not_An_Administrator_Signs_In_And_Out` | `UDAPED_ACCOUNT_EMAIL`, `UDAPED_ACCOUNT_PASSWORD` | signs in to UdapEd with an account that already exists, checks it is not an administrator, signs out of UdapEd and of the accounts server |

Local run, with the AppHost up:

```bash
UDAPED_URL=https://udaped.dev.localhost:7041 UDAPED_MAILPIT_URL=http://localhost:8025 dotnet test _tests/UdapEd.E2E --filter "Category=AccountSignIn"
```

The first test reads the accounts server's emails, so it runs only where the test can reach the inbox: locally
that is Mailpit. Each run leaves one account behind, `regression-<date>-<time>@udaped.dev.localhost`.

Against a deployed UdapEd nobody's mail can be read, so only the second test runs, with an account made for it:
one that is not an administrator and has no second step. The deploy workflow does not run it yet: it drives
UdapEd at its Cloud Run address, which the accounts server does not have registered for sign-in. Register
that address there, pass `UDAPED_ACCOUNT_EMAIL` and `UDAPED_ACCOUNT_PASSWORD` in the workflow, and it runs. To read mail from
somewhere else, add an `IAccountMailbox` beside `MailpitMailbox` and return it from `E2ESettings.AccountMailbox`.

## A certificate of the person's own (`MyCertificatesTests`)

`A_Person_Asks_For_A_Certificate_Uses_It_And_Revokes_It` signs in, asks for one certificate on the Certificates
page, checks it is listed as issued, opens "How this certificate was issued" (the steps are there; no private key,
token or whole JWT is), opens its details, makes it the session's client certificate on the registration page, and
revokes it.

**It has a real certificate issued** by whatever certificate service (Sigyll) the UdapEd under test is connected
to, so it runs only when asked:

| Variable | Default | Meaning |
|---|---|---|
| `UDAPED_E2E_ORDER_CERTIFICATE` | unset: the test is skipped | `true` runs it |
| `UDAPED_E2E_CERTIFICATE_KIND` | the first kind offered | the kind to ask for, by the text the page shows for it (or a part of it), for example `UDAP client` |
| `UDAPED_E2E_CERTIFICATE_REGISTER` | unset | `true` also runs discovery, registers a `client_credentials` client with the certificate and gets an access token, against `UDAPED_FHIR_BASE_URL` in `UDAPED_COMMUNITY`. That server must trust the authority that issued the certificate |

It signs in at the UdapEd under test with `UDAPED_CERT_ISSUER_EMAIL` and `UDAPED_CERT_ISSUER_PASSWORD` (when unset,
the `UDAPED_ACCOUNT_*` pair), so `UDAPED_URL` must be an address the accounts server has registered for that
UdapEd: the public address, not the Cloud Run one.

Each run asks for exactly one certificate and never asks again, whatever the answer: the certificate service
limits how many certificates an app may have in an hour. After revoking, the run deletes the certificate from
the account's list, which destroys its key in UdapEd's key vault; what stays behind is one revoked certificate,
named `E2E <date> <time>Z`, at the certificate service. Against a deploy from before certificates could be deleted,
the revoked certificate stays in the account's list as well. When the test stops before its own revoke step, it revokes the certificate through the server afterwards
and says so in its output; a line that starts `CLEAN UP BY HAND` means that did not work either.

The deploy workflow does not set `UDAPED_E2E_ORDER_CERTIFICATE`, so its smoke run skips this test. Do not add it there.

To run it on GitHub against the deployed UdapEd, start the workflow **E2E - my certificates**
(`.github/workflows/e2e-my-certificates.yml`) from the Actions tab. It runs only when started by hand, one run at a
time, with the repository secrets `E2E_ACCOUNT_EMAIL` and `E2E_ACCOUNT_PASSWORD`. Its inputs are `register`
(`UDAPED_E2E_CERTIFICATE_REGISTER`), `kind` (`UDAPED_E2E_CERTIFICATE_KIND`) and `url` (default
`https://udaped.fhirlabs.net`). The test results, and the Playwright trace of a failed run, are kept as the
artifact `my-certificates-results`.

```bash
# deployed
UDAPED_URL=https://udaped.fhirlabs.net UDAPED_E2E_ORDER_CERTIFICATE=true \
UDAPED_CERT_ISSUER_EMAIL=<account> UDAPED_CERT_ISSUER_PASSWORD=<password> \
dotnet test _tests/UdapEd.E2E --filter "Category=MyCertificates"

# local (the AppHost in tools/apphost, with its accounts server and a Sigyll connection)
UDAPED_URL=https://udaped.dev.localhost:7041 UDAPED_E2E_ORDER_CERTIFICATE=true \
UDAPED_CERT_ISSUER_EMAIL=<account> UDAPED_CERT_ISSUER_PASSWORD=<password> \
dotnet test _tests/UdapEd.E2E --filter "Category=MyCertificates"
```

PowerShell: `$env:UDAPED_URL="https://udaped.fhirlabs.net"; $env:UDAPED_E2E_ORDER_CERTIFICATE="true"; $env:UDAPED_CERT_ISSUER_EMAIL="<account>"; $env:UDAPED_CERT_ISSUER_PASSWORD="<password>"; dotnet test _tests/UdapEd.E2E --filter "Category=MyCertificates"`

Add `UDAPED_E2E_CERTIFICATE_REGISTER=true` for the registration and token steps, and `UDAPED_HEADED=1 UDAPED_SLOWMO=500` to watch.

A UdapEd started by its own test host, which takes the signed-in person from a request header instead of an
accounts server, is driven with `UDAPED_E2E_SIGN_IN_HEADER="<Header-Name>: <person>"`: the tests then send that
header to the UdapEd under test (and to no other address) and fill in no sign-in form.

## The E2E client certificate

The tests register with their own FhirLabs client certificate, issued by the SureFhirLabs CA through UdapEd's
"Build FhirLabs Community Certificates" (`/Infrastructure/BuildMyTestCertificatePackage`). It carries one subject
alt name per flow, so each flow has its own registration and none overwrites another's (or anyone's manual ones):

- `https://fhirlabs.net/udaped-e2e/client-credentials`
- `https://fhirlabs.net/udaped-e2e/authorization-code`
- `https://fhirlabs.net/udaped-e2e/tiered-oauth`

A UdapEd with sign-in issues certificates only to people who are signed in. The tests then sign in there
first, as the account in `UDAPED_CERT_ISSUER_EMAIL` and `UDAPED_CERT_ISSUER_PASSWORD` (when unset, the
`UDAPED_ACCOUNT_*` pair above). The deploy workflow passes the repository secrets `E2E_ACCOUNT_EMAIL` and
`E2E_ACCOUNT_PASSWORD`, and names the issuer by its public address (`UDAPED_CERT_ISSUER_URL`,
`https://udaped.fhirlabs.net`): sign-in works only at an address the accounts server has registered for
UdapEd, and the Cloud Run address the tests otherwise use is not one.

It is issued automatically the first time a test needs it (or when it is within 30 days of expiry or its SANs no
longer match), by the deployed UdapEd, which can read the CA from GCP. It is saved outside the repository, by default
`%LOCALAPPDATA%\UdapEd.E2E\udaped-e2e-client.p12`, and uploaded into the UdapEd under test with the Upload button
and password dialog. Delete the file to get a fresh one.

Because the certificate chains to the SureFhirLabs CA, discovery loads UdapEd's pre-packaged **FhirLabs Test CA**
trust anchor and queries the `udap://fhirlabs.net/` community (fhirlabs.net's default community is a different one).
A test fails if the metadata is not trusted with that anchor.

Registering again with the same subject alt name in the same community updates the existing client on the
authorization server instead of creating another, so repeated runs do not accumulate registrations.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `UDAPED_URL` | *(none: tests skip)* | UdapEd under test |
| `UDAPED_FHIR_BASE_URL` | `https://fhirlabs.net/fhir/r4` | FHIR server whose UDAP metadata starts each flow |
| `UDAPED_COMMUNITY` | `udap://fhirlabs.net/` | UDAP community to discover |
| `UDAPED_ANCHOR` | `FhirLabs Test CA` | UdapEd pre-packaged trust anchor loaded before discovery |
| `UDAPED_CC_SAN` | `https://fhirlabs.net/udaped-e2e/client-credentials` | SAN for the client_credentials registration |
| `UDAPED_CODE_SAN` | `https://fhirlabs.net/udaped-e2e/authorization-code` | SAN for the authorization_code registration |
| `UDAPED_TIERED_SAN` | `https://fhirlabs.net/udaped-e2e/tiered-oauth` | SAN for the Tiered OAuth registration |
| `UDAPED_TIERED_IDP` | `https://idp1.securedcontrols.net` | OpenID Connect IdP named in the Tiered OAuth authorize request |
| `UDAPED_DATA_HOLDER_SIGNS_IN` | `1` | `0` when the data holder does not sign the user in from the identity token: the test that requires it checks nothing |
| `UDAPED_ZOOM` | `0.67` | zoom of the headed browser window |
| `UDAPED_STRICT_HOOKS` | `0` | `1` uses only `data-testid` hooks, never the label fallbacks: proves a build carries every hook |
| `UDAPED_E2E_CERT` | `%LOCALAPPDATA%\UdapEd.E2E\udaped-e2e-client.p12` | where the E2E certificate is kept |
| `UDAPED_E2E_CERT_PASSWORD` | `udap-test` | its password |
| `UDAPED_CERT_ISSUER_URL` | the deployed UdapEd | UdapEd that issues the E2E certificate |
| `UDAPED_HEADED` | `0` | `1` shows the browser |
| `UDAPED_SLOWMO` | `0` | milliseconds between browser actions, for watching a run |
| `UDAPED_IDP_ACCOUNT` | first account | test account to sign in with at the identity provider, by the name on its button |
| `UDAPED_E2E_ORDER_CERTIFICATE` | unset | `true` runs `MyCertificatesTests`, which has a real certificate issued and revokes it |
| `UDAPED_E2E_CERTIFICATE_KIND` | first kind offered | kind of certificate that test asks for, by its visible text |
| `UDAPED_E2E_CERTIFICATE_REGISTER` | unset | `true`: that test also registers a client with the certificate and gets a token |
| `UDAPED_E2E_SIGN_IN_HEADER` | unset | `Name: value` header that names the signed-in person, for a UdapEd run by its own test host |
| `UDAPED_IDP_REFUSED_ACCOUNT` | unset | test account the data holder must refuse for its assurance level (acr), for example `Bob`; unset skips that check |

## When a test fails

The Playwright trace (screenshots, DOM snapshots, network) is written to
`bin/Debug/net10.0/TestResults/traces/<test>-<time>.zip` and its path is printed in the test output. Open it with:

```bash
pwsh _tests/UdapEd.E2E/bin/Debug/net10.0/playwright.ps1 show-trace <path-to-zip>
```
