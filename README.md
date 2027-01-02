# KaiCorp Account

One account for the KaiCorp Labs tools: registration with email confirmation,
sign-in, second factor, OAuth consent, access requests with human approval, and
the administration of memberships. It is the user-facing half of a self-hosted
[Supabase Auth](https://supabase.com/docs/guides/auth) (GoTrue) instance acting
as an OpenID Connect provider: GoTrue keeps the accounts, passwords, factors and
sessions; this app keeps **who may enter what**, and paints every screen.

A single Go binary embeds the pages. The server renders forms with CSRF
protection. Same-origin scripts handle navigation, display preferences,
email link fragments and WebAuthn under a strict content security policy.

## Local design preview

Run `go run ./cmd/preview` and open [the sign-in screen](http://127.0.0.1:4174/entrar).
Continue as Alex to explore [your tools](http://127.0.0.1:4174/) and
[security settings](http://127.0.0.1:4174/cuenta). The preview uses the same
templates as Account with a fictional profile. It accepts only GET and HEAD
requests. It never connects to Postgres or GoTrue and sends no email. Links to
the public catalog point to a separate local copy of KaiCorp Labs on port 4173.

English is the default. Use the language menu or append `?lang=es`, `?lang=fr`,
`?lang=de` or `?lang=en` to the sign-in URL. A first-party cookie remembers
the language for 180 days. The UI catalogs live under `internal/web/i18n/`.
The sign-up confirmation and password recovery emails use the selected language.
Invitations sent from the console and tool access notices use the administrator's
current language. GoTrue controls the subject lines of its own messages.

Run `go run ./cmd/preview -standalone` for an isolated
[Account preview](http://127.0.0.1:4344/entrar). Use
[/entrar?from=docdrop](http://127.0.0.1:4344/entrar?from=docdrop) to try the
simulated consent and return flow or [/solicitud](http://127.0.0.1:4344/solicitud)
to see a first access request.

## How it fits

```
browser ──▶ account.example.com (this app) ──▶ GoTrue /auth/v1  (login, factors, consent API)
                     │                              │
                     └──▶ Postgres: schema account ─┘ (memberships, requests, app sessions)
tool ──▶ OIDC authorize ──▶ GoTrue ──▶ /oauth/consent here ──▶ policy ──▶ approve/deny ──▶ back to the tool
```

- Each OAuth client (a tool) is linked to exactly one **group**. The consent
  page only approves if the person belongs to it. Nothing else in the tools
  changes: they are plain OIDC clients.
- An administrator reviews the **first** request. A person with an active tool
  can add a new, requestable tool on demand. A pending request stays pending.
  A declined request or withdrawn membership always requires a fresh review
  for that tool. Neither an entry in the launcher nor a role grants access.
- **Disconnect** ends a client's consent and refresh capability. The person
  keeps the tool membership and can authorize it again. Removing that
  membership is a separate administrative decision.
- The access token GoTrue issues carries a `groups` claim with the person's
  memberships (a Postgres hook, `db/bootstrap.sql`), for tools that want it.
- Revoking a membership also revokes the OAuth grant, so GoTrue stops approving
  on its own, and deletes the person's provider sessions for that tool's
  client, refresh tokens included. The tool's next refresh gets a `400`, and
  granting the membership again does not bring that token back.
- MFA changes require the current password and, once a factor exists, a fresh
  assertion from a different factor. Removing the final factor also requires a
  same-session recovery email. Every completed MFA change rotates the current
  bearer and signs out all other app and provider sessions.

## Administration

A signed-in member of the configured Account admin group can open `/admin`
in English, Spanish, French or German. This console requires a running Account
service, GoTrue and PostgreSQL. The static preview above has no admin session.

- **Overview** shows the approval queue, accounts, linked clients, recent
  activity and failed access notices.
- **Requests** distinguishes first access from repeat reviews. Open a request
  to see the previous decision, existing tools and the effect of approving or
  declining. A delivery failure can be retried without repeating approval.
- **People** lets you search and filter by tool or account state. Each
  profile separates tools and roles, decision history and session controls.
  Your own admin profile is read-only. Invite someone with optional tools,
  then assign roles separately after their email address is verified.
- **Tools** shows OAuth associations and membership counts. Review the
  affected tool before changing a client. Reload outdated confirmation pages
  before proceeding.

Run the regular migration step before starting the new binary. Migration
`0015_actividad_admin.sql` adds activity and notice delivery records. It
leaves the existing identities, sessions, grants, memberships and decisions in
place. Historical decisions with no known reviewer remain unattributed.

## Run it

```bash
cp .env.example .env            # and fill it in
docker build -t kaicorp-account .
docker run --rm --env-file .env -p 127.0.0.1:3467:3467 kaicorp-account
```

Before the first start, run `db/bootstrap.sql` against the Supabase
Postgres as a superuser, supplying both `account_password` and
`account_migration_password`. It creates a DML-only `account` login, a separate
`account_migrator` schema owner, and a no-login `account_hook` owner for the five
privileged provider functions. The hook owner can read only the three business
relations those functions consume. A second no-login helper role can lock only
the `version` columns of the two coordination rows needed for old snapshots.

When upgrading an existing installation, stop the app, reapply
`db/bootstrap.sql` as a superuser, and run `account migrar` once with
`ACCOUNT_MIGRATION_DATABASE_URL` set to the `account_migrator` connection.
Remove that variable before starting the server; startup rejects an environment
that still contains it. Normal startup only checks the migration ledger with
the runtime connection and cannot change schema.
The consent
guards coordinate provider writes with client binding changes, including writes
that finish after an HTTP timeout. Binding changes refuse to run without both
guards. Migration rejects invalid or duplicate UUID client bindings; resolve
those explicitly before retrying. Unlinking or replacing a client revokes all
of its existing grants; linking the same client preserves them. Previously lost
bindings cannot be reconstructed, so revoke any known orphaned grants separately.

GoTrue needs:

```
GOTRUE_OAUTH_SERVER_ENABLED=true
GOTRUE_OAUTH_SERVER_AUTHORIZATION_PATH=/oauth/consent
GOTRUE_SITE_URL=https://account.example.com
GOTRUE_URI_ALLOW_LIST=https://account.example.com/**
GOTRUE_MAILER_OTP_EXP=86400
GOTRUE_MAILER_TEMPLATES_CONFIRMATION=https://account.example.com/plantillas/confirmacion.html   # and recovery, email_change, invite, magic_link, reauthentication
GOTRUE_MAILER_TEMPLATE_RELOADING_ENABLED=true
```

Expose that same `GOTRUE_MAILER_OTP_EXP` value to the account service and set
`ACCOUNT_EMAIL_LINK_TTL_SECONDS` to it. The account service compares both at
startup, accepts at most 86400 seconds, and rejects expired pending hashes
before asking GoTrue to redeem them. Registration, invitations and final
email confirmations use that limit. For password recovery both the request
and the recorded email timestamp must also be less than one hour old.
After confirmation, password setup is available for five minutes.

Migration 0014 adds the withdrawn state (`retirada`) and an index for the last
decision per person and tool. It leaves the existing requests, memberships
and sessions intact. A prior approval without a current membership requires
review. For direct grants with no request record, a revoked OAuth consent
for that user and the same client triggers review only when the membership
is absent. No decision is inferred or written. If neither record exists,
a historical removal cannot be distinguished from a new tool.

A return to a tool after registration or password recovery only resumes
from the initiating browser while both the return context and the tool's
authorization are still valid. Otherwise, continue from Account and reopen
the tool. The email itself carries no OAuth authorization identifier.

### Install the groups

After `account migrar`, load the groups as `account_migrator` before starting
the server. For a fresh test database, run this from the repository root
with the target host and database connection already configured.

```sh
psql -X -v ON_ERROR_STOP=1 -U account_migrator -d postgres -f db/grupos.example.sql
```

Copy [the example](db/grupos.example.sql) and replace both sample tools
before using it for a real installation. Tool URLs can become credentialed
session origins. Use only trusted HTTPS subdomains of `kaicorplabs.com`,
without a port, path, trailing slash, query or fragment. Migration 0013
enforces that rule even when Account itself uses a different hostname.

A tool that accepts requests needs `tipo='herramienta'` and `solicitable=true`.
The group named by `ACCOUNT_ADMIN_GROUP` (default `account-admin`) must exist
as a non-requestable `rol`. Leave its URL empty. Loading groups grants no
memberships. Link each OAuth client to its tool group through `/admin` or
`account vincular` once the client exists.

The example only inserts missing groups. On an upgrade from untyped groups,
the migration marks every legacy group as a non-requestable role, including
groups with URLs. Review existing rows and explicitly update the tools
using your installation’s SQL before restarting. Repeating the sample keeps
existing settings and client bindings intact.

The binding regression tests use `psql` and a disposable PostgreSQL instance:
set `ACCOUNT_BINDING_TEST_DATABASE_URL` to its superuser PostgreSQL URL and run
`go test -race ./internal/store -run TestVincular`. They create and remove their
own databases and apply the real bootstrap and migrations.

Subcommands: `account migrar` (apply migrations with the one-off
`ACCOUNT_MIGRATION_DATABASE_URL` and exit), `account admin
<email>` (make an existing account an administrator), `account ver <email>`
(state, memberships, requests, sessions and grants, tab-separated), `account
invitar <email> [group…]` (invite with the groups already granted), `account
aprobar <email> <group>` and `account revocar <email> <group|todo>`, `account
bloquear` / `desbloquear <email>`, `account borrar <email> [--de-verdad]` (the
account and everything the app keeps about it; dry run without the flag),
`account purgar [--de-verdad]` (unconfirmed self-registered accounts older than
`ACCOUNT_UNCONFIRMED_DAYS`), `account vincular <group> <client_id>` (link an
OAuth client to its group), `account sonda` (health probe).

## Configuration

See [`.env.example`](.env.example). Every `ACCOUNT_*` variable is validated at
start; the app refuses to run half-configured.

`ACCOUNT_GOTRUE_URL` must use HTTPS in normal operation. The Go client validates
the server certificate chain and hostname against the system trust store and
does not follow redirects, because this hop carries passwords, session tokens,
the anon key, and the service-role key. An internal Docker or private network is
not a substitute for authenticated encryption. For a private CA, install its
root in the container trust store or point `SSL_CERT_FILE`/`SSL_CERT_DIR` at the
mounted trust material; the certificate SAN still has to match the URL host.
The app does not load an mTLS client certificate itself. Deployments requiring
mTLS should put an HTTPS gateway with a normally validated server certificate in
front of GoTrue and configure that gateway to authenticate upstream with mTLS.

For local development only, `ACCOUNT_GOTRUE_INSECURE_HTTP=1` permits an
`http://` GoTrue URL whose host is a literal loopback address in `127.0.0.0/8`
or `[::1]`. It deliberately rejects `localhost`, private/LAN addresses, Docker
service names, IPv4-mapped IPv6, and other alternate address spellings.

Account sends two kinds of email of its own:

- the “Your access to <tool> is ready” notice when a tool is granted;
- the two messages of an email change, one to the current mailbox and one to
  the proposed address.

Configure them with five variables:

| Variable | Value |
|---|---|
| `ACCOUNT_SMTP_HOST` | SMTP server |
| `ACCOUNT_SMTP_PORT` | port; 587 by default |
| `ACCOUNT_SMTP_USER` | account user |
| `ACCOUNT_SMTP_PASS` | account password |
| `ACCOUNT_SMTP_FROM` | sender, `Name <address>` |

Without `ACCOUNT_SMTP_HOST` nothing is sent. Access is still granted, and the app
says so when it starts. With `ACCOUNT_SMTP_HOST` set, the other three are
required.

The client only speaks STARTTLS (TLS 1.2 or later). It checks the server
certificate against the system trust store, so pointing `SSL_CERT_FILE` at a
private CA for GoTrue does not break it, as long as `SSL_CERT_DIR` stays unset.

The container also needs a route to the SMTP server. On an internal-only
network the app starts and grants access normally, but every send fails.

Attempt limits use the transport peer IP by default and ignore forwarding
headers. Behind a tunnel or reverse proxy, set both
`ACCOUNT_TRUSTED_PROXY_CIDRS` (comma-separated IPv4/IPv6 CIDRs for the immediate
proxy peers) and `ACCOUNT_CLIENT_IP_HEADER` (`CF-Connecting-IP` or `X-Real-IP`).
The proxy must overwrite that one header, removing client-supplied values.
Email-link capabilities travel in URL fragments and then only in protected POST
bodies. Keep that boundary at every deployment edge: access logs and tracing
must omit query strings and `Referer`, and request-body capture must be disabled
or redact `token_hash` and `token` on the confirmation endpoints. The app itself
logs paths only and rejects legacy links that put either capability in a query.
Only peers in those ranges may supply the selected header; other headers are
ignored. Missing, repeated, or invalid selected values from trusted peers
produce HTTP 400 on throttled actions. Keep the origin listener accessible only
to the intended proxies and use their actual transport addresses, including
container network addresses where applicable. Without this opt-in, visitors
behind one proxy share its attempt allowance.

Human-entered password checks also reserve a persistent budget in PostgreSQL
before contacting GoTrue. The budget combines a stable account aggregate with
the trusted client identity, is shared by sign-in, password change and MFA
authorization across all replicas, and returns a generic HTTP 429 with a capped
`Retry-After`. GoTrue and edge throttling remain additional layers, not the
primary account-level control.

## Development

React generates the account views at build time. Edit `ui/src/render.tsx` and
the native forms in `ui/src/forms/`, then run `npm --prefix ui ci` and
`npm --prefix ui run build` with Node 26. Commit the generated templates in
`internal/web/templates/` alongside the source. CI runs `npm --prefix ui run check`
to catch drift. The Go server applies contextual escaping and renders each
request. The runtime image only needs the Go binary.

```bash
go test ./...
go vet ./...
```

The design and its decisions: [`docs/DISENO.md`](docs/DISENO.md).

Consent approval and membership revocation are synchronized by the database.
Reapply `db/bootstrap.sql` with both role passwords before deploying this
version or running `account migrar`. Migration 0004 drains earlier provider transactions before
enabling atomic membership and grant revocation. Revocation fails without the
provider guards, preserving the membership. Migration 0012 makes revocation
also delete the person's provider sessions for the tool; it stops unless the
runtime role still has the session grants and policies from the bootstrap.
Run the consent race integration tests only against a disposable PostgreSQL
instance with `psql` installed and a role allowed to create databases:

```bash
ACCOUNT_CONSENT_TEST_DATABASE_URL='postgres://test_admin@localhost/test?sslmode=disable' go test -race ./internal/httpapi -run TestConsentimiento
```

## Optional session checks for local tools

Set `ACCOUNT_SESSION_SOCKET_DIR` to a private absolute directory owned by
the Account process (mode `0700`). Account creates one `check.sock` below
each of `docdrop`, `secretdrop`, `pixelforge`, `tabup` and `trippanel`. Mount
only the corresponding subdirectory read-only into each tool. Clients must
already have authenticated the user with OpenID Connect.

By default the socket is private to the owner. To grant a different container
group access, pre-create that tool's subdirectory with the Account owner,
the mapped group and mode `2710`, then set `ACCOUNT_SESSION_SOCKET_GROUPS` to
a comma-separated list of `tool=gid` pairs as seen by the Account process.
A group socket uses mode `0620`. Keep the socket directory out of data backups.

The check reads the exact provider session, client, user, membership and
credential cutoffs. It does not issue tokens or change membership. Private
requests fail temporarily if the check is unavailable. Unset both variables
to run Account without the local listeners.
