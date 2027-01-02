# Docker (development)

This page covers the API's Docker files for development and image builds. To
deploy OpenCTEM with Docker Compose or the all-in-one image, follow
[docs.openctem.io/install](https://docs.openctem.io/install/).

> **Migrations:** auto-migration is a development-only convenience. In
> production the API does not migrate: a one-shot `migrate` service applies
> migrations before the API starts, and the API refuses to start while the schema
> is behind. See [Safe Deploy & Migrations](safe-deploy-and-migrations.md).

## Files

| File | Purpose |
|------|---------|
| `server/Dockerfile` | Multi-target build: `development` (Air, Delve, migrate), `base` and `builder`, `production` (Alpine, non-root user `openctem`) |
| `server/Dockerfile.migrations`, `Dockerfile.seed` | The `migrations` and `seed` release images |
| `server/docker-compose.yml` | Base services: PostgreSQL 17 and Redis 7 (ports published for development). Supported PostgreSQL: 16, 17 and 18; 17 is recommended. |
| `server/docker-compose.dev.yml` | The API in the `development` target, source bind-mounted |
| `server/deploy/docker-compose.yml` | The supported Compose deployment: gateway (one HTTPS port), web, API, PostgreSQL and Redis with TLS, and the one-shot `datastore-tls`, `db-check`, `db-roles` and `migrate` services |
| `server/deploy/backup.sh` | Backup (`backup`), restore check (`verify`) and restore (`restore <dir> --yes`) of that stack; unencrypted unless turned on ([encrypting backups](backup-and-restore.md#encrypting-these-backups)) |
| `server/deploy/openctem` | Operator commands: `relay-command`, and `recovery-kit create`, `verify <kit>` (restore drill), `extract <kit> <dir>` ([recovery kit](recovery-kit.md)); `backup-encryption on`, `off`, `status` |
| `server/deploy/docker-compose.backup.yml` | Optional overlay: WAL archiving and scheduled full/differential backups to S3-compatible storage, an SFTP host or a local path ([guide](backup-and-restore.md)) |
| `server/deploy/gateway/` | Gateway Caddyfile, TLS modes, entrypoint and `smoke-test.sh`. `planes.caddy` is generated from the API's plane table: do not edit it by hand |
| `deploy/allinone/` | The all-in-one image (`ghcr.io/openctemio/openctem`): API, web, platform console and gateway in one container |

## Development environment

```bash
cd server
make docker-dev        # foreground; make docker-dev-d for background
# same as:
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

The `development` container (`scripts/dev-entrypoint.sh`):

1. waits for PostgreSQL,
2. applies migrations (`go run ./cmd/openctem-migrate -path /app/migrations ... up`) unless
   `AUTO_MIGRATE=false`,
3. starts Air for hot reload.

The source tree is bind-mounted at `/app`; ports are 8080 (HTTP), 9090 (gRPC) and
2345 (Delve). Logging is `debug`/`text`, authentication is `AUTH_PROVIDER=local`.

Migrations by hand:

```bash
make migrate-up        # this tree's openctem-migrate against DATABASE_URL
make migrate-down
make migrate-status
```

### Debugging with Delve

Attach a debugger to port 2345, for example VS Code:

```json
{
  "name": "Docker: Attach",
  "type": "go",
  "request": "attach",
  "mode": "remote",
  "port": 2345,
  "host": "127.0.0.1"
}
```

## Building images

```bash
make docker-build        # production target, tagged openctem:latest
make docker-build-dev    # development target

# From the repository root: API, web and the all-in-one image, tagged :local
make allinone
```

Release images are built by `.github/workflows/docker-publish.yml` from a
`vX.Y.Z` tag: `ghcr.io/openctemio/openctem-server` (published as `openctem-api`
up to v0.22.x), `openctem-web`,
`openctem-console` (the platform console), `openctem` (all-in-one),
`openctem-gateway`, `migrations` and `seed`.

There is no separate admin image: `bootstrap-admin` (first administrator, `storage migrate`,
`verify-audit`, ...) ships in the API image. With Compose run
`docker compose run --rm bootstrap-admin ...`; on Kubernetes use a Job with the `openctem-server`
image and command `/app/bootstrap-admin`.

## Production

The supported deployments are `server/deploy/docker-compose.yml`, the all-in-one
image and the Helm chart; the API-only and web-only Compose files are removed.
`make docker-prod` only prints how to start `server/deploy`. Operators follow
[docs.openctem.io/install](https://docs.openctem.io/install/).

### One-command install

`server/deploy/install.sh` takes a Linux host from nothing to a running,
healthy stack and prints how to sign in for the first time. It asks at most
five questions, and Enter accepts each default:

1. the DNS name or IP address browsers and sensors use (default: this host's
   name);
2. an e-mail for a Let's Encrypt certificate (DNS names only; Enter keeps the
   gateway's own CA);
3. the first platform administrator's e-mail;
4. a second, break-glass administrator's e-mail (required by
   `bootstrap-admin`);
5. the bundled sensor (default yes for a DNS name, no for an IP address).

Everything else keeps its default and is changed later in the console.

From a release that ships the Compose bundle (the first release after this
change; older releases install with the manual steps below), download it,
verify it, then run it. Nothing runs before the checksum signature and the
checksum pass:

```bash
v=vX.Y.Z u=https://github.com/openctemio/openctem/releases/download/$v
curl -fsSLO "$u/openctem-compose-$v.tar.gz" -fsSLO "$u/checksums-sha256.txt" -fsSLO "$u/checksums-sha256.txt.sigstore.json" &&
docker run --rm --read-only --cap-drop=ALL --tmpfs /tmp -e HOME=/tmp -v "$PWD:/w:ro" -w /w \
  ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d \
  verify-blob checksums-sha256.txt --bundle checksums-sha256.txt.sigstore.json \
  --certificate-identity "https://github.com/openctemio/openctem/.github/workflows/release.yml@refs/tags/$v" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com &&
sha256sum --ignore-missing -c checksums-sha256.txt &&
tar -xzf "openctem-compose-$v.tar.gz" && cd "openctem-compose-$v" && ./install.sh
```

(`cosign verify-blob` with a cosign you installed works the same.) From a git
checkout of a release tag, `cd server/deploy && ./install.sh` does the same; a
checkout that is not at a release tag (`develop`, a branch) needs `--version
vX.Y.Z`, because its `VERSION` file names the last release merged back, not
that code.
Never pipe a downloaded script into a shell: the bundle is verified first.

Without a person at a terminal (automation), give every answer as an option
or a variable (`./install.sh --help`); a missing required answer is an error,
never a prompt:

```bash
./install.sh --yes --host ctem.example.com \
  --admin-email admin@example.com --backup-admin-email breakglass@example.com \
  --credentials-file /root/openctem-first-admin.txt \
  --recovery-kit-out /root/openctem-recovery-kit.age \
  --recovery-passphrase-file /root/recovery-passphrase.txt
```

What it does, and what it refuses:

| Step | Behaviour |
|---|---|
| Docker | Docker Engine 24+ and the Compose plugin 2.24+. If they are missing on Ubuntu it offers Ubuntu's `docker.io` and `docker-compose-v2` packages (asks first; `--install-docker` for automation); elsewhere it links the Docker install guide and stops. |
| Host checks | Memory (4 GB minimum, 8 GB for regular use), free disk under the Docker root and the install directory (10 GB minimum), the HTTPS and console ports free, the stack's `/24` (`OPENCTEM_NET_PREFIX`) not used by another Docker network, the host name resolving (required for Let's Encrypt), the clock within 2 minutes of `ghcr.io`'s. Every problem is listed, then it stops; `--force` continues past them. |
| `.env` | Written once by `setup.sh` (generated secrets, mode 0600) and never overwritten: a second run reuses it, and an answer that differs from it (host, release, TLS, console options, a `--set` value) is an error naming the line to change. A rerun without `--sensor`/`--no-sensor` keeps the install's choice. `.env` is read as data, never sourced. A change the installer makes to an existing `.env` (`COMPOSE_FILE`) is backed up first (`.env.bak-<time>`, 0600) and printed. |
| `COMPOSE_FILE` | The compose file set is recorded in `.env`, so every later `docker compose` command and upgrade in the directory uses the same files. Once it is set, Compose ignores `docker-compose.override.yml` unless it is listed: when that file exists next to `install.sh`, the installer adds it at the end of `COMPOSE_FILE` (also on a rerun, and says so). Other settings go in `.env`; the API receives the vulnerability feed settings from it (`VULNFEED_*`, `OPENCTEM_EGRESS_PROXY`, `OPENCTEM_EGRESS_NO_PROXY`, `OPENCTEM_HTTPSEC_FEED_PROXY`, `OPENCTEM_HTTPSEC_FEED_NO_PROXY`, `OPENCTEM_HTTPSEC_ALLOW_PRIVATE_CIDRS`; see `.env.example`). |
| Running stack | Before anything is written, it stops with the exact `.env` line to add when a stack of the same project name runs from another directory (`COMPOSE_PROJECT_NAME`), or was started with an overlay the file set lacks (`COMPOSE_FILE`). The running bundled sensor is dropped only on an explicit `--no-sensor`. A rerun against a healthy stack recreates nothing whose configuration and image are unchanged; the one-shot jobs (TLS, roles, migrations, grants, sensor enrollment) run again, as on every `up`, and change nothing. |
| Signatures | Every release image of the file set is verified keyless (`docker-publish.yml` at the image's tag; the bundled sensor against the sensor repository's workflow at its tag, the Tenable.sc connector against the connector-tenable repository's `images.yml` at its tag) in a cosign container pinned by digest: nothing to install, no volume or Docker socket mounted. After the pull, each image's digest must equal the verified one. A failed check stops the install. An image override (`API_IMAGE` and the like) is refused: the release identity cannot vouch for it. `--no-verify` skips the check, says so in capitals and prints the `cosign verify` command of every image. Postgres and Redis are the official images, pulled by tag and not signed by this project. |
| Start | `docker compose pull`, `docker compose run --rm --no-deps api -check-config` (skipped while the API runs: it checked the same configuration at its start), `docker compose up -d`, then a deadline (`--timeout`, default 1800 s, so that an upgrade whose migration waits for a busy table is not cut short) for the gateway to turn healthy (it waits for the API, web and console). On a failure it names the service and prints the one `docker compose logs` command that shows why. Then it requests `/login` through the gateway. |
| First administrator | `bootstrap-admin` as before: the administrators' one-time credentials are shown once, on the terminal. Without a terminal it needs `--credentials-file`, a new file written mode 0600 (read it, then delete it); without either it refuses before changing anything. A later run does not repeat it (`.install-state`). `--org-name` and `--org-owner-email` also create the first organization. |
| Recovery kit | One file encrypted with age to a recovery passphrase, with what a restore needs besides the database: `.env` (`APP_ENCRYPTION_KEY`, `FINGERPRINT_KEY` and the other secrets), the job signer's key, the gateway and sensor CAs and the backup `cipher_pass` (which the installer creates). At a terminal it asks the passphrase twice (not echoed) and the file name (default `~/openctem-recovery-kit-<host>-<date>.age`, mode 0600, never over an existing file), writes the kit once the stack is healthy, shows its 6-character check code and asks for it back; it cannot be skipped. Without a terminal: `--recovery-kit-out` and `--recovery-passphrase-file`; without them the install writes no kit and ends with one warning in capitals. A later run does not repeat it. Details, the restore drill and restore: [recovery kit](recovery-kit.md). |
| Sensor | With the bundled sensor, the summary shows whether it enrolled. |
| Tenable.sc connector | The installation's own Tenable.sc connector (`docker-compose.tenable-connector.yml`, `--tenable-connector` / `--no-tenable-connector`; a new install with a DNS name gets it). It is what "This platform (no connector to install)" in the Tenable.sc integration dialog uses, for an installation with a single organization, and does nothing until the organization chooses it. It sits on its own network with the gateway only (no route to postgres, redis, the api, the signer or the console), refuses the stack's own address ranges as a Tenable.sc address (`TENABLE_CONNECTOR_DENY_EXTRA` adds more: a new install lists the host's addresses and local Docker networks there, and `./install.sh` warns when it is empty), and holds no Tenable.sc keys at rest. Its token `TENABLE_CONNECTOR_ENROLLMENT_TOKEN` is registered once the organization exists: the installer does it right after creating the organization; an organization created later needs `./install.sh` again. Details: [Tenable.sc connector](../architecture/tenable-sc-connector.md). |
| Feed relay sensor | Optional, not started by the installer: `docker-compose.relay-sensor.yml` adds a container from the sensor's `-relay` image (no tools) that only relays the signed feeds for a platform without outbound access. Add it to `COMPOSE_FILE` in `.env` and run `./install.sh` (or `docker compose up -d`) again; its enrollment token is `SENSOR_RELAY_ENROLLMENT_TOKEN`. It is designated as a relay when it enrolls (a new install starts in relay mode; an existing one chooses Relay under Console > System > Feed delivery). A relay on another host: `./openctem relay-command` prints one block to paste there. |
| Summary | The app and console URLs, the CA certificate to trust (built-in CA), where `.env` and the recovery kit are (or the warning that no kit was written), and the day-2 commands. It never prints a secret. |

Every other `.env` setting can be given for a new `.env` with `--set
NAME=VALUE` (also `./setup.sh --set`), for example a port other than 443:
`--set GATEWAY_HTTPS_PORT=4443 --set OPENCTEM_PUBLIC_URL=https://ctem.example.com:4443`.
A typed secret must be safe in a connection URL and in Compose (letters,
digits, `. _ ~ -`) and long enough; the error never repeats the value.

The steps below are what `install.sh` runs, for operators who prefer to run
them by hand.

Start order in `server/deploy/docker-compose.yml` (`depends_on`):

```mermaid
flowchart LR
    SETUP["setup.sh: .env 0600, generated passwords, APP_ENCRYPTION_KEY, FINGERPRINT_KEY, METRICS_TOKEN, sensor enrollment token"] --> TLS["datastore-tls one-shot: private CA in volume datastore-tls"]
    TLS --> PG["postgres healthy, redis"]
    PG --> CHK["db-check: openctem-migrate check, changes nothing"]
    CHK --> ROLES["db-roles: least-privilege-roles.sql as superuser"]
    ROLES --> MIG["migrate: openctem-migrate up as DB_MIGRATE_USER"]
    MIG --> GR["db-grants: same script after migrate"]
    GR --> API["api: needs db-grants completed, signer healthy, redis"]
    SIG["signer: network none, signer-keys volume, socket volume shared with api"] --> API
    API --> GW["gateway: the only published port"]
    MIG -.-> BA["bootstrap-admin (profile tools): docker compose run --rm, no container log"]
```

The API starts only after the `migrate` one-shot service and `db-grants`
succeed (`condition: service_completed_successfully`),
and `OPENCTEM_VERSION` tags every platform image, so the migrations always match
the API. There is no default: `./setup.sh` writes it into `.env` from the
release you checked out (`server/deploy/VERSION` in a tag's checkout), or from
`--version vX.Y.Z`.

**Upgrading.** The upgrade takes the same verified path as the install: every
release image's signature is checked and its digest pinned before the stack
starts. From a release bundle, unpack the new bundle into a new directory and
run `./install.sh --upgrade-from <current install directory>` there: it moves
`.env` and the files the install created (`ca/`, `certs/`, `backup-secrets/`,
`sensor/sensor-policy.yaml`, `docker-compose.override.yml`, the install state),
sets the new release, verifies, pulls and starts, and once the stack is
healthy removes the settings and secrets left in the old directory (`.env` and
its backups, `certs/`, `backup-secrets/`), leaving an `UPGRADED.txt` that names
the new directory. A run stopped by a failed check resumes with the same
command. In a git checkout, check out the new release tag and run
`./install.sh --upgrade` (or `--upgrade --version vX.Y.Z`). A lower release is
refused: going back is a restore. Started anyway on a database a newer release
migrated, the stack stops at the `db-check` one-shot, before any right is
granted: `docker compose logs db-check` says so, and nothing was changed. Start
the newer release again, or restore the backup taken before the upgrade.

An `API_VERSION` or `MIGRATIONS_IMAGE` pinned to a release older than the
compose file also stops at `db-check`; its log says to remove the override.

Choose a moment without a running backup or long report. Compose stops the old
API before the migrations start, so nobody is served while a migration waits for
a busy table. If the migrations stop, run the upgrade again when the table is
free. `openctem-migrate force -1` is needed only when the database is marked
dirty: see the [runbook](safe-deploy-and-migrations.md#dirty-migration-recovery).

**Upgrading to v0.38.0 with several API servers:** stop all v0.37.0 servers
before you start v0.38.0. If they ran side by side, restart the v0.38.0 servers
once. Otherwise part of the findings keep their old priority until the daily
check, and people may get several partial "Scoring changed" messages. The Compose
file here runs one API server and needs nothing.

The API image runs in production mode unless `APP_ENV` says otherwise: an unset
`APP_ENV` means `production`. Check a configuration without starting anything:

```bash
docker run --rm --env-file api.env ghcr.io/openctemio/openctem-server:vX.Y.Z -check-config
# or, in server/deploy:
docker compose run --rm --no-deps api -check-config
```

If a migration fails midway, `openctem-migrate` marks the database dirty and
the API refuses to start. Recovery is in the
[runbook](safe-deploy-and-migrations.md#dirty-migration-recovery). Never set
`SKIP_SCHEMA_CHECK=true` in production.

### Database log

The bundled PostgreSQL writes its errors to `docker compose logs postgres`.
The compose file keeps values out of those lines:

- `log_error_verbosity=terse`: no `DETAIL`, `HINT`, `QUERY` or `CONTEXT`
  lines, which can hold the values of a row.
- `log_parameter_max_length=0` and `log_parameter_max_length_on_error=0`: no
  statement parameters.
- `log_line_prefix='%m [%p] %u %a %e '`: time, process, role, application
  name and error code on every line.

A first error line can still quote one value
(`invalid input syntax for type uuid: "..."`).

Slow statements are not logged unless you ask for it. To log each statement
that takes 2 seconds or longer, set `PG_LOG_SLOW_MS=2000` in `.env` and run
`docker compose up -d postgres` (this restarts the database). The line holds
the statement text without parameter values; a statement typed by hand keeps
the values written in it, so decide first who may read this log.
`backup.sh`, the off-host backup service and the role scripts are left out.

A PostgreSQL you manage yourself (`DB_HOST`) keeps its own settings: set the
four settings above, and `log_min_duration_statement` if you want slow
statements, in its configuration.

### Platform console

The platform administration console is its own service (`console`, image
`ghcr.io/openctemio/openctem-console`), served at the **root of its own site**
and reachable only from private networks by default (RFC-022 revision 21).
There is no `/admin` path on the main site. Five settings, also taken by
`setup.sh`:

| Setting | `setup.sh` | Default | Meaning |
|---------|------------|---------|---------|
| `OPENCTEM_ADMIN_SITE` | `--admin-site` | `port` | `port`: `https://<OPENCTEM_HOSTNAME>:<OPENCTEM_ADMIN_PORT>/`; `host`: `https://<OPENCTEM_ADMIN_HOST>/`; `off`: no console site |
| `OPENCTEM_ADMIN_HOST` | `--admin-host` | empty | The console's own DNS name (e.g. `admin.example.com`), host mode |
| `OPENCTEM_ADMIN_PORT` | `--admin-port` | `8443` | The console's port, port mode; any free port but 80, 443 and `GATEWAY_HTTPS_PORT` |
| `OPENCTEM_ADMIN_BIND` | `--admin-bind` | `127.0.0.1` | The host address the console port is published on, port mode. Loopback by default (reach it with an SSH tunnel); a private or VPN IPv4 address of the host publishes it on that network |
| `OPENCTEM_ADMIN_ALLOWED_CIDRS` | `--admin-cidrs`, `--admin-public` | loopback, RFC 1918, IPv6 ULA | Client networks that get past the console site; everyone else gets 403. The API checks the same list (`ADMIN_ALLOWED_CIDRS`) |

The console port binds to loopback by default. To reach it from a LAN or VPN,
publish it on that address (`--admin-bind 10.0.0.5`, IPv4): a published
container port is not filtered by the host firewall, and an IPv6 publish
reaches the gateway through Docker's port proxy, which the console refuses.

Which peers count: the client address is the TCP peer, or the forwarded
address when the peer is in `OPENCTEM_TRUSTED_PROXIES`. A direct peer on the
gateway's own Docker networks (Docker's port proxy, the bridge gateway, another
container of the stack) is refused unless it is a trusted proxy
(`OPENCTEM_ADMIN_RELAY_DENY`, `auto` by default), except the host itself while
the console port is published on loopback, so an SSH tunnel keeps working. A
request that a proxy forwarded (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`,
`Cf-Connecting-Ip`, `True-Client-Ip`) is refused unless that proxy is a trusted
proxy, in every TLS mode. Behind a proxy or load balancer, list it in
`OPENCTEM_TRUSTED_PROXIES`. The API applies the same rule to its own peers:
the Compose file sets `ADMIN_DENY_PEER_CIDRS` to the stack network, so only the
gateway, web and console services reach the console API.

**For production, use host mode** (`./setup.sh <host> --admin-host
admin.example.com`): only a separate host name isolates the console from the
main site completely in the browser. Port mode is the default because it needs
no DNS; the port number itself is not a security control (the controls are the
separate origin, the network allow-list, the console's own sign-in and second
factor, step-up and the audit log). Never publish the console through a public
tunnel without an identity-aware access proxy in front of it.

How it is wired: the gateway's console site sends every request to the
`console` service; the console proxies its API to the API's internal console
listener (`ADMIN_LISTEN_ADDR=<api>:8081`, never published) through
`ADMIN_API_URL`. The main site answers 404 for `/api/v1/admin`, the web app has
no console route and refuses to proxy the console API, and the console has no
tenant route.

From a VPS, use your VPN or an SSH tunnel: `ssh -L 8443:127.0.0.1:8443
you@server`, then open `https://localhost:8443/` (use the console's port on
both sides). In port mode the console answers two names on its port: its own
and `localhost`. Any other host name, an IP address included, gets no TLS
session or 421. `localhost` has a certificate of the built-in CA in every TLS
mode, so a browser that does not trust that CA warns once. Security keys and an
identity provider's sign-in belong to the console's own address
(`OPENCTEM_ADMIN_PUBLIC_URL`): on `localhost` sign in with an authenticator
code. Use the tunnel for the first set-up, in a private browser window, and the
console's own name (a VPN address or DNS name) for daily work: a browser sends
the cookies of `localhost` to every other service you open there. In TLS mode
`http`, the console answers `OPENCTEM_HOSTNAME`, the name in
`OPENCTEM_ADMIN_PUBLIC_URL` and `localhost`; your proxy passes the name on in
`Host`, or in `X-Forwarded-Host` when it is listed in
`OPENCTEM_TRUSTED_PROXIES`. With neither name set it answers every name and the
gateway logs a warning. There, use the proxy, not a tunnel. A platform identity
provider's redirect URI is `<console origin>/login/callback`.

The all-in-one image runs the console too: publish it on loopback with
`-p 127.0.0.1:8443:8443 -e OPENCTEM_ADMIN_BIND=127.0.0.1` and use an SSH tunnel,
or on a private IPv4 address with `-p 10.0.0.5:8443:8443` (or set
`OPENCTEM_ADMIN_SITE=host` and `OPENCTEM_ADMIN_HOST`). Without
`OPENCTEM_ADMIN_BIND=127.0.0.1` the gateway treats a connection from the host
through Docker's port proxy like any other relay and refuses it.

### All-in-one image: process isolation

The all-in-one image runs the API, the web console, the platform console and
the gateway in one container. Started as root (the image default), its
supervisor (`deploy/allinone/supervise.sh`) only prepares `/data` and starts
each process under its own uid, with no capabilities and (except the gateway,
whose Caddy binds 443 through a file capability) `no-new-privileges`:

| process | uid | environment | writable |
|---|---|---|---|
| API | 1002 `openctem-api` | everything except the schema owner's credentials | `/data/attachments`, `/data/sensor-ca` |
| web console | 1001 `nextjs` | its own `NEXT_*`, cookie and legal settings, `BACKEND_API_URL` | its `.next/cache` |
| platform console | 1003 `openctem-console` | the same, plus `ADMIN_API_URL` | its `.next/cache` |
| gateway | 1004 `openctem-gateway` | `OPENCTEM_*`, TLS, ACME, proxies | `/data/gateway`, `/data/ca`, `/config` |
| job signer | 1005 `openctem-signer` | `SIGNER_*` only | `/data/signer` (key and ledger, 0700: the API cannot read them; it reaches the signer through a group-shared socket) |

The lists are in `deploy/allinone/child-env.sh`. No database password,
`APP_ENCRYPTION_KEY`, `FINGERPRINT_KEY` or JWT secret reaches the web, console
or gateway process, and the schema owner's credentials (`DB_MIGRATE_*`,
`DATABASE_MIGRATE_URL`) reach no process at all: the supervisor runs the
start-up migrations itself, passes the password to `psql` and `migrate` in
`PGPASSWORD` (never on a command line, so never in `ps`), and drops it before
starting anything. A process cannot read another's environment or files. The
gateway's admin API is a unix socket only its uid can open, not
`127.0.0.1:2019`.

What stays shared, because every process is in one network namespace: any of
them can open the API's listeners on loopback, including the console listener
(`ADMIN_LISTEN_ADDR`), and the API trusts the client address loopback callers
forward. A compromised web process can therefore reach the console API as if
from an allowed network; it still needs a platform administrator's session.
Run the split Compose deployment (or the Helm chart) when that matters,
always for a multi-tenant service.

Started as a non-root uid (`--user 1001`, or a Kubernetes `runAsNonRoot` policy
without root), every process runs as that uid and the supervisor logs a
warning: the environment lists still apply, but one process can read
another's memory and environment. That mode is one trust domain, fit for
evaluation and small single-tenant installs only.

**Upgrading** from an image that ran everything as uid 1001: the supervisor
moves the gateway's storage from `/data/caddy` to `/data/gateway/caddy`
(certificates, the internal CA the sensors trust, the ACME account) and gives
each directory its new owner, once. In TLS mode `files`, the certificate and
key under `/certs` must be readable by uid 1004. To go back to an older image,
move `/data/gateway/caddy` back to `/data/caddy` and change the owner of
`/data` to 1001 first.

### Health page and host operations

The platform console has a read-only **Monitoring > Health** page (platform administrators
only): service health, free space of the data volumes and the database size,
the age of the last backup, certificate expiry, and the running version with
the version-check result. When free space drops below 20% (warning) or 10%
(critical), the backup is older than 26 hours, or a certificate is close to
expiry, the platform administrators are emailed through the system mailer and
a metric and a log line are written. Backup, restore, upgrade and key rotation
stay in the Ansible kit's command line over SSH; the kit installs no host web
console. An operator who wants one can follow the optional recipe in
[RFC-114](../rfcs/RFC-114-system-page.md), appendix A.

### Outbound connection: the version check

The version check is **on by default**. Once a day the API downloads one public
file, the signed release feed, from GitHub
(`https://github.com/openctemio/openctem/releases/latest/download/openctem-releases.json`),
and compares it with its own version on the server; the platform console then
shows newer releases and security releases that affect the instance. The
request sends nothing about the instance (no id, no version, no counts, no
cookies); GitHub sees the server's IP address, as for any download.

- Turn it off: `VERSION_CHECK_ENABLED=false` (in `server/deploy/.env`). No request
  is made at all.
- Air-gapped or no internet access: leave it on or off; without access it fails
  silently and retries weekly. Download `openctem-releases.json` from the latest
  release on a connected machine and import it in the console (Monitoring > Software
  updates, super administrator). It is verified exactly like the online check.
- Internal mirror: `VERSION_CHECK_URL=https://...` (https only). The signature,
  not the host, is trusted; a mirror on a private address also needs its range
  opened (next section).

Details: [version check](../architecture/version-check.md).

### Services on private addresses (GitLab, Jira, mail relay)

The API refuses outbound connections to private addresses (10.0.0.0/8,
172.16.0.0/12, 192.168.0.0/16, fc00::/7) until they are opened, so a webhook or
an integration cannot reach the platform's own network. To let the platform
reach a service on your network, such as a self-managed GitLab whose CI tokens
it verifies:

1. Sign in to the platform console as a platform owner and open System >
   Private networks.
2. Under "Test a destination", enter the service's host name
   (`gitlab.example.com`, no `https://` or path). The page lists each address
   the name resolves to and whether the platform may reach it; a blocked
   private address comes with the one address (`/32`, or `/128` for IPv6) that
   would open it.
3. Add the narrowest range that holds the service (its `/32`, or its `/24`),
   with a note such as "GitLab", and save with a reason. The change applies
   without a restart, on every API server within 15 seconds, and is recorded in
   the admin audit log.

Every organization's webhooks, integrations and CI connections can reach an
opened range, so open only your own services. Loopback, link-local and cloud
metadata addresses are never reachable, and nothing can be opened while
`SIGNUP_MODE=open`. Ranges can also be set in the environment
(`OPENCTEM_HTTPSEC_ALLOW_PRIVATE_CIDRS=10.20.0.0/24`, applied at start-up); the
console shows them read only, labelled "Set on the server". Details:
[outbound requests](../architecture/outbound-requests.md#private-network-destinations).

### Gateway user

The gateway runs as uid/gid 1000 (as in the Helm chart), not as root, from the
`ghcr.io/openctemio/openctem-gateway` image: Caddy with the standard and layer4
modules, built with the release's Go toolchain. In `server/deploy` it binds 443
(and 80 with the redirect overlay) through the namespaced sysctl
`net.ipv4.ip_unprivileged_port_start=0`, so it keeps `no-new-privileges` and
holds no capability.

**Upgrading from a release whose gateway ran as root** (the `caddy` image): the
`gateway-data` and `gateway-config` volumes and the `./ca` directory hold
root-owned files that a non-root gateway cannot read. The one-shot
`gateway-init` service changes their owner to 1000:1000 on every `up` (offline,
`CHOWN` and `DAC_READ_SEARCH` only; nothing to do once they are right), so
`docker compose up -d` is enough. Where that service is not used (your own
Compose file, a copied volume), change the owner once by hand before starting
the new gateway:

```bash
docker compose run --rm --no-deps --user 0 --entrypoint chown gateway -R 1000:1000 /data /config /ca
```

The gateway refuses to start while `/data` or `/config` holds a file it does
not own, and its log prints that command. The certificates, the internal CA
(and so the root sensors trust) and the ACME account are kept: only their
owner changes.

### Source-checkout installs: the gateway directory moved

The backend directory was renamed from `api/` to `server/`, so the gateway
configuration a source-checkout install bind-mounts is now
`server/deploy/gateway` (it was `api/deploy/gateway`). If your Compose file or <!-- rename-guard: allow -->
override mounts that directory (for example the Caddyfile, `servers.common` or
the entrypoint), change the host path, then **recreate** the gateway container
(`docker compose up -d --force-recreate gateway`). Do not apply the change with
`docker exec ... caddy reload`: a reload skips the entrypoint, which derives
the gateway's settings (planes, TLS mode, sensor routing) from the environment
at start, so the running gateway would keep the old derived settings. Installs
that use the released `openctem-gateway` image or the supplied
`server/deploy/docker-compose.yml` need no change.

## Make targets

```bash
make docker-down         # stop the development compose stack
make docker-logs         # follow logs
make docker-logs-app     # API logs only
make docker-ps           # running containers
make docker-clean        # remove containers, volumes and local images
make docker-psql         # psql shell in the postgres container
```

## Troubleshooting

- **Start here:** `./support.sh doctor` in `server/deploy` checks the installation and names the fix for
  each failed check; `./support.sh bundle` writes an archive without your data to send to whoever helps
  you ([Diagnose and get support](../operations/diagnose-and-get-support.md)).
- **Hot reload does not pick up changes:** `.air.toml` uses polling
  (`poll = true`, `poll_interval = 500`); check the bind mount works on your
  host.
- **Stale build cache:**
  `docker compose -f docker-compose.yml -f docker-compose.dev.yml build --no-cache`.
- **Health:** `curl http://localhost:8080/health`,
  `docker compose exec postgres pg_isready -U openctem`,
  `docker compose exec redis redis-cli ping`.
